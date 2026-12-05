package sentinel.org;

import android.app.ActivityManager;
import android.app.ApplicationExitInfo;
import android.content.Context;
import android.os.Build;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Locale;

/**
 * Silent crash & diagnostic breadcrumb recorder for Sentinel.
 *
 * Strict crash-only policy:
 *  - Only genuine crashes (uncaught Java exceptions, native crashes, ANRs) are stored as crash reports.
 *  - Routine OS background kills (LOW_MEMORY, pruner, cached process reaping) are NEVER reported as crashes.
 *  - Uses synchronous atomic file writes so timestamps survive hard process exits and never replay.
 */
public final class CrashReporter {

    private static final String CRASH_FILE = "sentinel_last_crash.txt";
    private static final String BREADCRUMB_FILE = "sentinel_breadcrumbs.txt";
    private static final String INTENTIONAL_KILL_FILE = "sentinel_intentional_ui_kill.ts";
    private static final String LAST_EXIT_TS_FILE = "sentinel_last_exit_ts.txt";
    private static final int MAX_BREADCRUMB_BYTES = 10 * 1024;
    private static volatile boolean installed = false;
    private static final Object FILE_LOCK = new Object();

    public static void markIntentionalUiProcessKill(Context ctx) {
        if (ctx == null) return;
        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), INTENTIONAL_KILL_FILE);
            writeBytesSync(f, String.valueOf(System.currentTimeMillis()).getBytes(StandardCharsets.UTF_8), false);
        }
    }

    private static long readLastRecordedExitTs(Context ctx) {
        if (ctx == null) return 0L;
        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), LAST_EXIT_TS_FILE);
            if (!f.exists()) return 0L;
            String txt = readFileText(f);
            if (txt == null) return 0L;
            try { return Long.parseLong(txt.trim()); } catch (Throwable e) { return 0L; }
        }
    }

    private static void writeLastRecordedExitTs(Context ctx, long ts) {
        if (ctx == null || ts <= 0L) return;
        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), LAST_EXIT_TS_FILE);
            writeBytesSync(f, String.valueOf(ts).getBytes(StandardCharsets.UTF_8), false);
        }
    }

    /**
     * Purges any legacy v2.7 non-crash OS pruner/LMK report left on disk so it never resurfaces.
     */
    public static void clearStaleNonCrashReport(Context ctx) {
        if (ctx == null) return;
        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), CRASH_FILE);
            if (!f.exists()) return;
            String txt = readFileText(f);
            if (txt == null
                    || txt.contains("LOW_MEMORY")
                    || txt.contains("OS Description: pruner")
                    || txt.contains("Importance: 400")
                    || txt.contains("SIGNALED")) {
                try { f.delete(); } catch (Throwable ignored) {}
            }
        }
    }

    public static synchronized void install(final Context ctx) {
        if (installed || ctx == null) return;
        installed = true;
        final Context appCtx = ctx.getApplicationContext();
        final Thread.UncaughtExceptionHandler previous = Thread.getDefaultUncaughtExceptionHandler();

        Thread.setDefaultUncaughtExceptionHandler(new Thread.UncaughtExceptionHandler() {
            @Override
            public void uncaughtException(Thread t, Throwable e) {
                try {
                    saveCrashReport(appCtx, t, e);
                } catch (Throwable ignored) {}
                if (previous != null) {
                    previous.uncaughtException(t, e);
                } else {
                    android.os.Process.killProcess(android.os.Process.myPid());
                    System.exit(10);
                }
            }
        });
    }

    public static void logBreadcrumb(Context ctx, String message) {
        if (ctx == null || message == null) return;
        synchronized (FILE_LOCK) {
            try {
                File f = new File(ctx.getApplicationContext().getFilesDir(), BREADCRUMB_FILE);
                String ts = new SimpleDateFormat("MM-dd HH:mm:ss", Locale.US).format(new Date());
                String line = ts + "  " + message + "\n";

                if (f.exists() && f.length() > MAX_BREADCRUMB_BYTES) {
                    String full = readFileText(f);
                    String existing = "";
                    if (full != null && full.length() > MAX_BREADCRUMB_BYTES / 2) {
                        existing = full.substring(full.length() - (MAX_BREADCRUMB_BYTES / 2));
                        int nl = existing.indexOf('\n');
                        if (nl >= 0) existing = existing.substring(nl + 1);
                    }
                    writeBytesSync(f, (existing + line).getBytes(StandardCharsets.UTF_8), false);
                } else {
                    writeBytesSync(f, line.getBytes(StandardCharsets.UTF_8), true);
                }
            } catch (Throwable ignored) {}
        }
    }

    public static void saveCrashReport(Context ctx, Thread thread, Throwable throwable) {
        if (ctx == null || throwable == null) return;
        StringWriter sw = new StringWriter();
        PrintWriter pw = new PrintWriter(sw);
        pw.println("=== SENTINEL CRASH REPORT ===");
        pw.println("Type: Java Uncaught Exception / Error");
        pw.println("Process: " + SentinelApplication.getCurrentProcessName());
        pw.println("Time: " + new SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US).format(new Date()));
        try { pw.println("Build ID: " + DeviceInfoCollector.getDeviceBuildCode()); } catch (Throwable ignored) {}
        pw.println("Device: " + Build.MANUFACTURER + " " + Build.MODEL + " (" + Build.DEVICE + ")");
        pw.println("Android: " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")");
        pw.println("Thread: " + (thread != null ? thread.getName() : "unknown"));
        pw.println("VPN Active: " + BlockStore.isVpnRunning());
        Runtime rt = Runtime.getRuntime();
        pw.println("Heap: used=" + ((rt.totalMemory() - rt.freeMemory()) / (1024 * 1024))
                + "MB / max=" + (rt.maxMemory() / (1024 * 1024)) + "MB");
        pw.println();
        throwable.printStackTrace(pw);

        String crumbs = readBreadcrumbs(ctx);
        if (crumbs != null && !crumbs.isEmpty()) {
            pw.println();
            pw.println("=== RECENT BREADCRUMBS ===");
            pw.println(crumbs);
        }
        pw.flush();

        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), CRASH_FILE);
            writeBytesSync(f, sw.toString().getBytes(StandardCharsets.UTF_8), false);
        }
    }

    /**
     * Silently records ONLY genuine OS-level crashes (Java crash, native crash, ANR).
     * Never records routine LMK/pruner/cached exits and never auto-opens any UI dialog.
     */
    public static void captureLastAbnormalExitIfNeeded(Context ctx) {
        if (ctx == null || Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return;
        try {
            ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
            if (am == null) return;
            List<ApplicationExitInfo> exits = am.getHistoricalProcessExitReasons(ctx.getPackageName(), 0, 10);
            if (exits == null || exits.isEmpty()) return;

            long lastRecordedTs = readLastRecordedExitTs(ctx);
            long newestSeenTs = lastRecordedTs;

            for (ApplicationExitInfo info : exits) {
                long ts = info.getTimestamp();
                if (ts <= lastRecordedTs) break;
                if (ts > newestSeenTs) newestSeenTs = ts;

                int reason = info.getReason();
                if (!isTrueHardCrash(reason)) {
                    continue;
                }

                writeLastRecordedExitTs(ctx, newestSeenTs);
                if (hasCrashReport(ctx)) return;

                String procName = info.getProcessName() != null ? info.getProcessName() : ctx.getPackageName();
                StringBuilder sb = new StringBuilder();
                sb.append("=== SENTINEL CRASH REPORT ===\n");
                sb.append("Type: OS-Reported Hard Crash\n");
                sb.append("Process: ").append(procName).append("\n");
                sb.append("Time: ").append(new SimpleDateFormat("yyyy-MM-dd HH:mm:ss z", Locale.US).format(new Date(ts))).append("\n");
                sb.append("Reason: ").append(reasonName(reason)).append(" (code ").append(reason).append(")\n");
                sb.append("Status/Signal: ").append(info.getStatus()).append("\n");
                sb.append("Importance: ").append(info.getImportance()).append("\n");
                sb.append("Memory: PSS=").append(info.getPss() / 1024).append("MB, RSS=").append(info.getRss() / 1024).append("MB\n");
                if (info.getDescription() != null && !info.getDescription().isEmpty()) {
                    sb.append("OS Description: ").append(info.getDescription()).append("\n");
                }
                sb.append("Build ID: ").append(DeviceInfoCollector.getDeviceBuildCode()).append("\n");
                sb.append("Device: ").append(Build.MANUFACTURER).append(" ").append(Build.MODEL)
                        .append(" (Android ").append(Build.VERSION.RELEASE).append(" / API ").append(Build.VERSION.SDK_INT).append(")\n");

                try (InputStream traceStream = info.getTraceInputStream()) {
                    if (traceStream != null) {
                        sb.append("\n=== OS TRACE EXCERPT ===\n");
                        BufferedReader br = new BufferedReader(new InputStreamReader(traceStream));
                        String line;
                        int chars = 0;
                        while ((line = br.readLine()) != null && chars < 6000) {
                            sb.append(line).append('\n');
                            chars += line.length() + 1;
                        }
                    }
                } catch (Throwable ignored) {}

                String crumbs = readBreadcrumbs(ctx);
                if (crumbs != null && !crumbs.isEmpty()) {
                    sb.append("\n=== RECENT BREADCRUMBS ===\n").append(crumbs);
                }

                synchronized (FILE_LOCK) {
                    File f = new File(ctx.getApplicationContext().getFilesDir(), CRASH_FILE);
                    writeBytesSync(f, sb.toString().getBytes(StandardCharsets.UTF_8), false);
                }
                return;
            }

            if (newestSeenTs > lastRecordedTs) {
                writeLastRecordedExitTs(ctx, newestSeenTs);
            }
        } catch (Throwable ignored) {}
    }

    static boolean isTrueHardCrash(int reason) {
        return reason == ApplicationExitInfo.REASON_CRASH
                || reason == ApplicationExitInfo.REASON_CRASH_NATIVE
                || reason == ApplicationExitInfo.REASON_ANR;
    }

    private static String reasonName(int reason) {
        switch (reason) {
            case ApplicationExitInfo.REASON_CRASH: return "CRASH (Java)";
            case ApplicationExitInfo.REASON_CRASH_NATIVE: return "CRASH_NATIVE (SIGSEGV/SIGABRT)";
            case ApplicationExitInfo.REASON_ANR: return "ANR (Main Thread Freeze)";
            default: return "OTHER (" + reason + ")";
        }
    }

    public static boolean hasCrashReport(Context ctx) {
        if (ctx == null) return false;
        File f = new File(ctx.getApplicationContext().getFilesDir(), CRASH_FILE);
        return f.exists() && f.length() > 0;
    }

    public static String readCrashReport(Context ctx) {
        if (ctx == null) return null;
        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), CRASH_FILE);
            return readFileText(f);
        }
    }

    public static String readBreadcrumbs(Context ctx) {
        if (ctx == null) return "";
        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), BREADCRUMB_FILE);
            String txt = readFileText(f);
            return txt == null ? "" : txt;
        }
    }

    public static void clearCrashReport(Context ctx) {
        if (ctx == null) return;
        synchronized (FILE_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), CRASH_FILE);
            if (f.exists()) {
                try { f.delete(); } catch (Exception ignored) {}
            }
        }
    }

    private static String readFileText(File f) {
        if (f == null || !f.exists()) return null;
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new FileReader(f))) {
            String line;
            while ((line = br.readLine()) != null) {
                sb.append(line).append('\n');
            }
        } catch (Exception e) {
            return null;
        }
        return sb.toString();
    }

    private static void writeBytesSync(File f, byte[] data, boolean append) {
        try (FileOutputStream fos = new FileOutputStream(f, append)) {
            fos.write(data);
            fos.flush();
            try { fos.getFD().sync(); } catch (Throwable ignored) {}
        } catch (Throwable ignored) {}
    }
}
