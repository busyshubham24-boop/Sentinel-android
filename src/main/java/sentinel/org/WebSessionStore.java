package sentinel.org;

import android.content.Context;
import android.os.Process;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.Properties;

/**
 * Tiny atomic multi-process state file ("sentinel_web_resume.properties") that tracks
 * where the user left Safe Web so the entire :web Chromium process can be hard-killed
 * on background while preserving exact URL, engine, title, and scroll position.
 */
public final class WebSessionStore {

    private static final String FILE_NAME = "sentinel_web_resume.properties";
    private static final Object LOCK = new Object();

    public static final class Session {
        public final String url;
        public final String engine;
        public final String title;
        public final int scrollY;
        public final long savedAtMs;
        public final boolean clearCookiesPending;

        public Session(String url, String engine, String title, int scrollY, long savedAtMs, boolean clearCookiesPending) {
            this.url = url == null ? "" : url;
            this.engine = engine == null ? "" : engine;
            this.title = title == null ? "" : title;
            this.scrollY = Math.max(0, scrollY);
            this.savedAtMs = savedAtMs;
            this.clearCookiesPending = clearCookiesPending;
        }

        public boolean hasSavedPage() {
            return url.startsWith("http://") || url.startsWith("https://");
        }
    }

    public static Session load(Context ctx) {
        if (ctx == null) return new Session("", "", "", 0, 0L, false);
        synchronized (LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), FILE_NAME);
            if (!f.exists() || f.length() == 0) {
                return new Session("", "", "", 0, 0L, false);
            }
            Properties p = new Properties();
            try (InputStreamReader isr = new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8)) {
                p.load(isr);
            } catch (Throwable ignored) {}
            return new Session(
                    p.getProperty("url", ""),
                    p.getProperty("engine", ""),
                    p.getProperty("title", ""),
                    parseIntSafe(p.getProperty("scroll_y", "0")),
                    parseLongSafe(p.getProperty("saved_at_ms", "0")),
                    "true".equals(p.getProperty("clear_cookies_pending", "false"))
            );
        }
    }

    public static void save(Context ctx, String url, String engine, String title, int scrollY, boolean clearCookiesPending) {
        if (ctx == null) return;
        synchronized (LOCK) {
            Properties p = new Properties();
            p.setProperty("url", url == null ? "" : url);
            p.setProperty("engine", engine == null ? "" : engine);
            p.setProperty("title", title == null ? "" : title);
            p.setProperty("scroll_y", String.valueOf(Math.max(0, scrollY)));
            p.setProperty("saved_at_ms", String.valueOf(System.currentTimeMillis()));
            p.setProperty("clear_cookies_pending", String.valueOf(clearCookiesPending));
            writeAtomic(new File(ctx.getApplicationContext().getFilesDir(), FILE_NAME), p);
        }
    }

    public static void markClearCookiesPending(Context ctx) {
        if (ctx == null) return;
        Session cur = load(ctx);
        save(ctx, cur.url, cur.engine, cur.title, cur.scrollY, true);
    }

    public static void clearSession(Context ctx) {
        if (ctx == null) return;
        Session cur = load(ctx);
        save(ctx, "", "", "", 0, cur.clearCookiesPending);
    }

    private static void writeAtomic(File target, Properties p) {
        File tmp = new File(target.getParentFile(), target.getName() + ".tmp." + Process.myPid());
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            p.store(fos, null);
            fos.flush();
            try { fos.getFD().sync(); } catch (Throwable ignored) {}
        } catch (Throwable ignored) {
            try { tmp.delete(); } catch (Throwable ignored2) {}
            return;
        }
        if (!tmp.renameTo(target)) {
            try { target.delete(); tmp.renameTo(target); } catch (Throwable ignored) {}
        }
    }

    private static int parseIntSafe(String s) {
        try { return Integer.parseInt(s.trim()); } catch (Throwable e) { return 0; }
    }

    private static long parseLongSafe(String s) {
        try { return Long.parseLong(s.trim()); } catch (Throwable e) { return 0L; }
    }
}
