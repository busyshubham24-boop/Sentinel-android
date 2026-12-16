package sentinel.org;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.Looper;
import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.BufferedReader;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.text.SimpleDateFormat;
import java.util.Arrays;
import java.util.Date;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

/**
 * Ultra-low-memory GitHub Threat Intelligence Feed manager for Sentinel.
 *
 * Uses sorted primitive 64-bit FNV-1a + Murmur3-mixed domain hashes (long[]) instead of
 * HashSet<String>:
 *  - ~1.0 MB total RAM for 130,000 domains (down from ~60 MB of Java String/Node objects)
 *  - < 5 ms binary cache load off the UI thread
 *  - Zero-allocation O(log N) binary-search lookup on the VPN DNS hot path
 */
public final class ThreatFeedManager {

    private static final String PREFS = "sentinel_threat_feed_prefs";
    private static final String KEY_LAST_SYNC = "last_sync_ms";
    private static final String KEY_MALWARE_COUNT = "malware_domain_count";
    private static final String KEY_TOTAL_COUNT = "domain_count";
    private static final String KEY_AUTO_24H = "auto_sync_24h";

    private static final String MALWARE_BIN_FILE = "sentinel_malware_v2.bin";
    private static final String UNIFIED_BIN_FILE = "sentinel_unified_v2.bin";
    private static final String LEGACY_MALWARE_TXT = "sentinel_malware_domains.txt";
    private static final String LEGACY_UNIFIED_TXT = "sentinel_unified_domains.txt";

    public static final long INTERVAL_24H_MS = 24L * 60L * 60L * 1000L;

    private static final int MAX_MALWARE_DOMAINS = 50000;
    private static final int MAX_UNIFIED_DOMAINS = 80000;

    private static final String[] PURE_MALWARE_FEEDS = {
            "https://urlhaus.abuse.ch/downloads/hostfile/",
            "https://raw.githubusercontent.com/mitchellkrogza/Phishing.Database/master/phishing-domains-ACTIVE.txt"
    };

    private static final String[] AD_TRACKER_FEEDS = {
            "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts"
    };

    public interface SyncListener {
        void onSyncStatus(boolean syncing, String message);
    }

    private static final long[] EMPTY = new long[0];
    private static final ExecutorService ioExecutor = Executors.newSingleThreadExecutor();
    private static final CopyOnWriteArrayList<SyncListener> listeners = new CopyOnWriteArrayList<>();

    private static volatile long[] malwareHashes = EMPTY;
    private static volatile long[] unifiedHashes = EMPTY;
    private static volatile boolean loadedFromDisk = false;
    private static volatile boolean loadingFromDisk = false;
    private static volatile boolean syncing = false;

    public static void addListener(SyncListener l) {
        if (l != null && !listeners.contains(l)) listeners.add(l);
    }

    public static void removeListener(SyncListener l) {
        listeners.remove(l);
    }

    private static void notifyAllListeners(boolean isSyncing, String msg) {
        for (SyncListener l : listeners) {
            try { l.onSyncStatus(isSyncing, msg); } catch (Throwable ignored) {}
        }
    }

    public static boolean isSyncing() {
        return syncing;
    }

    public static boolean isAutoSync24hEnabled(Context ctx) {
        if (ctx == null) return true;
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE).getBoolean(KEY_AUTO_24H, true);
    }

    public static void setAutoSync24hEnabled(Context ctx, boolean enabled) {
        if (ctx == null) return;
        ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE).edit().putBoolean(KEY_AUTO_24H, enabled).apply();
    }

    public static boolean isBlockGithubInVpn(Context ctx) {
        return BlockStore.isBlockGithubInVpn(ctx);
    }

    public static void setBlockGithubInVpn(Context ctx, boolean enabled) {
        BlockStore.setBlockGithubInVpn(ctx, enabled);
    }

    public static synchronized void unloadFromMemory() {
        malwareHashes = EMPTY;
        unifiedHashes = EMPTY;
        loadedFromDisk = false;
    }

    public static long getLastSyncMs(Context ctx) {
        if (ctx == null) return 0L;
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE).getLong(KEY_LAST_SYNC, 0L);
    }

    public static int getDomainCount(Context ctx) {
        if (ctx == null) return 0;
        if (!loadedFromDisk) ensureLoadedAsync(ctx);
        if (unifiedHashes.length > 0) return unifiedHashes.length;
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_TOTAL_COUNT, 0);
    }

    public static int getMalwareDomainCount(Context ctx) {
        if (ctx == null) return 0;
        if (!loadedFromDisk) ensureLoadedAsync(ctx);
        if (malwareHashes.length > 0) return malwareHashes.length;
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_MALWARE_COUNT, 0);
    }

    public static String getLastSyncFormatted(Context ctx) {
        long ms = getLastSyncMs(ctx);
        if (ms <= 0) return "Never synced";
        return new SimpleDateFormat("MMM dd, HH:mm", Locale.US).format(new Date(ms));
    }

    public static void ensureLoadedAsync(final Context ctx) {
        if (loadedFromDisk || loadingFromDisk || ctx == null) return;
        final Context appCtx = ctx.getApplicationContext();
        loadingFromDisk = true;
        ioExecutor.execute(new Runnable() {
            @Override
            public void run() {
                try {
                    ensureLoaded(appCtx);
                } finally {
                    loadingFromDisk = false;
                }
            }
        });
    }

    public static boolean isLoaded() {
        return loadedFromDisk && !loadingFromDisk;
    }

    public static synchronized void ensureLoaded(Context ctx) {
        if (loadedFromDisk || ctx == null) return;
        if (Looper.myLooper() == Looper.getMainLooper()) {
            ensureLoadedAsync(ctx);
            return;
        }
        loadedFromDisk = true;
        try {
            File filesDir = ctx.getApplicationContext().getFilesDir();
            try { new File(filesDir, LEGACY_MALWARE_TXT).delete(); } catch (Throwable ignored) {}
            try { new File(filesDir, LEGACY_UNIFIED_TXT).delete(); } catch (Throwable ignored) {}

            long[] mal = loadBin(new File(filesDir, MALWARE_BIN_FILE), MAX_MALWARE_DOMAINS);
            long[] uni = loadBin(new File(filesDir, UNIFIED_BIN_FILE), MAX_UNIFIED_DOMAINS);
            if (uni.length == 0 && mal.length > 0) {
                uni = mal;
            }
            malwareHashes = mal;
            unifiedHashes = uni;
        } catch (Throwable t) {
            CrashReporter.logBreadcrumb(ctx, "ThreatFeed load failed: " + t.getClass().getSimpleName());
            malwareHashes = EMPTY;
            unifiedHashes = EMPTY;
        }
    }

    static long domainHash64(String s, int start, int end) {
        long h = 0xcbf29ce484222325L;
        for (int i = start; i < end; i++) {
            char c = s.charAt(i);
            if (c >= 'A' && c <= 'Z') c = (char) (c + 32);
            h ^= (c & 0xFF);
            h *= 0x100000001b3L;
        }
        h ^= (h >>> 33);
        h *= 0xff51afd7ed558ccdL;
        h ^= (h >>> 33);
        h *= 0xc4ceb9fe1a85ec53L;
        h ^= (h >>> 33);
        return h;
    }

    public static boolean isExactMalwareHost(Context ctx, String host) {
        if (host == null || host.isEmpty()) return false;
        ensureLoaded(ctx);
        long[] arr = malwareHashes;
        if (arr.length == 0) return false;
        int end = host.length();
        while (end > 0 && host.charAt(end - 1) == '.') end--;
        if (end <= 0) return false;
        return Arrays.binarySearch(arr, domainHash64(host, 0, end)) >= 0;
    }

    public static boolean isMalwareDomain(Context ctx, String host) {
        ensureLoaded(ctx);
        return matchesHashArray(malwareHashes, host);
    }

    public static boolean isThreatDomain(Context ctx, String host) {
        ensureLoaded(ctx);
        return matchesHashArray(unifiedHashes, host);
    }

    private static boolean matchesHashArray(long[] arr, String host) {
        if (host == null || host.isEmpty() || arr.length == 0) return false;
        int end = host.length();
        while (end > 0 && host.charAt(end - 1) == '.') end--;
        if (end <= 0) return false;
        if (Arrays.binarySearch(arr, domainHash64(host, 0, end)) >= 0) return true;

        int dot = host.indexOf('.');
        while (dot > 0 && dot + 1 < end) {
            int subStart = dot + 1;
            int nextDot = host.indexOf('.', subStart);
            if (nextDot < 0 || nextDot >= end) break;
            if (Arrays.binarySearch(arr, domainHash64(host, subStart, end)) >= 0) return true;
            dot = nextDot;
        }
        return false;
    }

    public static void maybeAutoSync(final Context ctx) {
        if (ctx == null) return;
        final Context appCtx = ctx.getApplicationContext();
        ensureLoadedAsync(appCtx);
        if (!isAutoSync24hEnabled(appCtx)) return;
        long last = getLastSyncMs(appCtx);
        long now = System.currentTimeMillis();
        if (last == 0L || (now - last) >= INTERVAL_24H_MS) {
            syncNowAsync(appCtx, null);
        }
    }

    public static void syncNowAsync(final Context ctx, final SyncListener oneShotCallback) {
        if (ctx == null || syncing) return;
        final Context appCtx = ctx.getApplicationContext();
        syncing = true;
        notifyAllListeners(true, "Syncing GitHub threat feeds...");
        if (oneShotCallback != null) oneShotCallback.onSyncStatus(true, "Syncing GitHub threat feeds...");

        new Thread(new Runnable() {
            @Override
            public void run() {
                String resultMsg = "GitHub sync skipped (offline or timeout)";
                try {
                    long[] malBuf = new long[MAX_MALWARE_DOMAINS];
                    int malCount = 0;
                    int feedsOk = 0;

                    for (String feedUrl : PURE_MALWARE_FEEDS) {
                        if (malCount >= MAX_MALWARE_DOMAINS) break;
                        int added = fetchIntoHashBuffer(feedUrl, malBuf, malCount, MAX_MALWARE_DOMAINS);
                        if (added > 0) {
                            malCount += added;
                            feedsOk++;
                        }
                    }
                    long[] pureMalware = sortAndDedup(malBuf, malCount);
                    malBuf = null;

                    long[] uniBuf = new long[MAX_UNIFIED_DOMAINS];
                    int uniCount = Math.min(pureMalware.length, MAX_UNIFIED_DOMAINS);
                    System.arraycopy(pureMalware, 0, uniBuf, 0, uniCount);

                    for (String feedUrl : AD_TRACKER_FEEDS) {
                        if (uniCount >= MAX_UNIFIED_DOMAINS) break;
                        int added = fetchIntoHashBuffer(feedUrl, uniBuf, uniCount, MAX_UNIFIED_DOMAINS);
                        if (added > 0) {
                            uniCount += added;
                            feedsOk++;
                        }
                    }
                    long[] unified = sortAndDedup(uniBuf, uniCount);
                    uniBuf = null;

                    if (feedsOk > 0 && unified.length > 0) {
                        malwareHashes = pureMalware;
                        unifiedHashes = unified;
                        loadedFromDisk = true;
                        File dir = appCtx.getFilesDir();
                        saveBinAtomic(new File(dir, MALWARE_BIN_FILE), pureMalware);
                        saveBinAtomic(new File(dir, UNIFIED_BIN_FILE), unified);
                        SharedPreferences sp = appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
                        sp.edit()
                                .putLong(KEY_LAST_SYNC, System.currentTimeMillis())
                                .putInt(KEY_MALWARE_COUNT, pureMalware.length)
                                .putInt(KEY_TOTAL_COUNT, unified.length)
                                .apply();
                        resultMsg = "Synced " + pureMalware.length + " malware & " + unified.length + " total rules";
                        CrashReporter.logBreadcrumb(appCtx, "ThreatFeed synced: " + pureMalware.length + "/" + unified.length);
                    }
                } catch (Throwable t) {
                    CrashReporter.logBreadcrumb(appCtx, "ThreatFeed sync error: " + t.getClass().getSimpleName());
                    resultMsg = "Sync paused (low memory or network error)";
                } finally {
                    syncing = false;
                    notifyAllListeners(false, resultMsg);
                    if (oneShotCallback != null) {
                        try { oneShotCallback.onSyncStatus(false, resultMsg); } catch (Throwable ignored) {}
                    }
                }
            }
        }, "SentinelGitHubSync").start();
    }

    private static int fetchIntoHashBuffer(String feedUrl, long[] out, int offset, int maxLen) {
        HttpURLConnection conn = null;
        int added = 0;
        try {
            URL u = new URL(feedUrl);
            conn = (HttpURLConnection) u.openConnection();
            conn.setConnectTimeout(8000);
            conn.setReadTimeout(12000);
            conn.setRequestProperty("User-Agent", "SentinelSecurityApp/2.2");
            if (conn.getResponseCode() == 200) {
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null && (offset + added) < maxLen) {
                        String t = line.trim();
                        if (t.isEmpty() || t.startsWith("#")) continue;
                        int hash = t.indexOf('#');
                        if (hash >= 0) t = t.substring(0, hash).trim();
                        if (t.isEmpty()) continue;

                        String domain;
                        if (t.startsWith("0.0.0.0 ") || t.startsWith("127.0.0.1 ")) {
                            int sp = t.indexOf(' ');
                            domain = t.substring(sp + 1).trim();
                        } else {
                            domain = t;
                        }
                        if (domain.contains(".") && !domain.contains(" ")
                                && !domain.equalsIgnoreCase("localhost")
                                && !domain.equals("0.0.0.0")) {
                            out[offset + added] = domainHash64(domain, 0, domain.length());
                            added++;
                        }
                    }
                }
            }
        } catch (Throwable ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
        return added;
    }

    private static long[] sortAndDedup(long[] buf, int count) {
        if (count <= 0) return EMPTY;
        Arrays.sort(buf, 0, count);
        int unique = 1;
        for (int i = 1; i < count; i++) {
            if (buf[i] != buf[i - 1]) {
                buf[unique++] = buf[i];
            }
        }
        return Arrays.copyOf(buf, unique);
    }

    private static void saveBinAtomic(File target, long[] arr) {
        File tmp = new File(target.getParentFile(), target.getName() + ".tmp");
        try (DataOutputStream dos = new DataOutputStream(new BufferedOutputStream(new FileOutputStream(tmp), 16384))) {
            dos.writeInt(arr.length);
            for (long v : arr) {
                dos.writeLong(v);
            }
            dos.flush();
        } catch (Throwable ignored) {
            try { tmp.delete(); } catch (Throwable ignored2) {}
            return;
        }
        if (!tmp.renameTo(target)) {
            try { target.delete(); tmp.renameTo(target); } catch (Throwable ignored) {}
        }
    }

    private static long[] loadBin(File f, int maxEntries) {
        if (f == null || !f.exists() || f.length() < 4) return EMPTY;
        try (DataInputStream dis = new DataInputStream(new BufferedInputStream(new FileInputStream(f), 16384))) {
            int count = dis.readInt();
            if (count <= 0 || count > maxEntries) return EMPTY;
            long[] arr = new long[count];
            for (int i = 0; i < count; i++) {
                arr[i] = dis.readLong();
            }
            return arr;
        } catch (Throwable ignored) {
            return EMPTY;
        }
    }
}
