package sentinel.org;

import android.app.ActivityManager;
import android.content.Context;
import android.content.Intent;
import android.content.SharedPreferences;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Process;
import android.os.SystemClock;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.FileReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Date;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Multi-process-safe persistent storage, atomic file IPC, live event tracker,
 * and VPN diagnostics telemetry shared cleanly between the UI process ("sentinel.org")
 * and the isolated ultra-lightweight VPN process ("sentinel.org:vpn").
 */
public final class BlockStore {

    public static final String ACTION_VPN_STATE_BROADCAST = "sentinel.org.VPN_STATE_UPDATED";

    private static final String PREFS = "sentinel_block_reach_prefs";
    private static final String KEY_DOMAINS = "blocked_domains";
    private static final String KEY_TOTAL_HITS = "total_blocked_hits";
    private static final String KEY_PRESET_ADS = "preset_ads";
    private static final String KEY_PRESET_MALWARE = "preset_malware";
    private static final String KEY_HIDE_IP = "hide_ip_doh_enabled";

    private static final String CONFIG_FILE = "sentinel_vpn_config.properties";
    private static final String TELEMETRY_FILE = "sentinel_vpn_telemetry.properties";

    public static final String[] ADS_TRACKERS_PRESET = {
            "doubleclick.net",
            "googlesyndication.com",
            "googleadservices.com",
            "adservice.google.com",
            "ads.facebook.com",
            "analytics.tiktok.com",
            "taboola.com",
            "outbrain.com",
            "scorecardresearch.com"
    };

    public static final String[] MALWARE_TEST_PRESET = {
            "malware.testing.google.test",
            "testsafebrowsing.appspot.com",
            "eicar.org"
    };

    public interface Listener {
        void onBlockStateChanged();
    }

    private static final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();
    private static final ArrayDeque<String> recentEvents = new ArrayDeque<>(48);
    private static final Object EVENTS_LOCK = new Object();
    private static final Object CONFIG_LOCK = new Object();
    private static final Object TELEMETRY_LOCK = new Object();

    private static final ConcurrentHashMap<String, Integer> domainHits = new ConcurrentHashMap<>();
    private static final AtomicInteger cachedTotalHits = new AtomicInteger(-1);
    private static final AtomicInteger listsVersion = new AtomicInteger(1);

    // Config cache (loaded from atomic CONFIG_FILE, migrated from SharedPreferences if absent)
    private static volatile boolean configLoaded = false;
    private static volatile Set<String> cachedCustomDomains = Collections.emptySet();
    private static volatile Set<String> cachedActiveBlocked = null;
    private static volatile boolean cachedPresetAds = false;
    private static volatile boolean cachedPresetMalware = false;
    private static volatile boolean cachedBlockGithub = false;
    private static volatile boolean cachedHideIp = false;
    private static volatile boolean cachedWakeLockEnabled = true; // Termux-style keep-alive ON by default
    private static volatile boolean cachedVpnDesired = false;

    // Live VPN diagnostic counters (owned by :vpn, synced to UI via atomic TELEMETRY_FILE)
    private static volatile boolean vpnRunning = false;
    private static volatile boolean wakeLockHeld = false;
    private static volatile int vpnPid = 0;
    private static volatile long vpnRssMb = 0L;
    private static final AtomicInteger vpnRxPackets = new AtomicInteger(0);
    private static final AtomicInteger vpnForwardedOk = new AtomicInteger(0);
    private static final AtomicInteger vpnFailedDns = new AtomicInteger(0);
    private static volatile String vpnLastUpstream = "None";
    private static volatile String vpnLastStatus = "Standby";
    private static volatile String activePrivateDnsHost = "";
    private static volatile String dnsFallbackReason = "";
    private static volatile long lastTelemetryFlushElapsedMs = 0L;

    public static int getListsVersion() {
        return listsVersion.get();
    }

    // ==================== CONFIG LOAD / SAVE (MULTI-PROCESS SAFE) ====================

    private static void ensureConfigLoaded(Context ctx) {
        if (configLoaded || ctx == null) return;
        reloadConfigFromDisk(ctx);
    }

    public static void reloadConfigFromDisk(Context ctx) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            Context appCtx = ctx.getApplicationContext();
            File f = new File(appCtx.getFilesDir(), CONFIG_FILE);
            if (f.exists() && f.length() > 0) {
                Properties p = readProps(f);
                String domStr = p.getProperty("domains", "");
                Set<String> custom = new LinkedHashSet<>();
                if (!domStr.isEmpty()) {
                    for (String part : domStr.split(",")) {
                        String d = normalizeDomain(part);
                        if (!d.isEmpty()) custom.add(d);
                    }
                }
                cachedCustomDomains = Collections.unmodifiableSet(custom);
                cachedPresetAds = "true".equals(p.getProperty("preset_ads", "false"));
                cachedPresetMalware = "true".equals(p.getProperty("preset_malware", "false"));
                cachedBlockGithub = "true".equals(p.getProperty("block_github", "false"));
                cachedHideIp = "true".equals(p.getProperty("hide_ip", "false"));
                cachedWakeLockEnabled = !"false".equals(p.getProperty("wakelock_enabled", "true"));
                cachedVpnDesired = "true".equals(p.getProperty("vpn_desired", "false"));
                rebuildBlockedCacheLocked();
                configLoaded = true;
            } else {
                // One-time migration from v11 SharedPreferences
                SharedPreferences sp = appCtx.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
                SharedPreferences tfSp = appCtx.getSharedPreferences("sentinel_threat_feed_prefs", Context.MODE_PRIVATE);
                Set<String> custom = new LinkedHashSet<>();
                Set<String> old = sp.getStringSet(KEY_DOMAINS, null);
                if (old != null) {
                    for (String s : old) {
                        String d = normalizeDomain(s);
                        if (!d.isEmpty()) custom.add(d);
                    }
                }
                cachedCustomDomains = Collections.unmodifiableSet(custom);
                cachedPresetAds = sp.getBoolean(KEY_PRESET_ADS, false);
                cachedPresetMalware = sp.getBoolean(KEY_PRESET_MALWARE, false);
                cachedBlockGithub = tfSp.getBoolean("block_github_in_vpn", false);
                cachedHideIp = sp.getBoolean(KEY_HIDE_IP, false);
                cachedWakeLockEnabled = true;
                cachedVpnDesired = false;
                rebuildBlockedCacheLocked();
                configLoaded = true;
                persistConfigLocked(appCtx);
            }
        }
    }

    private static void persistConfigLocked(Context ctx) {
        if (ctx == null) return;
        Properties p = new Properties();
        StringBuilder sb = new StringBuilder();
        for (String d : cachedCustomDomains) {
            if (sb.length() > 0) sb.append(',');
            sb.append(d);
        }
        p.setProperty("domains", sb.toString());
        p.setProperty("preset_ads", String.valueOf(cachedPresetAds));
        p.setProperty("preset_malware", String.valueOf(cachedPresetMalware));
        p.setProperty("block_github", String.valueOf(cachedBlockGithub));
        p.setProperty("hide_ip", String.valueOf(cachedHideIp));
        p.setProperty("wakelock_enabled", String.valueOf(cachedWakeLockEnabled));
        p.setProperty("vpn_desired", String.valueOf(cachedVpnDesired));
        writePropsAtomic(new File(ctx.getApplicationContext().getFilesDir(), CONFIG_FILE), p);
    }

    private static void rebuildBlockedCacheLocked() {
        Set<String> all = new HashSet<>(cachedCustomDomains);
        if (cachedPresetAds) Collections.addAll(all, ADS_TRACKERS_PRESET);
        if (cachedPresetMalware) Collections.addAll(all, MALWARE_TEST_PRESET);
        cachedActiveBlocked = Collections.unmodifiableSet(all);
    }

    // ==================== TELEMETRY SYNC (VPN -> UI) ====================

    public static void publishTelemetry(Context ctx, boolean forceImmediate) {
        if (ctx == null) return;
        long nowElapsed = SystemClock.elapsedRealtime();
        long minInterval = FirewallEngine.isBatterySaverMode(ctx) ? 4000L : 1200L;
        if (!forceImmediate && (nowElapsed - lastTelemetryFlushElapsedMs) < minInterval) {
            return;
        }
        lastTelemetryFlushElapsedMs = nowElapsed;

        synchronized (TELEMETRY_LOCK) {
            vpnPid = Process.myPid();
            vpnRssMb = readCurrentProcessRssMb();
            Properties p = new Properties();
            p.setProperty("vpn_running", String.valueOf(vpnRunning));
            p.setProperty("wakelock_held", String.valueOf(wakeLockHeld));
            p.setProperty("vpn_pid", String.valueOf(vpnPid));
            p.setProperty("vpn_rss_mb", String.valueOf(vpnRssMb));
            p.setProperty("rx", String.valueOf(vpnRxPackets.get()));
            p.setProperty("ok", String.valueOf(vpnForwardedOk.get()));
            p.setProperty("fail", String.valueOf(vpnFailedDns.get()));
            p.setProperty("upstream", vpnLastUpstream != null ? vpnLastUpstream : "None");
            p.setProperty("status", vpnLastStatus != null ? vpnLastStatus : "Standby");
            p.setProperty("private_dns", activePrivateDnsHost != null ? activePrivateDnsHost : "");
            p.setProperty("fallback_reason", dnsFallbackReason != null ? dnsFallbackReason : "");
            int hits = cachedTotalHits.get();
            if (hits >= 0) p.setProperty("total_hits", String.valueOf(hits));

            StringBuilder dh = new StringBuilder();
            for (Map.Entry<String, Integer> e : domainHits.entrySet()) {
                if (dh.length() > 0) dh.append(';');
                dh.append(e.getKey()).append('=').append(e.getValue());
            }
            p.setProperty("domain_hits", dh.toString());

            StringBuilder ev = new StringBuilder();
            synchronized (EVENTS_LOCK) {
                for (String line : recentEvents) {
                    if (ev.length() > 0) ev.append('\n');
                    ev.append(line);
                }
            }
            p.setProperty("recent_events", ev.toString());

            writePropsAtomic(new File(ctx.getApplicationContext().getFilesDir(), TELEMETRY_FILE), p);
        }

        // Notify UI process immediately
        try {
            Intent b = new Intent(ACTION_VPN_STATE_BROADCAST);
            b.setPackage(ctx.getPackageName());
            ctx.getApplicationContext().sendBroadcast(b);
        } catch (Throwable ignored) {}
    }

    /**
     * Called by MainActivity (UI process) on resume and whenever ACTION_VPN_STATE_BROADCAST arrives.
     */
    public static void syncFromDisk(Context ctx) {
        if (ctx == null) return;
        reloadConfigFromDisk(ctx);
        synchronized (TELEMETRY_LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), TELEMETRY_FILE);
            if (!f.exists() || f.length() == 0) return;
            Properties p = readProps(f);
            boolean fileRunning = "true".equals(p.getProperty("vpn_running", "false"));
            int pid = parseIntSafe(p.getProperty("vpn_pid", "0"), 0);
            // Verify :vpn is actually alive using Android-native IPC/ActivityManager (never /proc which fails on Android 16 hidepid)
            if (fileRunning && !isVpnProcessAlive(ctx, pid)) {
                fileRunning = false;
            }
            vpnRunning = fileRunning;
            wakeLockHeld = fileRunning && "true".equals(p.getProperty("wakelock_held", "false"));
            vpnPid = pid;
            vpnRssMb = parseLongSafe(p.getProperty("vpn_rss_mb", "0"), 0L);
            vpnRxPackets.set(parseIntSafe(p.getProperty("rx", "0"), 0));
            vpnForwardedOk.set(parseIntSafe(p.getProperty("ok", "0"), 0));
            vpnFailedDns.set(parseIntSafe(p.getProperty("fail", "0"), 0));
            vpnLastUpstream = p.getProperty("upstream", "None");
            vpnLastStatus = fileRunning ? p.getProperty("status", "TUN Active")
                    : ("Standby".equals(p.getProperty("status", "Standby")) ? "Standby" : p.getProperty("status", "Standby"));
            activePrivateDnsHost = p.getProperty("private_dns", "");
            dnsFallbackReason = p.getProperty("fallback_reason", "");

            int fileHits = parseIntSafe(p.getProperty("total_hits", "-1"), -1);
            if (fileHits >= 0) cachedTotalHits.set(fileHits);

            String dh = p.getProperty("domain_hits", "");
            domainHits.clear();
            if (!dh.isEmpty()) {
                for (String item : dh.split(";")) {
                    int eq = item.indexOf('=');
                    if (eq > 0 && eq < item.length() - 1) {
                        domainHits.put(item.substring(0, eq), parseIntSafe(item.substring(eq + 1), 0));
                    }
                }
            }

            String ev = p.getProperty("recent_events", "");
            synchronized (EVENTS_LOCK) {
                recentEvents.clear();
                if (!ev.isEmpty()) {
                    for (String line : ev.split("\n")) {
                        if (!line.isEmpty()) recentEvents.addLast(line);
                    }
                }
            }
            listsVersion.incrementAndGet();
        }
    }

    private static boolean isVpnProcessAlive(Context ctx, int expectedPid) {
        if (ctx == null) return true;
        // If called from inside :vpn itself, check locally
        if (SentinelApplication.isVpnProcess(ctx)) {
            return BlockReachVpnService.isLocallyRunning();
        }
        try {
            ActivityManager am = (ActivityManager) ctx.getApplicationContext().getSystemService(Context.ACTIVITY_SERVICE);
            if (am != null) {
                List<ActivityManager.RunningAppProcessInfo> procs = am.getRunningAppProcesses();
                if (procs != null && !procs.isEmpty()) {
                    for (ActivityManager.RunningAppProcessInfo p : procs) {
                        if (p == null) continue;
                        if ((expectedPid > 0 && p.pid == expectedPid)
                                || (p.processName != null && p.processName.endsWith(":vpn"))) {
                            return true;
                        }
                    }
                    // :vpn process is definitely not running; double-check if an active VPN transport exists
                    return hasActiveVpnTransport(ctx);
                }
            }
        } catch (Throwable ignored) {}
        return hasActiveVpnTransport(ctx);
    }

    private static boolean hasActiveVpnTransport(Context ctx) {
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getApplicationContext().getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return true;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                Network[] nets = cm.getAllNetworks();
                if (nets != null) {
                    for (Network n : nets) {
                        NetworkCapabilities nc = cm.getNetworkCapabilities(n);
                        if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                            return true;
                        }
                    }
                }
                return false;
            }
        } catch (Throwable ignored) {}
        return true;
    }

    public static long readCurrentProcessRssMb() {
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/status"))) {
            String line;
            while ((line = br.readLine()) != null) {
                if (line.startsWith("VmRSS:")) {
                    String num = line.replaceAll("[^0-9]", "");
                    if (!num.isEmpty()) {
                        return Long.parseLong(num) / 1024L;
                    }
                    break;
                }
            }
        } catch (Throwable ignored) {}
        return 0L;
    }

    // ==================== TELEMETRY MUTATORS ====================

    public static void resetVpnTelemetry() {
        vpnRxPackets.set(0);
        vpnForwardedOk.set(0);
        vpnFailedDns.set(0);
        vpnLastUpstream = "None";
    }

    public static void incVpnRx() {
        vpnRxPackets.incrementAndGet();
    }

    public static void recordVpnForwardOk(Context ctx, String upstreamLabel) {
        int n = vpnForwardedOk.incrementAndGet();
        if (upstreamLabel != null) vpnLastUpstream = upstreamLabel;
        if (n == 1 || n % 10 == 0) {
            publishTelemetry(ctx, n == 1);
            notifyListeners();
        }
    }

    public static void recordVpnForwardOk(String upstreamLabel) {
        int n = vpnForwardedOk.incrementAndGet();
        if (upstreamLabel != null) vpnLastUpstream = upstreamLabel;
        if (n == 1 || n % 10 == 0) notifyListeners();
    }

    public static void recordVpnForwardFail(Context ctx, String reason) {
        vpnFailedDns.incrementAndGet();
        if (reason != null) vpnLastStatus = reason;
        publishTelemetry(ctx, true);
        notifyListeners();
    }

    public static void recordVpnForwardFail(String reason) {
        vpnFailedDns.incrementAndGet();
        if (reason != null) vpnLastStatus = reason;
        notifyListeners();
    }

    public static void setVpnDiagnosticStatus(Context ctx, String status) {
        vpnLastStatus = status == null ? "" : status;
        publishTelemetry(ctx, true);
        notifyListeners();
    }

    public static void setVpnDiagnosticStatus(String status) {
        vpnLastStatus = status == null ? "" : status;
        notifyListeners();
    }

    public static void setActivePrivateDnsHost(Context ctx, String host) {
        String next = host == null ? "" : host.trim();
        if (!next.equals(activePrivateDnsHost)) {
            activePrivateDnsHost = next;
            publishTelemetry(ctx, true);
            notifyListeners();
        }
    }

    public static void setActivePrivateDnsHost(String host) {
        String next = host == null ? "" : host.trim();
        if (!next.equals(activePrivateDnsHost)) {
            activePrivateDnsHost = next;
            notifyListeners();
        }
    }

    public static String getActivePrivateDnsHost() {
        return activePrivateDnsHost;
    }

    public static int getVpnRxCount() { return vpnRxPackets.get(); }
    public static int getVpnOkCount() { return vpnForwardedOk.get(); }
    public static int getVpnFailCount() { return vpnFailedDns.get(); }
    public static String getVpnLastUpstream() { return vpnLastUpstream != null ? vpnLastUpstream : "None"; }

    public static long getVpnRssMb() {
        return vpnRssMb;
    }

    public static boolean isWakeLockHeld() {
        return wakeLockHeld;
    }

    public static void setWakeLockHeld(Context ctx, boolean held) {
        wakeLockHeld = held;
        publishTelemetry(ctx, true);
        notifyListeners();
    }

    public static String getVpnDiagnosticsLine() {
        if (!vpnRunning) {
            return vpnLastStatus.isEmpty() ? "Standby" : vpnLastStatus;
        }
        StringBuilder sb = new StringBuilder();
        sb.append("RX ").append(vpnRxPackets.get())
                .append("  •  OK ").append(vpnForwardedOk.get())
                .append("  •  Fail ").append(vpnFailedDns.get())
                .append("  •  Via ").append(vpnLastUpstream);
        if (vpnRssMb > 0) {
            sb.append("  •  ").append(vpnRssMb).append("MB :vpn");
        }
        sb.append(wakeLockHeld ? "  •  WakeLock ON" : "  •  WakeLock OFF");
        return sb.toString();
    }

    public static void addListener(Listener l) {
        if (l != null && !listeners.contains(l)) listeners.add(l);
    }

    public static void removeListener(Listener l) {
        listeners.remove(l);
    }

    public static void notifyListeners() {
        for (Listener l : listeners) {
            try { l.onBlockStateChanged(); } catch (Throwable ignored) {}
        }
    }

    public static boolean isVpnRunning() {
        return vpnRunning;
    }

    public static void setVpnRunning(Context ctx, boolean running) {
        vpnRunning = running;
        if (!running) wakeLockHeld = false;
        publishTelemetry(ctx, true);
        notifyListeners();
    }

    public static void setVpnRunning(boolean running) {
        vpnRunning = running;
        if (!running) wakeLockHeld = false;
        notifyListeners();
    }

    // ==================== CONFIG ACCESSORS ====================

    public static boolean isWakeLockEnabled(Context ctx) {
        if (ctx != null) {
            synchronized (CONFIG_LOCK) {
                ensureConfigLoaded(ctx);
                return cachedWakeLockEnabled;
            }
        }
        return cachedWakeLockEnabled;
    }

    public static void setWakeLockEnabled(Context ctx, boolean enabled) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            cachedWakeLockEnabled = enabled;
            persistConfigLocked(ctx);
        }
        notifyListeners();
    }

    public static boolean isVpnDesired(Context ctx) {
        ensureConfigLoaded(ctx);
        return cachedVpnDesired;
    }

    public static void setVpnDesired(Context ctx, boolean desired) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            cachedVpnDesired = desired;
            persistConfigLocked(ctx);
        }
    }

    public static boolean isBlockGithubInVpn(Context ctx) {
        ensureConfigLoaded(ctx);
        return cachedBlockGithub;
    }

    public static void setBlockGithubInVpn(Context ctx, boolean enabled) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            cachedBlockGithub = enabled;
            persistConfigLocked(ctx);
        }
        notifyListeners();
    }

    public static boolean isHideIpEnabled(Context ctx) {
        ensureConfigLoaded(ctx);
        return cachedHideIp;
    }

    public static void setHideIpEnabled(Context ctx, boolean enabled) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            cachedHideIp = enabled;
            persistConfigLocked(ctx);
        }
        notifyListeners();
    }

    public static String normalizeDomain(String raw) {
        if (raw == null) return "";
        String s = raw.trim().toLowerCase(Locale.US);
        s = s.replaceFirst("^https?://", "");
        s = s.replaceFirst("^www\\.", "");
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        int query = s.indexOf('?');
        if (query >= 0) s = s.substring(0, query);
        int colon = s.indexOf(':');
        if (colon >= 0) s = s.substring(0, colon);
        while (s.startsWith(".")) s = s.substring(1);
        while (s.endsWith(".")) s = s.substring(0, s.length() - 1);
        if (!s.contains(".") || s.contains(" ")) return "";
        return s;
    }

    public static List<String> getCustomDomains(Context ctx) {
        ensureConfigLoaded(ctx);
        List<String> list = new ArrayList<>(cachedCustomDomains);
        Collections.sort(list);
        return list;
    }

    public static boolean addDomain(Context ctx, String raw) {
        if (ctx == null) return false;
        String domain = normalizeDomain(raw);
        if (domain.isEmpty()) return false;
        boolean added;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            Set<String> next = new LinkedHashSet<>(cachedCustomDomains);
            added = next.add(domain);
            cachedCustomDomains = Collections.unmodifiableSet(next);
            rebuildBlockedCacheLocked();
            persistConfigLocked(ctx);
        }
        listsVersion.incrementAndGet();
        notifyListeners();
        return added;
    }

    public static void removeDomain(Context ctx, String domain) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            Set<String> next = new LinkedHashSet<>(cachedCustomDomains);
            next.remove(domain);
            cachedCustomDomains = Collections.unmodifiableSet(next);
            rebuildBlockedCacheLocked();
            persistConfigLocked(ctx);
        }
        listsVersion.incrementAndGet();
        notifyListeners();
    }

    public static boolean isAdsPresetEnabled(Context ctx) {
        ensureConfigLoaded(ctx);
        return cachedPresetAds;
    }

    public static void setAdsPresetEnabled(Context ctx, boolean enabled) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            cachedPresetAds = enabled;
            rebuildBlockedCacheLocked();
            persistConfigLocked(ctx);
        }
        listsVersion.incrementAndGet();
        notifyListeners();
    }

    public static boolean isMalwarePresetEnabled(Context ctx) {
        ensureConfigLoaded(ctx);
        return cachedPresetMalware;
    }

    public static void setMalwarePresetEnabled(Context ctx, boolean enabled) {
        if (ctx == null) return;
        synchronized (CONFIG_LOCK) {
            ensureConfigLoaded(ctx);
            cachedPresetMalware = enabled;
            rebuildBlockedCacheLocked();
            persistConfigLocked(ctx);
        }
        listsVersion.incrementAndGet();
        notifyListeners();
    }

    public static Set<String> getAllActiveBlockedDomains(Context ctx) {
        ensureConfigLoaded(ctx);
        Set<String> cached = cachedActiveBlocked;
        if (cached != null) return cached;
        synchronized (CONFIG_LOCK) {
            rebuildBlockedCacheLocked();
            return cachedActiveBlocked;
        }
    }

    public static boolean isDomainBlocked(Context ctx, String queryHost) {
        if (ctx == null || queryHost == null || queryHost.isEmpty()) return false;
        String q = queryHost.toLowerCase(Locale.US);
        while (q.endsWith(".")) q = q.substring(0, q.length() - 1);
        Set<String> blocked = getAllActiveBlockedDomains(ctx);
        if (!blocked.isEmpty()) {
            if (blocked.contains(q)) return true;
            int dot = q.indexOf('.');
            while (dot > 0 && dot < q.length() - 1) {
                String parent = q.substring(dot + 1);
                if (!parent.contains(".")) break;
                if (blocked.contains(parent)) return true;
                dot = q.indexOf('.', dot + 1);
            }
        }
        if (isBlockGithubInVpn(ctx) && ThreatFeedManager.isThreatDomain(ctx, q)) {
            return true;
        }
        return false;
    }

    public static void recordBlockedHit(Context ctx, String domain, String reason) {
        if (ctx == null) return;
        int cur = cachedTotalHits.get();
        if (cur < 0) {
            cur = ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_TOTAL_HITS, 0);
            cachedTotalHits.compareAndSet(-1, cur);
        }
        int nextTotal = cachedTotalHits.incrementAndGet();
        ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit().putInt(KEY_TOTAL_HITS, nextTotal).apply();

        String norm = normalizeDomain(domain);
        if (!norm.isEmpty()) {
            Integer prev = domainHits.get(norm);
            domainHits.put(norm, prev == null ? 1 : prev + 1);
        }

        String ts = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        String cat = DomainIntelEngine.shortCategoryTag(ctx, domain);
        String line = ts + "  BLOCKED  " + domain + "  [" + cat + " · " + reason + "]";
        synchronized (EVENTS_LOCK) {
            recentEvents.addFirst(line);
            while (recentEvents.size() > 80) {
                recentEvents.removeLast();
            }
        }
        listsVersion.incrementAndGet();
        publishTelemetry(ctx, true);
        notifyListeners();
    }

    public static void recordAllowedQuery(Context ctx, String domain, String qtypeLabel, String upstreamLabel) {
        if (ctx == null || domain == null || domain.isEmpty()) return;
        String ts = new SimpleDateFormat("HH:mm:ss", Locale.US).format(new Date());
        String line = ts + "  ALLOW  " + domain + "  [" + qtypeLabel + " · " + upstreamLabel + "]";
        synchronized (EVENTS_LOCK) {
            recentEvents.addFirst(line);
            while (recentEvents.size() > 80) {
                recentEvents.removeLast();
            }
        }
        listsVersion.incrementAndGet();
        publishTelemetry(ctx, false);
        notifyListeners();
    }

    public static void setDnsFallbackReason(Context ctx, String reason) {
        String next = reason == null ? "" : reason;
        if (!next.equals(dnsFallbackReason)) {
            dnsFallbackReason = next;
            publishTelemetry(ctx, true);
        }
    }

    public static String getDnsFallbackReason() {
        return dnsFallbackReason == null ? "" : dnsFallbackReason;
    }

    public static int getTotalBlockedHits(Context ctx) {
        int cur = cachedTotalHits.get();
        if (cur >= 0) return cur;
        if (ctx == null) return 0;
        int val = ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE).getInt(KEY_TOTAL_HITS, 0);
        cachedTotalHits.compareAndSet(-1, val);
        return val;
    }

    public static int getHitsForDomain(String domain) {
        if (domain == null) return 0;
        Integer v = domainHits.get(domain);
        return v == null ? 0 : v;
    }

    public static List<String> getRecentEvents() {
        synchronized (EVENTS_LOCK) {
            return new ArrayList<>(recentEvents);
        }
    }

    public static void clearRecentEvents() {
        clearRecentEvents(null);
    }

    public static void clearRecentEvents(Context ctx) {
        synchronized (EVENTS_LOCK) {
            recentEvents.clear();
        }
        if (ctx != null) {
            synchronized (TELEMETRY_LOCK) {
                File f = new File(ctx.getApplicationContext().getFilesDir(), TELEMETRY_FILE);
                if (f.exists() && f.length() > 0) {
                    Properties p = readProps(f);
                    p.setProperty("recent_events", "");
                    writePropsAtomic(f, p);
                }
            }
        }
        listsVersion.incrementAndGet();
        notifyListeners();
    }

    // ==================== ATOMIC PROPERTIES IO ====================

    private static Properties readProps(File f) {
        Properties p = new Properties();
        try (InputStreamReader isr = new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8)) {
            p.load(isr);
        } catch (Throwable ignored) {}
        return p;
    }

    private static void writePropsAtomic(File target, Properties p) {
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

    private static int parseIntSafe(String s, int def) {
        try { return Integer.parseInt(s.trim()); } catch (Throwable e) { return def; }
    }

    private static long parseLongSafe(String s, long def) {
        try { return Long.parseLong(s.trim()); } catch (Throwable e) { return def; }
    }
}
