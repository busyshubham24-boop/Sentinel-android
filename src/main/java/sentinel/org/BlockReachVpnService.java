package sentinel.org;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.VpnService;
import android.os.Build;
import android.net.wifi.WifiManager;
import android.os.ParcelFileDescriptor;
import android.os.PowerManager;
import android.os.SystemClock;
import android.system.OsConstants;
import java.io.ByteArrayOutputStream;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.HttpURLConnection;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.URL;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Dual-stack (IPv4 + IPv6) rootless on-device Block Reach VPN service.
 *
 * Runs inside its own isolated ultra-lightweight process (":vpn") so Chromium/WebView
 * and UI memory (~180+ MB RSS) can never bloat or trigger OEM kills of the VPN:
 *  - Termux-style PARTIAL_WAKE_LOCK with one-tap notification & UI toggle
 *  - Hardened FOREGROUND_SERVICE_IMMEDIATE notification with Kill VPN & WakeLock actions
 *  - Self-healing AlarmManager watchdog + onTaskRemoved preservation
 *  - Compact 2..6 thread DNS pool & 256-entry DNS cache for ~18-25 MB steady-state RSS
 */
public class BlockReachVpnService extends VpnService {

    public static final String ACTION_START = "sentinel.org.BLOCK_REACH_START";
    public static final String ACTION_STOP = "sentinel.org.BLOCK_REACH_STOP";
    public static final String ACTION_RELOAD = "sentinel.org.BLOCK_REACH_RELOAD";
    public static final String ACTION_TOGGLE_WAKELOCK = "sentinel.org.BLOCK_REACH_TOGGLE_WAKELOCK";

    private static final String CHANNEL_ID = "sentinel_block_reach_ch";
    private static final int NOTIF_ID = 2026;

    // Virtual TUN interface addresses & DNS sinkhole IPs (IPv4 + IPv6)
    private static final String VPN_ADDR_V4 = "10.88.0.1";
    private static final String VPN_DNS_V4 = "10.88.0.2";
    private static final String VPN_ADDR_V6 = "fd88:10::1";
    private static final String VPN_DNS_V6 = "fd88:10::2";

    private static final long DNS_CACHE_TTL_MS = 45_000L;
    private static final int DNS_CACHE_MAX = 256;

    private static final class CachedDns {
        final byte[] payload;
        final long expiresAtMs;

        CachedDns(byte[] payload, long expiresAtMs) {
            this.payload = payload;
            this.expiresAtMs = expiresAtMs;
        }
    }

    private static final class UpstreamResult {
        final byte[] payload;
        final String label;

        UpstreamResult(byte[] payload, String label) {
            this.payload = payload;
            this.label = label;
        }
    }

    private static final ConcurrentHashMap<String, CachedDns> dnsCache = new ConcurrentHashMap<>();
    private static volatile boolean locallyRunning = false;

    public static void clearDnsCache() {
        dnsCache.clear();
    }

    public static boolean isLocallyRunning() {
        return locallyRunning;
    }

    private final AtomicInteger sessionGen = new AtomicInteger(0);
    private volatile boolean running = false;
    private ParcelFileDescriptor tunInterface;
    private Thread readerThread;
    private ExecutorService dnsPool;
    private PowerManager.WakeLock keepAliveWakeLock;
    private WifiManager.WifiLock keepAliveWifiLock;
    private volatile Network activeUnderlyingNetwork = null;
    private volatile List<InetAddress> discoveredDnsServers = new ArrayList<>();
    private ConnectivityManager.NetworkCallback networkCallback;

    @Override
    public void onCreate() {
        super.onCreate();
        CrashReporter.install(this);
        BlockStore.reloadConfigFromDisk(this);
        FirewallEngine.reloadFromDisk(this);
        FirewallEngine.applyScheduleIfDue(this);
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent != null ? intent.getAction() : ACTION_START;

        if (ACTION_STOP.equals(action)) {
            CrashReporter.logBreadcrumb(this, "VPN ACTION_STOP");
            BlockStore.setVpnDesired(this, false);
            VpnWatchdogReceiver.cancelWatchdog(this);
            sessionGen.incrementAndGet();
            stopVpnInternal();
            BlockStore.setVpnDiagnosticStatus(this, "Standby");
            stopForegroundSafely();
            stopSelf();
            return START_NOT_STICKY;
        }

        if (ACTION_RELOAD.equals(action)) {
            BlockStore.reloadConfigFromDisk(this);
        FirewallEngine.reloadFromDisk(this);
        FirewallEngine.applyScheduleIfDue(this);
            dnsCache.clear();
            if (running) {
                if (BlockStore.isWakeLockEnabled(this)) acquireKeepAliveWakeLock();
                else releaseKeepAliveWakeLock();
                if (BlockStore.isBlockGithubInVpn(this)) {
                    ThreatFeedManager.ensureLoadedAsync(this);
                } else {
                    ThreatFeedManager.unloadFromMemory();
                }
                updateNotification();
                BlockStore.publishTelemetry(this, true);
            } else {
                stopSelf();
            }
            return START_STICKY;
        }

        // Default: ACTION_START or OS Always-On VPN / START_STICKY null-intent restart
        BlockStore.reloadConfigFromDisk(this);
        FirewallEngine.reloadFromDisk(this);
        FirewallEngine.applyScheduleIfDue(this);
        BlockStore.setVpnDesired(this, true);
        startForegroundNotification();
        startVpn();
        VpnWatchdogReceiver.scheduleWatchdog(this, 5L * 60L * 1000L);
        return START_STICKY;
    }

    @Override
    public void onTaskRemoved(Intent rootIntent) {
        // User swiped MainActivity from Recents: keep :vpn alive and arm fast safety watchdog
        if (running && BlockStore.isVpnDesired(this)) {
            VpnWatchdogReceiver.scheduleWatchdog(this, 10_000L);
        }
        super.onTaskRemoved(rootIntent);
    }

    private synchronized void acquireKeepAliveWakeLock() {
        try {
            if (keepAliveWakeLock == null) {
                PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
                if (pm != null) {
                    keepAliveWakeLock = pm.newWakeLock(PowerManager.PARTIAL_WAKE_LOCK, "Sentinel:BlockReachKeepAlive");
                    keepAliveWakeLock.setReferenceCounted(false);
                }
            }
            if (keepAliveWakeLock != null && !keepAliveWakeLock.isHeld()) {
                keepAliveWakeLock.acquire();
                BlockStore.setWakeLockHeld(this, true);
                CrashReporter.logBreadcrumb(this, "VPN permanent WakeLock acquired");
            }
        } catch (Throwable t) {
            CrashReporter.logBreadcrumb(this, "WakeLock acquire failed: " + t.getClass().getSimpleName());
        }
        try {
            if (keepAliveWifiLock == null) {
                WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
                if (wm != null) {
                    int mode = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
                            ? WifiManager.WIFI_MODE_FULL_LOW_LATENCY
                            : WifiManager.WIFI_MODE_FULL_HIGH_PERF;
                    keepAliveWifiLock = wm.createWifiLock(mode, "Sentinel:BlockReachWifiLock");
                    keepAliveWifiLock.setReferenceCounted(false);
                }
            }
            if (keepAliveWifiLock != null && !keepAliveWifiLock.isHeld()) {
                keepAliveWifiLock.acquire();
            }
        } catch (Throwable ignored) {}
    }

    private synchronized void releaseKeepAliveWakeLock() {
        try {
            if (keepAliveWakeLock != null && keepAliveWakeLock.isHeld()) {
                keepAliveWakeLock.release();
            }
        } catch (Throwable ignored) {}
        try {
            if (keepAliveWifiLock != null && keepAliveWifiLock.isHeld()) {
                keepAliveWifiLock.release();
            }
        } catch (Throwable ignored) {}
        BlockStore.setWakeLockHeld(this, false);
    }

    private void registerUnderlyingNetworkTracker() {
        unregisterUnderlyingNetworkTracker();
        try {
            final ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
            if (cm == null) return;

            refreshUnderlyingNetworkSnapshot(cm);

            NetworkRequest req = new NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build();

            networkCallback = new ConnectivityManager.NetworkCallback() {
                @Override
                public void onAvailable(Network network) {
                    activeUnderlyingNetwork = network;
                    updateDnsFromNetwork(cm, network);
                    dnsCache.clear();
                    evaluateWifiTriggerFromSystem();
                }

                @Override
                public void onCapabilitiesChanged(Network network, NetworkCapabilities nc) {
                    activeUnderlyingNetwork = network;
                    if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
                        evaluateWifiTriggerFromSystem();
                    }
                }

                @Override
                public void onLinkPropertiesChanged(Network network, LinkProperties linkProperties) {
                    activeUnderlyingNetwork = network;
                    extractDnsFromLinkProperties(linkProperties);
                }

                @Override
                public void onLost(Network network) {
                    if (network != null && network.equals(activeUnderlyingNetwork)) {
                        activeUnderlyingNetwork = null;
                        refreshUnderlyingNetworkSnapshot(cm);
                        dnsCache.clear();
                    }
                }
            };
            cm.registerNetworkCallback(req, networkCallback);
        } catch (Throwable t) {
            CrashReporter.logBreadcrumb(this, "VPN NetworkCallback error: " + t.getClass().getSimpleName());
        }
    }

    private void evaluateWifiTriggerFromSystem() {
        try {
            if (!FirewallEngine.isWifiTriggerEnabled(this)) return;
            WifiManager wm = (WifiManager) getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                android.net.wifi.WifiInfo info = wm.getConnectionInfo();
                if (info != null && info.getSSID() != null) {
                    FirewallEngine.applyWifiTriggerIfMatched(this, info.getSSID());
                }
            }
        } catch (Throwable ignored) {}
    }

    private void unregisterUnderlyingNetworkTracker() {
        ConnectivityManager.NetworkCallback cb = networkCallback;
        networkCallback = null;
        if (cb != null) {
            try {
                ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                if (cm != null) cm.unregisterNetworkCallback(cb);
            } catch (Throwable ignored) {}
        }
    }

    private void refreshUnderlyingNetworkSnapshot(ConnectivityManager cm) {
        try {
            Network best = null;
            Network active = Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? cm.getActiveNetwork() : null;
            if (active != null && isUsableUnderlying(cm, active)) {
                best = active;
            }
            if (best == null) {
                Network[] all = cm.getAllNetworks();
                if (all != null) {
                    for (Network n : all) {
                        if (isUsableUnderlying(cm, n)) {
                            best = n;
                            break;
                        }
                    }
                }
            }
            activeUnderlyingNetwork = best;
            if (best != null) {
                updateDnsFromNetwork(cm, best);
            }
        } catch (Throwable ignored) {}
    }

    private boolean isUsableUnderlying(ConnectivityManager cm, Network n) {
        try {
            NetworkCapabilities nc = cm.getNetworkCapabilities(n);
            return nc != null
                    && nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    && nc.hasCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN);
        } catch (Throwable e) {
            return false;
        }
    }

    private void updateDnsFromNetwork(ConnectivityManager cm, Network n) {
        try {
            LinkProperties lp = cm.getLinkProperties(n);
            extractDnsFromLinkProperties(lp);
        } catch (Throwable ignored) {}
    }

    private void extractDnsFromLinkProperties(LinkProperties lp) {
        if (lp == null) return;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                String privHost = lp.isPrivateDnsActive() ? lp.getPrivateDnsServerName() : "";
                BlockStore.setActivePrivateDnsHost(this, privHost != null ? privHost : "");
            } catch (Throwable ignored) {}
        }
        if (lp.getDnsServers() == null) return;
        List<InetAddress> ipv4 = new ArrayList<>();
        List<InetAddress> ipv6 = new ArrayList<>();
        for (InetAddress addr : lp.getDnsServers()) {
            String host = addr.getHostAddress();
            if (host == null) continue;
            if (host.startsWith("10.88.") || host.startsWith("127.") || host.equals("::1")
                    || host.startsWith("fd88:10:") || addr.isLinkLocalAddress()) {
                continue;
            }
            if (addr instanceof Inet4Address) {
                ipv4.add(addr);
            } else {
                ipv6.add(addr);
            }
        }
        List<InetAddress> merged = new ArrayList<>(ipv4.size() + ipv6.size());
        merged.addAll(ipv4);
        merged.addAll(ipv6);
        if (!merged.isEmpty()) {
            discoveredDnsServers = merged;
        }
    }

    private synchronized void startVpn() {
        final int myGen = sessionGen.incrementAndGet();
        stopVpnInternal();

        if (BlockStore.isBlockGithubInVpn(this)) {
            ThreatFeedManager.ensureLoadedAsync(this);
        }
        registerUnderlyingNetworkTracker();
        dnsCache.clear();
        BlockStore.resetVpnTelemetry();
        running = true;
        locallyRunning = true;
        acquireKeepAliveWakeLock();
        updateNotification();
        BlockStore.setVpnDiagnosticStatus(this, "Starting TUN...");
        BlockStore.setVpnRunning(this, true);
        CrashReporter.logBreadcrumb(this, "VPN starting gen=" + myGen
                + " (:vpn RSS=" + BlockStore.readCurrentProcessRssMb() + "MB, DNS=" + discoveredDnsServers.size() + ")");

        // Compact 2..6 thread pool keeps native thread stacks minimal (~1MB saved per thread)
        ThreadPoolExecutor pool = new ThreadPoolExecutor(
                2,
                6,
                15L,
                TimeUnit.SECONDS,
                new ArrayBlockingQueue<Runnable>(64),
                new ThreadPoolExecutor.DiscardOldestPolicy()
        );
        pool.allowCoreThreadTimeOut(true);
        dnsPool = pool;

        readerThread = new Thread(new Runnable() {
            @Override
            public void run() {
                runVpnLoop(myGen);
            }
        }, "SentinelBlockReachVpn-" + myGen);
        readerThread.start();
    }

    private synchronized void stopVpnInternal() {
        running = false;
        locallyRunning = false;
        releaseKeepAliveWakeLock();
        BlockStore.setVpnRunning(this, false);
        unregisterUnderlyingNetworkTracker();
        try {
            if (tunInterface != null) {
                tunInterface.close();
                tunInterface = null;
            }
        } catch (Throwable ignored) {}
        if (readerThread != null) {
            readerThread.interrupt();
            readerThread = null;
        }
        if (dnsPool != null) {
            try { dnsPool.shutdownNow(); } catch (Throwable ignored) {}
            dnsPool = null;
        }
    }

    @Override
    public void onRevoke() {
        CrashReporter.logBreadcrumb(this, "VPN revoked by OS");
        BlockStore.setVpnDesired(this, false);
        VpnWatchdogReceiver.cancelWatchdog(this);
        sessionGen.incrementAndGet();
        stopVpnInternal();
        BlockStore.setVpnDiagnosticStatus(this, "Revoked by system");
        stopForegroundSafely();
        stopSelf();
        super.onRevoke();
    }

    @Override
    public void onDestroy() {
        sessionGen.incrementAndGet();
        stopVpnInternal();
        super.onDestroy();
    }

    private void stopForegroundSafely() {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } else {
                stopForeground(true);
            }
        } catch (Throwable ignored) {}
    }

    private Notification buildNotification() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            NotificationChannel ch = new NotificationChannel(
                    CHANNEL_ID, "Sentinel Block Reach", NotificationManager.IMPORTANCE_LOW);
            ch.setDescription("Active rootless DNS firewall with Termux-style WakeLock & Kill VPN control");
            ch.setLockscreenVisibility(Notification.VISIBILITY_PUBLIC);
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.createNotificationChannel(ch);
        }

        int piFlags = PendingIntent.FLAG_UPDATE_CURRENT |
                (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? PendingIntent.FLAG_IMMUTABLE : 0);

        Intent openIntent = new Intent(this, MainActivity.class);
        PendingIntent openPi = PendingIntent.getActivity(this, 0, openIntent, piFlags);

        Intent stopIntent = new Intent(this, BlockReachVpnService.class);
        stopIntent.setAction(ACTION_STOP);
        PendingIntent stopPi = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? PendingIntent.getForegroundService(this, 1, stopIntent, piFlags)
                : PendingIntent.getService(this, 1, stopIntent, piFlags);

        boolean hideIp = BlockStore.isHideIpEnabled(this);
        int rules = BlockStore.getAllActiveBlockedDomains(this).size();
        long rssMb = BlockStore.readCurrentProcessRssMb();
        FirewallEngine.DnsProfile ap = FirewallEngine.getActiveProfile(this);
        String profLabel = ap != null ? ap.name : "Normal";
        boolean ks = FirewallEngine.isEmergencyKillSwitch(this);
        String sub = (ks ? "KILL SWITCH ACTIVE · " : (profLabel + " · "))
                + rules + " rules"
                + (hideIp ? " · DoH" : "")
                + (rssMb > 0 ? " · " + rssMb + "MB" : "");

        Notification.Builder nb = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O
                ? new Notification.Builder(this, CHANNEL_ID)
                : new Notification.Builder(this);

        nb.setContentTitle("Sentinel Block Reach")
                .setContentText(sub)
                .setSmallIcon(android.R.drawable.ic_lock_lock)
                .setContentIntent(openPi)
                .setOngoing(true)
                .setOnlyAlertOnce(true)
                .setCategory(Notification.CATEGORY_SERVICE)
                .setVisibility(Notification.VISIBILITY_PUBLIC)
                .addAction(new Notification.Action.Builder(
                        android.R.drawable.ic_menu_close_clear_cancel,
                        "Stop VPN",
                        stopPi).build());

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            nb.setForegroundServiceBehavior(Notification.FOREGROUND_SERVICE_IMMEDIATE);
        }

        return nb.build();
    }

    private void startForegroundNotification() {
        try {
            Notification notif = buildNotification();
            if (Build.VERSION.SDK_INT >= 34) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE);
            } else if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                startForeground(NOTIF_ID, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC);
            } else {
                startForeground(NOTIF_ID, notif);
            }
        } catch (Throwable t) {
            CrashReporter.logBreadcrumb(this, "startForeground failed: " + t.getClass().getSimpleName() + " " + t.getMessage());
            try { startForeground(NOTIF_ID, buildNotification()); } catch (Throwable ignored) {}
        }
    }

    private void updateNotification() {
        try {
            NotificationManager nm = (NotificationManager) getSystemService(NOTIFICATION_SERVICE);
            if (nm != null) nm.notify(NOTIF_ID, buildNotification());
        } catch (Throwable ignored) {}
    }

    private void runVpnLoop(final int myGen) {
        try {
            Builder builder = new Builder();
            builder.setSession("Sentinel Block Reach");
            builder.setMtu(1500);

            builder.addAddress(VPN_ADDR_V4, 24);
            builder.addDnsServer(VPN_DNS_V4);

            boolean onWifi = false;
            boolean onCellular = false;
            try {
                ConnectivityManager cm = (ConnectivityManager) getSystemService(Context.CONNECTIVITY_SERVICE);
                Network underlying = activeUnderlyingNetwork != null ? activeUnderlyingNetwork
                        : (cm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M ? cm.getActiveNetwork() : null);
                NetworkCapabilities nc = (cm != null && underlying != null) ? cm.getNetworkCapabilities(underlying) : null;
                if (nc != null) {
                    onWifi = nc.hasTransport(NetworkCapabilities.TRANSPORT_WIFI);
                    onCellular = nc.hasTransport(NetworkCapabilities.TRANSPORT_CELLULAR);
                }
            } catch (Throwable ignored) {}

            java.util.Set<String> blockedApps = FirewallEngine.getCurrentlyBlockedPackages(this, onWifi, onCellular);
            blockedApps.remove(getPackageName());

            if (!blockedApps.isEmpty()) {
                // Full-route per-app sinkhole enforcement for blocked apps (fixes SEN-001).
                builder.addRoute("0.0.0.0", 0);
                try {
                    builder.addAddress(VPN_ADDR_V6, 64);
                    builder.addDnsServer(VPN_DNS_V6);
                    builder.addRoute("::", 0);
                } catch (Throwable ignored) {}
                for (String pkg : blockedApps) {
                    try { builder.addAllowedApplication(pkg); } catch (Throwable ignored) {}
                }
                CrashReporter.logBreadcrumb(this, "VPN Per-App Sinkhole Active (" + blockedApps.size() + " apps)");
            } else {
                builder.addRoute(VPN_DNS_V4, 32);
                try {
                    builder.addAddress(VPN_ADDR_V6, 64);
                    builder.addDnsServer(VPN_DNS_V6);
                    builder.addRoute(VPN_DNS_V6, 128);
                } catch (Throwable ignored) {}
                try {
                    builder.addDisallowedApplication(getPackageName());
                } catch (Throwable ignored) {}
            }

            try { builder.allowFamily(OsConstants.AF_INET); } catch (Throwable ignored) {}
            try { builder.allowFamily(OsConstants.AF_INET6); } catch (Throwable ignored) {}
            try { builder.allowBypass(); } catch (Throwable ignored) {}
            try { builder.setBlocking(true); } catch (Throwable ignored) {}

            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false);
            }

            ParcelFileDescriptor tun = builder.establish();
            if (sessionGen.get() != myGen) {
                try { if (tun != null) tun.close(); } catch (Throwable ignored) {}
                return;
            }
            tunInterface = tun;
            if (tun == null) {
                CrashReporter.logBreadcrumb(this, "VPN establish() returned null");
                BlockStore.setVpnDiagnosticStatus(this, "VPN permission needed (establish returned null)");
                return;
            }

            BlockStore.setVpnDiagnosticStatus(this, "TUN Active");
            CrashReporter.logBreadcrumb(this, "VPN TUN established cleanly (:vpn dual-stack, RSS=" + BlockStore.readCurrentProcessRssMb() + "MB)");
            updateNotification();
            FileInputStream in = new FileInputStream(tun.getFileDescriptor());
            final FileOutputStream out = new FileOutputStream(tun.getFileDescriptor());
            byte[] buf = new byte[4096];

            while (running && sessionGen.get() == myGen && !Thread.currentThread().isInterrupted()) {
                final int len = in.read(buf);
                if (len < 0) {
                    break;
                }
                if (len == 0) {
                    try { Thread.sleep(10); } catch (InterruptedException ie) { break; }
                    continue;
                }

                BlockStore.incVpnRx();
                final byte[] pkt = new byte[len];
                System.arraycopy(buf, 0, pkt, 0, len);

                ExecutorService pool = dnsPool;
                if (pool != null && !pool.isShutdown()) {
                    pool.execute(new Runnable() {
                        @Override
                        public void run() {
                            processPacket(pkt, len, out);
                        }
                    });
                }
            }
        } catch (Throwable t) {
            if (running && sessionGen.get() == myGen) {
                String err = "VPN stopped: " + t.getClass().getSimpleName();
                BlockStore.setVpnDiagnosticStatus(this, err);
                CrashReporter.logBreadcrumb(this, err + " " + t.getMessage());
            }
        } finally {
            if (sessionGen.get() == myGen) {
                running = false;
                locallyRunning = false;
                releaseKeepAliveWakeLock();
                BlockStore.setVpnRunning(this, false);
                unregisterUnderlyingNetworkTracker();
                try {
                    if (tunInterface != null) {
                        tunInterface.close();
                        tunInterface = null;
                    }
                } catch (Throwable ignored) {}
                stopForegroundSafely();
                stopSelf();
            }
        }
    }

    private void processPacket(byte[] reqPkt, int reqLen, FileOutputStream tunOut) {
        try {
            if (reqLen < 28) return;
            int version = (reqPkt[0] >> 4) & 0xF;
            if (version == 4) {
                processIpv4Packet(reqPkt, reqLen, tunOut);
            } else if (version == 6) {
                processIpv6Packet(reqPkt, reqLen, tunOut);
            }
        } catch (Throwable ignored) {}
    }

    private void processIpv4Packet(byte[] reqPkt, int reqLen, FileOutputStream tunOut) throws Exception {
        int ihl = (reqPkt[0] & 0xF) * 4;
        if (ihl < 20 || reqLen < ihl + 8) return;
        int proto = reqPkt[9] & 0xFF;

        if (proto == 6) {
            if (reqLen >= ihl + 20) {
                int tcpFlags = reqPkt[ihl + 13] & 0xFF;
                if ((tcpFlags & 0x04) == 0) {
                    byte[] rst = buildIpv4TcpRst(reqPkt, ihl);
                    if (rst != null && running) {
                        synchronized (tunOut) { tunOut.write(rst); }
                    }
                }
            }
            return;
        }
        if (proto != 17) return;

        int dstPort = ((reqPkt[ihl + 2] & 0xFF) << 8) | (reqPkt[ihl + 3] & 0xFF);
        if (dstPort != 53) return;

        int udpLen = ((reqPkt[ihl + 4] & 0xFF) << 8) | (reqPkt[ihl + 5] & 0xFF);
        int dnsOff = ihl + 8;
        int dnsLen = Math.min(reqLen - dnsOff, Math.max(0, udpLen - 8));
        if (dnsLen < 12) return;

        byte[] dnsResp = resolveDnsQuery(reqPkt, dnsOff, dnsLen);
        if (dnsResp == null || !running) return;

        byte[] ipUdpResp = wrapIpv4UdpResponse(reqPkt, ihl, dnsResp);
        synchronized (tunOut) {
            tunOut.write(ipUdpResp);
        }
    }

    private void processIpv6Packet(byte[] reqPkt, int reqLen, FileOutputStream tunOut) throws Exception {
        if (reqLen < 48) return;
        int nextHeader = reqPkt[6] & 0xFF;
        int l4Off = 40;

        if (nextHeader == 6) {
            if (reqLen >= l4Off + 20) {
                int tcpFlags = reqPkt[l4Off + 13] & 0xFF;
                if ((tcpFlags & 0x04) == 0) {
                    byte[] rst = buildIpv6TcpRst(reqPkt, l4Off);
                    if (rst != null && running) {
                        synchronized (tunOut) { tunOut.write(rst); }
                    }
                }
            }
            return;
        }
        if (nextHeader != 17) return;

        int dstPort = ((reqPkt[l4Off + 2] & 0xFF) << 8) | (reqPkt[l4Off + 3] & 0xFF);
        if (dstPort != 53) return;

        int udpLen = ((reqPkt[l4Off + 4] & 0xFF) << 8) | (reqPkt[l4Off + 5] & 0xFF);
        int dnsOff = l4Off + 8;
        int dnsLen = Math.min(reqLen - dnsOff, Math.max(0, udpLen - 8));
        if (dnsLen < 12) return;

        byte[] dnsResp = resolveDnsQuery(reqPkt, dnsOff, dnsLen);
        if (dnsResp == null || !running) return;

        byte[] ip6UdpResp = wrapIpv6UdpResponse(reqPkt, l4Off, dnsResp);
        synchronized (tunOut) {
            tunOut.write(ip6UdpResp);
        }
    }

    private static String qtypeName(int qtype) {
        switch (qtype) {
            case 1: return "A";
            case 28: return "AAAA";
            case 65: return "HTTPS";
            case 5: return "CNAME";
            case 16: return "TXT";
            case 15: return "MX";
            case 33: return "SRV";
            default: return "T" + qtype;
        }
    }

    private byte[] resolveDnsQuery(byte[] reqPkt, int dnsOff, int dnsLen) {
        String qname = parseDnsQname(reqPkt, dnsOff, dnsLen);
        int qtype = parseDnsQtype(reqPkt, dnsOff, dnsLen);
        String qtypeLabel = qtypeName(qtype);

        if (qname != null && !qname.isEmpty()) {
            FirewallEngine.RuleEvalResult eval = FirewallEngine.evaluateDomain(this, qname);
            if (eval.blocked) {
                BlockStore.recordBlockedHit(this, qname, eval.reason);
                return buildNxDomainResponse(reqPkt, dnsOff, dnsLen);
            }
        }

        String cacheKey = (qname != null && !qname.isEmpty()) ? (qname + ":" + qtype) : null;
        if (cacheKey != null) {
            CachedDns cached = dnsCache.get(cacheKey);
            if (cached != null && cached.expiresAtMs > SystemClock.elapsedRealtime()) {
                BlockStore.recordVpnForwardOk(this, "Cache");
                if (!FirewallEngine.isBatterySaverMode(this)) {
                    BlockStore.recordAllowedQuery(this, qname, qtypeLabel, "Cache");
                }
                return cloneWithTxId(cached.payload, reqPkt[dnsOff], reqPkt[dnsOff + 1]);
            }
        }

        FirewallEngine.DnsProfile prof = FirewallEngine.getActiveProfile(this);
        String primary = prof != null ? prof.primaryDns : "system";
        String backup = prof != null ? prof.backupDns : "1.1.1.1";
        boolean useDoh = BlockStore.isHideIpEnabled(this);

        UpstreamResult res = null;
        boolean usedFallback = false;

        if (useDoh) {
            String primaryDoh = "9.9.9.9".equals(primary) ? "https://dns.quad9.net/dns-query"
                    : ("8.8.8.8".equals(primary) ? "https://8.8.8.8/dns-query" : "https://1.1.1.1/dns-query");
            res = forwardDnsOverHttps(primaryDoh, "DoH " + ("system".equals(primary) ? "1.1.1.1" : primary), reqPkt, dnsOff, dnsLen);
            if (res == null) {
                usedFallback = true;
                String backupDoh = "9.9.9.9".equals(backup) ? "https://dns.quad9.net/dns-query"
                        : ("1.1.1.1".equals(backup) ? "https://1.1.1.1/dns-query" : "https://8.8.8.8/dns-query");
                res = forwardDnsOverHttps(backupDoh, "Fallback DoH " + backup, reqPkt, dnsOff, dnsLen);
            }
            if (res == null) {
                usedFallback = true;
                res = forwardToSystemOrPublicDns(reqPkt, dnsOff, dnsLen);
            }
        } else {
            if (!"system".equals(primary) && primary != null && !primary.isEmpty()) {
                byte[] p = forwardDnsUdpIp(reqPkt, dnsOff, dnsLen, primary);
                if (p != null) res = new UpstreamResult(p, primary);
            } else {
                res = forwardToSystemOrPublicDns(reqPkt, dnsOff, dnsLen);
            }
            if (res == null && backup != null && !backup.isEmpty() && !"system".equals(backup)) {
                usedFallback = true;
                byte[] b = forwardDnsUdpIp(reqPkt, dnsOff, dnsLen, backup);
                if (b != null) res = new UpstreamResult(b, "Fallback " + backup);
            }
            if (res == null) {
                usedFallback = true;
                res = forwardToSystemOrPublicDns(reqPkt, dnsOff, dnsLen);
            }
            if (res == null) {
                usedFallback = true;
                res = forwardDnsOverHttps("https://1.1.1.1/dns-query", "Fallback DoH 1.1.1.1", reqPkt, dnsOff, dnsLen);
            }
        }

        if (res != null && res.payload != null && res.payload.length >= 12) {
            if (cacheKey != null) putDnsCache(cacheKey, res.payload);
            BlockStore.setDnsFallbackReason(this, usedFallback
                    ? ("Primary (" + primary + ") unreachable -> " + res.label) : "");
            BlockStore.recordVpnForwardOk(this, res.label);
            if (qname != null && !qname.isEmpty()) {
                BlockStore.recordAllowedQuery(this, qname, qtypeLabel, res.label);
            }
            return res.payload;
        }

        BlockStore.recordVpnForwardFail(this, "Upstream DNS timeout");
        return null;
    }

    private static byte[] cloneWithTxId(byte[] cached, byte id0, byte id1) {
        byte[] copy = new byte[cached.length];
        System.arraycopy(cached, 0, copy, 0, cached.length);
        copy[0] = id0;
        copy[1] = id1;
        return copy;
    }

    private static void putDnsCache(String key, byte[] resp) {
        if (dnsCache.size() >= DNS_CACHE_MAX) {
            long now = SystemClock.elapsedRealtime();
            Iterator<Map.Entry<String, CachedDns>> it = dnsCache.entrySet().iterator();
            int removed = 0;
            while (it.hasNext() && removed < 64) {
                Map.Entry<String, CachedDns> e = it.next();
                if (e.getValue().expiresAtMs <= now || removed < 32) {
                    it.remove();
                    removed++;
                }
            }
        }
        dnsCache.put(key, new CachedDns(resp, SystemClock.elapsedRealtime() + DNS_CACHE_TTL_MS));
    }

    private UpstreamResult forwardToSystemOrPublicDns(byte[] pkt, int dnsOff, int dnsLen) {
        List<InetAddress> sysDns = discoveredDnsServers;
        for (int i = 0; i < Math.min(sysDns.size(), 2); i++) {
            InetAddress addr = sysDns.get(i);
            byte[] r = forwardDnsUdpAddr(pkt, dnsOff, dnsLen, addr);
            if (r != null) return new UpstreamResult(r, "System DNS");
        }
        String[][] fallbacks = {
                {"1.1.1.1", "1.1.1.1"},
                {"8.8.8.8", "8.8.8.8"},
                {"2606:4700:4700::1111", "1.1.1.1 (v6)"},
                {"2001:4860:4860::8888", "8.8.8.8 (v6)"}
        };
        for (String[] fb : fallbacks) {
            byte[] r = forwardDnsUdpIp(pkt, dnsOff, dnsLen, fb[0]);
            if (r != null) return new UpstreamResult(r, fb[1]);
        }
        return null;
    }

    private UpstreamResult forwardDnsOverHttps(String dohUrl, String label, byte[] pkt, int dnsOff, int dnsLen) {
        HttpURLConnection conn = null;
        try {
            URL u = new URL(dohUrl);
            conn = (HttpURLConnection) u.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(1800);
            conn.setReadTimeout(1800);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/dns-message");
            conn.setRequestProperty("Accept", "application/dns-message");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(pkt, dnsOff, dnsLen);
            }
            if (conn.getResponseCode() == 200) {
                ByteArrayOutputStream bos = new ByteArrayOutputStream();
                byte[] b = new byte[1024];
                try (InputStream is = conn.getInputStream()) {
                    int n;
                    int total = 0;
                    while ((n = is.read(b)) > 0 && total < 4096) {
                        int take = Math.min(n, 4096 - total);
                        bos.write(b, 0, take);
                        total += take;
                    }
                }
                byte[] res = bos.toByteArray();
                if (res.length >= 12) return new UpstreamResult(res, label);
            }
        } catch (Throwable ignored) {
        } finally {
            if (conn != null) conn.disconnect();
        }
        return null;
    }

    private byte[] forwardDnsUdpIp(byte[] pkt, int dnsOff, int dnsLen, String ip) {
        try {
            return forwardDnsUdpAddr(pkt, dnsOff, dnsLen, InetAddress.getByName(ip));
        } catch (Throwable e) {
            return null;
        }
    }

    private byte[] forwardDnsUdpAddr(byte[] pkt, int dnsOff, int dnsLen, InetAddress upstream) {
        byte[] r = sendProtectedUdp(pkt, dnsOff, dnsLen, upstream, false);
        if (r != null) return r;
        if (activeUnderlyingNetwork != null) {
            return sendProtectedUdp(pkt, dnsOff, dnsLen, upstream, true);
        }
        return null;
    }

    private byte[] sendProtectedUdp(byte[] pkt, int dnsOff, int dnsLen, InetAddress upstream, boolean bindUnderlying) {
        DatagramSocket sock = null;
        try {
            sock = new DatagramSocket();
            if (!protect(sock)) return null;
            if (bindUnderlying) {
                Network net = activeUnderlyingNetwork;
                if (net != null) {
                    try { net.bindSocket(sock); } catch (Throwable ignored) {}
                }
            }
            sock.setSoTimeout(900);
            DatagramPacket outPkt = new DatagramPacket(pkt, dnsOff, dnsLen, upstream, 53);
            sock.send(outPkt);

            byte[] buf = new byte[2048];
            DatagramPacket inPkt = new DatagramPacket(buf, buf.length);
            sock.receive(inPkt);
            int rLen = inPkt.getLength();
            if (rLen < 12) return null;
            byte[] resp = new byte[rLen];
            System.arraycopy(buf, 0, resp, 0, rLen);
            return resp;
        } catch (Throwable e) {
            return null;
        } finally {
            if (sock != null) sock.close();
        }
    }

    static String parseDnsQname(byte[] pkt, int dnsOff, int dnsLen) {
        if (pkt == null || dnsLen < 12 || dnsOff < 0 || dnsOff + dnsLen > pkt.length) return null;
        int pos = dnsOff + 12;
        int end = dnsOff + dnsLen;
        StringBuilder sb = new StringBuilder();
        int jumps = 0;
        while (pos < end) {
            int labelLen = pkt[pos] & 0xFF;
            if (labelLen == 0) break;
            if ((labelLen & 0xC0) == 0xC0) {
                // RFC 1035 compression pointer with bounded jump count (fixes SEN-004).
                if (pos + 1 >= end || jumps >= 16) return null;
                int ptr = dnsOff + (((labelLen & 0x3F) << 8) | (pkt[pos + 1] & 0xFF));
                if (ptr < dnsOff || ptr >= end) return null;
                pos = ptr;
                jumps++;
                continue;
            }
            if ((labelLen & 0xC0) != 0) {
                // Reject reserved label types 0x40..0xBF (fixes SEN-004).
                return null;
            }
            pos++;
            if (pos + labelLen > end || sb.length() + labelLen > 255) return null;
            if (sb.length() > 0) sb.append('.');
            for (int i = 0; i < labelLen; i++) {
                sb.append((char) (pkt[pos + i] & 0xFF));
            }
            pos += labelLen;
        }
        return sb.toString().toLowerCase(Locale.US);
    }

    static int parseDnsQtype(byte[] pkt, int dnsOff, int dnsLen) {
        if (pkt == null || dnsLen < 12 || dnsOff < 0 || dnsOff + dnsLen > pkt.length) return -1;
        int pos = dnsOff + 12;
        int end = dnsOff + dnsLen;
        while (pos < end) {
            int labelLen = pkt[pos] & 0xFF;
            if (labelLen == 0) {
                pos++;
                break;
            }
            if ((labelLen & 0xC0) == 0xC0) {
                pos += 2;
                break;
            }
            if ((labelLen & 0xC0) != 0) {
                // Reserved label types 0x40..0xBF are invalid (fixes SEN-004).
                return -1;
            }
            pos += 1 + labelLen;
        }
        if (pos + 2 <= end) {
            return ((pkt[pos] & 0xFF) << 8) | (pkt[pos + 1] & 0xFF);
        }
        return 1;
    }

    static byte[] buildNxDomainResponse(byte[] req, int dnsOff, int dnsLen) {
        if (req == null || dnsLen < 12 || dnsOff < 0 || dnsOff + dnsLen > req.length) return null;
        int pos = dnsOff + 12;
        int end = dnsOff + dnsLen;
        while (pos < end) {
            int labelLen = req[pos] & 0xFF;
            if (labelLen == 0) {
                pos++;
                break;
            }
            if ((labelLen & 0xC0) == 0xC0) {
                pos += 2;
                break;
            }
            if ((labelLen & 0xC0) != 0) {
                return null;
            }
            pos += 1 + labelLen;
        }
        int qEnd = Math.min(end, pos + 4);
        int outLen = Math.max(12, qEnd - dnsOff);

        byte[] resp = new byte[outLen];
        System.arraycopy(req, dnsOff, resp, 0, outLen);
        // Set QR=1, clear TC=0, normalize QDCOUNT=1 (fixes SEN-008).
        resp[2] = (byte) (((resp[2] & ~0x02) | 0x80) & 0xFF);
        resp[3] = (byte) 0x83;
        resp[4] = 0; resp[5] = 1;
        resp[6] = 0; resp[7] = 0;
        resp[8] = 0; resp[9] = 0;
        resp[10] = 0; resp[11] = 0;
        return resp;
    }

    static byte[] buildIpv4TcpRst(byte[] req, int tcpOff) {
        byte[] out = new byte[40];
        out[0] = 0x45;
        out[2] = 0x00; out[3] = 40;
        out[4] = 0x00; out[5] = 0x02;
        out[6] = 0x40; out[7] = 0x00;
        out[8] = 64;
        out[9] = 6;
        System.arraycopy(req, 16, out, 12, 4);
        System.arraycopy(req, 12, out, 16, 4);
        int ipSum = ipv4Checksum(out, 0, 20);
        out[10] = (byte) ((ipSum >> 8) & 0xFF);
        out[11] = (byte) (ipSum & 0xFF);

        fillTcpRstHeader(req, tcpOff, out, 20);
        int tcpSum = ipv4TransportChecksum(out, 12, 16, 6, 20, 20);
        out[36] = (byte) ((tcpSum >> 8) & 0xFF);
        out[37] = (byte) (tcpSum & 0xFF);
        return out;
    }

    static byte[] buildIpv6TcpRst(byte[] req, int tcpOff) {
        byte[] out = new byte[60];
        out[0] = 0x60;
        out[4] = 0x00; out[5] = 20;
        out[6] = 6;
        out[7] = 64;
        System.arraycopy(req, 24, out, 8, 16);
        System.arraycopy(req, 8, out, 24, 16);

        fillTcpRstHeader(req, tcpOff, out, 40);
        int tcpSum = ipv6TransportChecksum(out, 8, 24, 6, 40, 20);
        out[56] = (byte) ((tcpSum >> 8) & 0xFF);
        out[57] = (byte) (tcpSum & 0xFF);
        return out;
    }

    private static void fillTcpRstHeader(byte[] req, int reqTcpOff, byte[] out, int outTcpOff) {
        out[outTcpOff] = req[reqTcpOff + 2];
        out[outTcpOff + 1] = req[reqTcpOff + 3];
        out[outTcpOff + 2] = req[reqTcpOff];
        out[outTcpOff + 3] = req[reqTcpOff + 1];

        long reqSeq = ((req[reqTcpOff + 4] & 0xFFL) << 24) | ((req[reqTcpOff + 5] & 0xFFL) << 16)
                | ((req[reqTcpOff + 6] & 0xFFL) << 8) | (req[reqTcpOff + 7] & 0xFFL);
        long reqAck = ((req[reqTcpOff + 8] & 0xFFL) << 24) | ((req[reqTcpOff + 9] & 0xFFL) << 16)
                | ((req[reqTcpOff + 10] & 0xFFL) << 8) | (req[reqTcpOff + 11] & 0xFFL);
        int reqFlags = req[reqTcpOff + 13] & 0xFF;
        boolean hasAck = (reqFlags & 0x10) != 0;

        long outSeq = hasAck ? reqAck : 0L;
        long outAck = (reqSeq + 1L) & 0xFFFFFFFFL;

        out[outTcpOff + 4] = (byte) ((outSeq >> 24) & 0xFF);
        out[outTcpOff + 5] = (byte) ((outSeq >> 16) & 0xFF);
        out[outTcpOff + 6] = (byte) ((outSeq >> 8) & 0xFF);
        out[outTcpOff + 7] = (byte) (outSeq & 0xFF);

        out[outTcpOff + 8] = (byte) ((outAck >> 24) & 0xFF);
        out[outTcpOff + 9] = (byte) ((outAck >> 16) & 0xFF);
        out[outTcpOff + 10] = (byte) ((outAck >> 8) & 0xFF);
        out[outTcpOff + 11] = (byte) (outAck & 0xFF);

        out[outTcpOff + 12] = 0x50;
        out[outTcpOff + 13] = hasAck ? (byte) 0x04 : (byte) 0x14;
    }

    static byte[] wrapIpv4UdpResponse(byte[] req, int udpOff, byte[] dnsPayload) {
        int udpLen = 8 + dnsPayload.length;
        int totalLen = 20 + udpLen;
        byte[] out = new byte[totalLen];

        out[0] = 0x45;
        out[2] = (byte) ((totalLen >> 8) & 0xFF);
        out[3] = (byte) (totalLen & 0xFF);
        out[4] = 0x00; out[5] = 0x01;
        out[6] = 0x40; out[7] = 0x00;
        out[8] = 64;
        out[9] = 17;

        System.arraycopy(req, 16, out, 12, 4);
        System.arraycopy(req, 12, out, 16, 4);

        int ipSum = ipv4Checksum(out, 0, 20);
        out[10] = (byte) ((ipSum >> 8) & 0xFF);
        out[11] = (byte) (ipSum & 0xFF);

        out[20] = req[udpOff + 2];
        out[21] = req[udpOff + 3];
        out[22] = req[udpOff];
        out[23] = req[udpOff + 1];
        out[24] = (byte) ((udpLen >> 8) & 0xFF);
        out[25] = (byte) (udpLen & 0xFF);

        System.arraycopy(dnsPayload, 0, out, 28, dnsPayload.length);

        int udpSum = ipv4TransportChecksum(out, 12, 16, 17, 20, udpLen);
        if (udpSum == 0) udpSum = 0xFFFF;
        out[26] = (byte) ((udpSum >> 8) & 0xFF);
        out[27] = (byte) (udpSum & 0xFF);
        return out;
    }

    static byte[] wrapIpv6UdpResponse(byte[] req, int udpOff, byte[] dnsPayload) {
        int udpLen = 8 + dnsPayload.length;
        byte[] out = new byte[40 + udpLen];

        out[0] = 0x60;
        out[4] = (byte) ((udpLen >> 8) & 0xFF);
        out[5] = (byte) (udpLen & 0xFF);
        out[6] = 17;
        out[7] = 64;
        System.arraycopy(req, 24, out, 8, 16);
        System.arraycopy(req, 8, out, 24, 16);

        out[40] = req[udpOff + 2];
        out[41] = req[udpOff + 3];
        out[42] = req[udpOff];
        out[43] = req[udpOff + 1];
        out[44] = (byte) ((udpLen >> 8) & 0xFF);
        out[45] = (byte) (udpLen & 0xFF);

        System.arraycopy(dnsPayload, 0, out, 48, dnsPayload.length);

        int udpSum = ipv6TransportChecksum(out, 8, 24, 17, 40, udpLen);
        if (udpSum == 0) udpSum = 0xFFFF;
        out[46] = (byte) ((udpSum >> 8) & 0xFF);
        out[47] = (byte) (udpSum & 0xFF);
        return out;
    }

    static int ipv4Checksum(byte[] buf, int off, int len) {
        // Delegate to finishChecksum for odd-length safety (fixes SEN-014).
        return finishChecksum(0, buf, off, len);
    }

    static int ipv4TransportChecksum(byte[] pkt, int srcOff, int dstOff, int proto, int payloadOff, int payloadLen) {
        long sum = 0;
        sum += ((pkt[srcOff] & 0xFF) << 8) | (pkt[srcOff + 1] & 0xFF);
        sum += ((pkt[srcOff + 2] & 0xFF) << 8) | (pkt[srcOff + 3] & 0xFF);
        sum += ((pkt[dstOff] & 0xFF) << 8) | (pkt[dstOff + 1] & 0xFF);
        sum += ((pkt[dstOff + 2] & 0xFF) << 8) | (pkt[dstOff + 3] & 0xFF);
        sum += proto;
        sum += payloadLen;
        return finishChecksum(sum, pkt, payloadOff, payloadLen);
    }

    static int ipv6TransportChecksum(byte[] pkt, int srcOff, int dstOff, int proto, int payloadOff, int payloadLen) {
        long sum = 0;
        for (int i = 0; i < 16; i += 2) {
            sum += ((pkt[srcOff + i] & 0xFF) << 8) | (pkt[srcOff + i + 1] & 0xFF);
            sum += ((pkt[dstOff + i] & 0xFF) << 8) | (pkt[dstOff + i + 1] & 0xFF);
        }
        sum += (payloadLen >>> 16) & 0xFFFF;
        sum += payloadLen & 0xFFFF;
        sum += proto;
        return finishChecksum(sum, pkt, payloadOff, payloadLen);
    }

    private static int finishChecksum(long sum, byte[] pkt, int payloadOff, int payloadLen) {
        int end = payloadOff + payloadLen;
        for (int i = payloadOff; i < end; i += 2) {
            int hi = pkt[i] & 0xFF;
            int lo = (i + 1 < end) ? (pkt[i + 1] & 0xFF) : 0;
            sum += (hi << 8) | lo;
        }
        while ((sum >> 16) != 0) {
            sum = (sum & 0xFFFF) + (sum >> 16);
        }
        return (int) (~sum & 0xFFFF);
    }
}
