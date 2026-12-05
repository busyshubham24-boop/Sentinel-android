package sentinel.org;

import android.app.Application;
import android.content.ComponentCallbacks2;
import android.content.Context;
import android.os.Build;
import java.io.BufferedReader;
import java.io.FileReader;

/**
 * 2-process-aware Application entrypoint for Sentinel:
 *  - "sentinel.org"     : UI + inline Safe WebView
 *  - "sentinel.org:vpn" : Ultra-lightweight persistent VPN process (zero Chromium, lazy threat-feed load)
 */
public class SentinelApplication extends Application {

    private static volatile String cachedProcName = null;

    public static boolean isVpnProcess(Context ctx) {
        String name = getCurrentProcessName();
        return name != null && name.endsWith(":vpn");
    }

    public static String getCurrentProcessName() {
        String cached = cachedProcName;
        if (cached != null) return cached;
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                String n = Application.getProcessName();
                if (n != null && !n.isEmpty()) {
                    cachedProcName = n;
                    return n;
                }
            } catch (Throwable ignored) {}
        }
        try (BufferedReader br = new BufferedReader(new FileReader("/proc/self/cmdline"))) {
            String line = br.readLine();
            if (line != null) {
                int nul = line.indexOf('\0');
                String n = (nul >= 0 ? line.substring(0, nul) : line).trim();
                if (!n.isEmpty()) {
                    cachedProcName = n;
                    return n;
                }
            }
        } catch (Throwable ignored) {}
        return "sentinel.org";
    }

    @Override
    public void onCreate() {
        super.onCreate();
        CrashReporter.install(this);

        if (isVpnProcess(this)) {
            // Keep :vpn cold-start lean; ThreatFeedManager loads only when BlockReachVpnService actually starts
            CrashReporter.logBreadcrumb(this, "VPN process started (:vpn)");
            return;
        }

        CrashReporter.clearStaleNonCrashReport(this);
        CrashReporter.captureLastAbnormalExitIfNeeded(this);
        CrashReporter.logBreadcrumb(this, "App process started");
        ThreatFeedManager.ensureLoadedAsync(this);
    }

    @Override
    public void onTrimMemory(int level) {
        super.onTrimMemory(level);
        if (level >= ComponentCallbacks2.TRIM_MEMORY_RUNNING_LOW) {
            if (isVpnProcess(this)) {
                BlockReachVpnService.clearDnsCache();
                if (!BlockStore.isBlockGithubInVpn(this)) {
                    ThreatFeedManager.unloadFromMemory();
                }
            }
        }
    }

    @Override
    public void onLowMemory() {
        super.onLowMemory();
        if (isVpnProcess(this)) {
            BlockReachVpnService.clearDnsCache();
            if (!BlockStore.isBlockGithubInVpn(this)) {
                ThreatFeedManager.unloadFromMemory();
            }
        }
    }
}
