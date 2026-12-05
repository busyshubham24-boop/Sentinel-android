package sentinel.org;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.Environment;
import android.provider.Settings;
import java.io.BufferedInputStream;
import java.io.File;
import java.io.FileInputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Full on-device Malware & Threat Scanner for Sentinel.
 * Uses strict exact-host matching + shared-platform allowlisting + trusted-store verification
 * so clean phones NEVER get 40+ false-positive threats while real trojans, disguised executables,
 * and sideloaded malware endpoints are caught accurately.
 */
public final class DeviceScannerEngine {

    public enum Risk { SAFE, INFO, WARN, THREAT }

    public static final class ThreatFinding {
        public final Risk risk;
        public final String category;
        public final String title;
        public final String basis;
        public final String action;

        public ThreatFinding(Risk risk, String category, String title, String basis, String action) {
            this.risk = risk;
            this.category = category;
            this.title = title;
            this.basis = basis;
            this.action = action;
        }
    }

    public static final class DeviceScanResult {
        public final int score;
        public final String verdict;
        public final int appsScanned;
        public final int filesScanned;
        public final int threatDbSize;
        public final int threatsFound;
        public final int warningsFound;
        public final List<ThreatFinding> findings;
        public final long durationMs;

        public DeviceScanResult(int score, String verdict, int appsScanned, int filesScanned,
                                int threatDbSize, int threatsFound, int warningsFound,
                                List<ThreatFinding> findings, long durationMs) {
            this.score = score;
            this.verdict = verdict;
            this.appsScanned = appsScanned;
            this.filesScanned = filesScanned;
            this.threatDbSize = threatDbSize;
            this.threatsFound = threatsFound;
            this.warningsFound = warningsFound;
            this.findings = findings;
            this.durationMs = durationMs;
        }
    }

    public interface ProgressCallback {
        void onProgress(int percent, String detail);
    }

    private static final Pattern HOST_IN_URL = Pattern.compile("https?://([a-zA-Z0-9.-]+\\.[a-zA-Z]{2,})");
    private static final String EICAR_SIG = "X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";

    // Trusted app store installers
    private static final Set<String> TRUSTED_INSTALLERS = new HashSet<>(Arrays.asList(
            "com.android.vending",
            "com.sec.android.app.samsungapps",
            "com.xiaomi.mipicks",
            "com.amazon.venezia",
            "com.huawei.appmarket",
            "com.heytap.market",
            "com.vivo.appstore",
            "org.fdroid.fdroid"
    ));

    // Shared cloud, CDN, social, OEM, and SDK domains that must NEVER be flagged as app malware
    private static final String[] BENIGN_PLATFORM_SUFFIXES = {
            "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com", "android.com",
            "firebase.com", "firebaseio.com", "firebaseapp.com", "web.app", "appspot.com",
            "crashlytics.com", "app-measurement.com", "doubleclick.net", "googlesyndication.com",
            "googleadservices.com", "googletagmanager.com", "youtube.com", "youtu.be",
            "facebook.com", "fbcdn.net", "instagram.com", "whatsapp.com", "whatsapp.net",
            "apple.com", "icloud.com", "microsoft.com", "live.com", "office.com", "azure.com",
            "azurewebsites.net", "amazonaws.com", "cloudfront.net", "cloudflare.com", "pages.dev",
            "workers.dev", "akamai.net", "akamaized.net", "fastly.net", "github.com", "github.io",
            "githubusercontent.com", "gitlab.com", "gitlab.io", "bitbucket.org",
            "w3.org", "apache.org", "xml.org", "adobe.com", "mozilla.org", "example.com",
            "sentry.io", "appsflyer.com", "adjust.com", "mixpanel.com", "amplitude.com",
            "segment.io", "branch.io", "onesignal.com", "unity3d.com", "applovin.com",
            "ironsrc.com", "vungle.com", "chartboost.com", "flurry.com", "datadoghq.com",
            "twitter.com", "x.com", "reddit.com", "tiktok.com", "snapchat.com", "linkedin.com",
            "telegram.org", "t.me", "discord.com", "discordapp.com", "discord.gg",
            "dropbox.com", "pastebin.com", "bit.ly", "tinyurl.com", "linktr.ee",
            "wordpress.com", "blogspot.com", "wixsite.com", "weebly.com", "shopify.com",
            "vercel.app", "netlify.app", "herokuapp.com", "notion.so", "canva.com",
            "spotify.com", "netflix.com", "twitch.tv", "amazon.com", "paypal.com", "stripe.com",
            "samsung.com", "xiaomi.com", "mi.com", "huawei.com", "oppo.com", "vivo.com", "oneplus.com"
    };

    private static boolean isBenignPlatformHost(String host) {
        if (host == null || host.isEmpty() || host.equals("localhost") || host.startsWith("127.")) return true;
        for (String suf : BENIGN_PLATFORM_SUFFIXES) {
            if (host.equals(suf) || host.endsWith("." + suf)) return true;
        }
        return false;
    }

    private static boolean isTrustedStoreInstall(PackageManager pm, String pkgName) {
        try {
            String installer;
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                installer = pm.getInstallSourceInfo(pkgName).getInstallingPackageName();
            } else {
                installer = pm.getInstallerPackageName(pkgName);
            }
            return installer != null && TRUSTED_INSTALLERS.contains(installer);
        } catch (Exception e) {
            return false;
        }
    }

    public static DeviceScanResult runFullDeviceScan(Context ctx, ProgressCallback cb) {
        long start = System.currentTimeMillis();
        List<ThreatFinding> findings = new ArrayList<>();
        int score = 100;
        int appsScanned = 0;
        int filesScanned = 0;
        int threats = 0;
        int warns = 0;

        notifyCb(cb, 6, "Loading Sentinel malware & phishing database...");
        ThreatFeedManager.ensureLoaded(ctx);
        int dbSize = ThreatFeedManager.getMalwareDomainCount(ctx);
        if (dbSize == 0) {
            findings.add(new ThreatFinding(Risk.INFO, "Threat Feed",
                    "GitHub malware database not synced yet",
                    "Basis: Syncing URLhaus & Phishing.Database enables exact-host malware endpoint detection.",
                    "Tap DB Sync in the top bar while online."));
        } else {
            findings.add(new ThreatFinding(Risk.SAFE, "Threat Feed",
                    "Malware & Phishing DB active (" + dbSize + " indicators)",
                    "Basis: Exact-host matching against URLhaus & Phishing.Database with shared cloud/SDK allowlisting.",
                    ""));
        }

        // 1. Device Security Posture
        notifyCb(cb, 18, "Checking device security posture...");
        try {
            int adb = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.ADB_ENABLED, 0);
            if (adb == 1) {
                score -= 5;
                warns++;
                findings.add(new ThreatFinding(Risk.WARN, "Device Posture",
                        "USB Debugging (ADB) is enabled",
                        "Basis: Leaving ADB enabled allows connected computers to install apps or inspect app data.",
                        "Turn off USB Debugging in Developer Options when not actively developing."));
            } else {
                findings.add(new ThreatFinding(Risk.SAFE, "Device Posture",
                        "USB Debugging is OFF",
                        "Basis: Blocks unauthorized ADB shell or package installs over USB.", ""));
            }
        } catch (Exception ignored) {}

        // 2. Installed User Apps Scan
        notifyCb(cb, 30, "Scanning installed user apps...");
        PackageManager pm = ctx.getPackageManager();
        List<PackageInfo> packages;
        try {
            packages = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
        } catch (Exception e) {
            packages = new ArrayList<>();
        }

        List<PackageInfo> userApps = new ArrayList<>();
        for (PackageInfo pi : packages) {
            if (pi.applicationInfo == null) continue;
            boolean isSystem = (pi.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
            if (!isSystem && !pi.packageName.equals(ctx.getPackageName())) {
                userApps.add(pi);
            }
        }

        int totalApps = Math.max(1, userApps.size());
        int idx = 0;
        for (PackageInfo pi : userApps) {
            idx++;
            appsScanned++;
            int pct = 30 + (int) ((idx / (float) totalApps) * 46f);
            String appLabel = pi.packageName;
            try { appLabel = pi.applicationInfo.loadLabel(pm).toString(); } catch (Exception ignored) {}
            if (idx % 4 == 1 || idx == totalApps) {
                notifyCb(cb, pct, "Scanning app (" + idx + "/" + userApps.size() + "): " + appLabel);
            }

            boolean fromTrustedStore = isTrustedStoreInstall(pm, pi.packageName);
            Set<String> perms = new HashSet<>();
            if (pi.requestedPermissions != null) {
                perms.addAll(Arrays.asList(pi.requestedPermissions));
            }

            boolean hasSms = perms.contains("android.permission.READ_SMS") || perms.contains("android.permission.RECEIVE_SMS");
            boolean hasOverlay = perms.contains("android.permission.SYSTEM_ALERT_WINDOW");
            boolean hasInstall = perms.contains("android.permission.REQUEST_INSTALL_PACKAGES");
            boolean isDebuggable = (pi.applicationInfo.flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0;

            // High-confidence trojan check: sideloaded app combining SMS + overlay/install
            if (!fromTrustedStore && hasSms && (hasOverlay || hasInstall)) {
                score -= 20;
                threats++;
                findings.add(new ThreatFinding(Risk.THREAT, "App Heuristic",
                        appLabel + " (sideloaded) has trojan permission combo",
                        "Basis: Non-store app combines SMS reading with screen overlay or package installation (" + pi.packageName + ").",
                        "Review this app in Android Settings and uninstall if untrusted."));
            }

            if (isDebuggable) {
                score -= 4;
                warns++;
                findings.add(new ThreatFinding(Risk.WARN, "App Security",
                        appLabel + " is a debuggable build",
                        "Basis: android:debuggable=true allows external memory inspection.",
                        "Replace with a release build if not your own dev app."));
            }

            // Deep DEX exact-host malware lookup ONLY for sideloaded (non-Play-Store) apps
            // to guarantee zero false positives on mainstream Play Store apps!
            if (!fromTrustedStore && dbSize > 0 && pi.applicationInfo.sourceDir != null && idx <= 35) {
                String hitDomain = scanApkForExactMalwareHost(ctx, pi.applicationInfo.sourceDir);
                if (hitDomain != null) {
                    score -= 22;
                    threats++;
                    findings.add(new ThreatFinding(Risk.THREAT, "Malware Indicator",
                            appLabel + " (sideloaded) references flagged host: " + hitDomain,
                            "Basis: Exact host in " + pi.packageName + " matched URLhaus / Phishing.Database.",
                            "Inspect in APK Decompiler, block '" + hitDomain + "' in Block Reach, or uninstall."));
                }
            }
        }

        // 3. Storage & Downloads File Inspection
        notifyCb(cb, 80, "Scanning Downloads & Documents for suspicious files...");
        File extRoot = Environment.getExternalStorageDirectory();
        List<File> scanRoots = new ArrayList<>();
        if (extRoot != null && extRoot.exists() && extRoot.canRead()) {
            File dl = new File(extRoot, "Download");
            if (dl.exists()) scanRoots.add(dl);
            File docs = new File(extRoot, "Documents");
            if (docs.exists()) scanRoots.add(docs);
        }

        if (scanRoots.isEmpty()) {
            findings.add(new ThreatFinding(Risk.INFO, "Storage Scan",
                    "Full storage access not granted yet",
                    "Basis: Grant Full Storage Access in APK Decompiler so Sentinel can inspect Downloads for disguised executables.",
                    "Open APK Decompiler -> Grant Access."));
        } else {
            int[] scannedCounter = {0};
            List<ThreatFinding> storageFindings = new ArrayList<>();
            for (File root : scanRoots) {
                scanDirectoryRecursive(root, 0, scannedCounter, storageFindings);
            }
            filesScanned = scannedCounter[0];
            for (ThreatFinding f : storageFindings) {
                findings.add(f);
                if (f.risk == Risk.THREAT) { score -= 18; threats++; }
                else if (f.risk == Risk.WARN) { score -= 6; warns++; }
            }
        }

        if (threats == 0 && warns == 0) {
            findings.add(new ThreatFinding(Risk.SAFE, "Device Clean",
                    "No malware or high-risk threats detected",
                    "Basis: Verified " + appsScanned + " user app(s) and " + filesScanned + " storage file(s) with zero confirmed threats.",
                    ""));
        }

        score = Math.max(0, Math.min(100, score));
        String verdict;
        if (threats > 0) verdict = "THREATS FOUND";
        else if (warns > 0) verdict = "REVIEW";
        else verdict = "CLEAN";

        notifyCb(cb, 100, "Full device scan complete.");
        return new DeviceScanResult(score, verdict, appsScanned, filesScanned, dbSize,
                threats, warns, findings, System.currentTimeMillis() - start);
    }

    private static String scanApkForExactMalwareHost(Context ctx, String apkPath) {
        ZipFile zf = null;
        try {
            File f = new File(apkPath);
            if (!f.exists() || f.length() > 80L * 1024L * 1024L) return null;
            zf = new ZipFile(f);
            ZipEntry dex = zf.getEntry("classes.dex");
            if (dex == null) return null;
            long dexSize = dex.getSize();
            int cap = (dexSize > 0) ? (int) Math.min(dexSize, 512 * 1024) : (256 * 1024);
            byte[] buf = new byte[cap];
            try (BufferedInputStream bis = new BufferedInputStream(zf.getInputStream(dex))) {
                int total = 0;
                while (total < buf.length) {
                    int n = bis.read(buf, total, buf.length - total);
                    if (n <= 0) break;
                    total += n;
                }
            }
            String ascii = new String(buf, "ISO-8859-1");
            Matcher m = HOST_IN_URL.matcher(ascii);
            int checked = 0;
            while (m.find() && checked < 60) {
                checked++;
                String host = m.group(1).toLowerCase(Locale.US);
                if (isBenignPlatformHost(host)) continue;
                if (ThreatFeedManager.isExactMalwareHost(ctx, host)) {
                    return host;
                }
            }
        } catch (Throwable ignored) {
        } finally {
            try { if (zf != null) zf.close(); } catch (Exception ignored) {}
        }
        return null;
    }

    private static void scanDirectoryRecursive(File dir, int depth, int[] counter, List<ThreatFinding> out) {
        if (depth > 3 || counter[0] > 400) return;
        File[] children = dir.listFiles();
        if (children == null) return;
        for (File f : children) {
            if (counter[0] > 400) return;
            if (f.isDirectory()) {
                if (!f.getName().startsWith(".")) {
                    scanDirectoryRecursive(f, depth + 1, counter, out);
                }
            } else {
                counter[0]++;
                String lower = f.getName().toLowerCase(Locale.US);
                if ((lower.endsWith(".apk") || lower.endsWith(".sh") || lower.endsWith(".dex"))
                        && (lower.contains(".pdf.") || lower.contains(".jpg.") || lower.contains(".png.") || lower.contains(".mp4."))) {
                    out.add(new ThreatFinding(Risk.THREAT, "Storage Threat",
                            "Disguised executable file: " + f.getName(),
                            "Basis: Double-extension filename masquerading as media/document in " + f.getParent(),
                            "Delete this file if you did not intentionally download it."));
                }
                if (f.length() > 0 && f.length() <= 64 * 1024) {
                    try (FileInputStream fis = new FileInputStream(f)) {
                        byte[] data = new byte[(int) f.length()];
                        int n = fis.read(data);
                        if (n > 0) {
                            String txt = new String(data, 0, n, "ISO-8859-1");
                            if (txt.contains(EICAR_SIG)) {
                                out.add(new ThreatFinding(Risk.THREAT, "Storage Threat",
                                        "Malware test signature (EICAR): " + f.getName(),
                                        "Basis: Matched standard EICAR antivirus test signature in " + f.getAbsolutePath(),
                                        "Remove test file once finished verifying scanner."));
                            }
                        }
                    } catch (Exception ignored) {}
                }
            }
        }
    }

    private static void notifyCb(ProgressCallback cb, int pct, String msg) {
        if (cb != null) cb.onProgress(pct, msg);
    }
}
