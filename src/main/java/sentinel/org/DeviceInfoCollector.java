package sentinel.org;

import android.app.ActivityManager;
import android.app.KeyguardManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.net.ConnectivityManager;
import android.net.NetworkInfo;
import android.net.wifi.WifiInfo;
import android.net.wifi.WifiManager;
import android.os.BatteryManager;
import android.os.Build;
import android.os.Environment;
import android.os.StatFs;
import android.provider.Settings;
import android.util.DisplayMetrics;
import java.io.File;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;

/**
 * Collects full device hardware, OS, display, memory, storage, battery, network,
 * and security posture information plus a unique diagnostic Build Number tied to
 * the user's device model and OS so screenshots immediately identify crash hardware.
 */
public final class DeviceInfoCollector {

    public static final class Section {
        public final String title;
        public final List<String[]> rows = new ArrayList<>();

        public Section(String title) {
            this.title = title;
        }

        public void add(String label, String value) {
            rows.add(new String[]{label, value == null || value.trim().isEmpty() ? "Unknown" : value});
        }
    }

    public static String getCompactHeaderSummary() {
        return Build.MANUFACTURER.toUpperCase(Locale.US) + " " + Build.MODEL
                + "  •  Android " + Build.VERSION.RELEASE + " (API " + Build.VERSION.SDK_INT + ")";
    }

    /**
     * Compact unique diagnostic Build Number tied to device manufacturer, model,
     * Android version, API level, CPU ABI, and a 4-char fingerprint hash.
     * Example: SNT-SAMS-SMG991B-A14-34-A64-7C2F
     */
    public static String getDeviceBuildCode() {
        String mfg = cleanToken(Build.MANUFACTURER, 4);
        String mdl = cleanToken(Build.MODEL, 8);
        String rel = cleanToken(Build.VERSION.RELEASE, 4);
        String abiRaw = (Build.SUPPORTED_ABIS != null && Build.SUPPORTED_ABIS.length > 0)
                ? Build.SUPPORTED_ABIS[0] : "UNK";
        String abi = abiRaw.contains("64") ? "A64" : (abiRaw.contains("x86") ? "X86" : "A32");
        String sigSrc = Build.MANUFACTURER + "|" + Build.MODEL + "|" + Build.DEVICE
                + "|" + Build.BOARD + "|" + Build.VERSION.SDK_INT + "|" + Build.ID;
        int hash = sigSrc.hashCode() & 0xFFFF;
        String hex = String.format(Locale.US, "%04X", hash);
        return "SNT-" + mfg + "-" + mdl + "-A" + rel + "-" + Build.VERSION.SDK_INT + "-" + abi + "-" + hex;
    }

    private static String cleanToken(String raw, int maxLen) {
        if (raw == null) return "UNK";
        String c = raw.replaceAll("[^A-Za-z0-9]", "").toUpperCase(Locale.US);
        if (c.isEmpty()) return "UNK";
        return c.length() <= maxLen ? c : c.substring(0, maxLen);
    }

    public static List<Section> collectAll(Context ctx) {
        List<Section> sections = new ArrayList<>();

        Section diag = new Section("Diagnostic Build ID");
        diag.add("Build Number", getDeviceBuildCode());
        sections.add(diag);

        Section hw = new Section("Hardware & Device");
        hw.add("Manufacturer", Build.MANUFACTURER);
        hw.add("Brand", Build.BRAND);
        hw.add("Model", Build.MODEL);
        hw.add("Device Codename", Build.DEVICE);
        hw.add("Product", Build.PRODUCT);
        hw.add("Hardware / Board", Build.HARDWARE + " / " + Build.BOARD);
        hw.add("CPU ABIs", Arrays.toString(Build.SUPPORTED_ABIS));
        hw.add("CPU Cores", String.valueOf(Runtime.getRuntime().availableProcessors()));
        sections.add(hw);

        Section os = new Section("Operating System & Build");
        os.add("Android Version", Build.VERSION.RELEASE);
        os.add("SDK / API Level", String.valueOf(Build.VERSION.SDK_INT));
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            os.add("Security Patch", Build.VERSION.SECURITY_PATCH);
        }
        os.add("Build ID", Build.ID);
        os.add("Build Display", Build.DISPLAY);
        os.add("Build Type / Tags", Build.TYPE + " (" + Build.TAGS + ")");
        os.add("Bootloader", Build.BOOTLOADER);
        os.add("Kernel", System.getProperty("os.version"));
        sections.add(os);

        Section mem = new Section("Memory & Storage");
        try {
            ActivityManager am = (ActivityManager) ctx.getSystemService(Context.ACTIVITY_SERVICE);
            if (am != null) {
                ActivityManager.MemoryInfo mi = new ActivityManager.MemoryInfo();
                am.getMemoryInfo(mi);
                mem.add("Total RAM", formatGb(mi.totalMem));
                mem.add("Available RAM", formatGb(mi.availMem) + (mi.lowMemory ? " (Low)" : ""));
            }
        } catch (Exception ignored) {}

        try {
            File dataDir = Environment.getDataDirectory();
            StatFs sf = new StatFs(dataDir.getPath());
            long total = sf.getBlockCountLong() * sf.getBlockSizeLong();
            long avail = sf.getAvailableBlocksLong() * sf.getBlockSizeLong();
            mem.add("Internal Storage Total", formatGb(total));
            mem.add("Internal Storage Free", formatGb(avail));
        } catch (Exception ignored) {}

        boolean allFiles = Build.VERSION.SDK_INT >= Build.VERSION_CODES.R && Environment.isExternalStorageManager();
        mem.add("All-Files Storage Access", allFiles ? "Granted" : "Not Granted");
        sections.add(mem);

        Section disp = new Section("Display");
        DisplayMetrics dm = ctx.getResources().getDisplayMetrics();
        disp.add("Resolution", dm.widthPixels + " x " + dm.heightPixels + " px");
        disp.add("Density", dm.densityDpi + " dpi (" + String.format(Locale.US, "%.2fx", dm.density) + ")");
        disp.add("Smallest Width", Math.round(Math.min(dm.widthPixels, dm.heightPixels) / dm.density) + " dp");
        sections.add(disp);

        Section bat = new Section("Battery & Power");
        try {
            Intent bi = ctx.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (bi != null) {
                int level = bi.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = bi.getIntExtra(BatteryManager.EXTRA_SCALE, 100);
                int pct = scale > 0 ? Math.round((level * 100f) / scale) : -1;
                int status = bi.getIntExtra(BatteryManager.EXTRA_STATUS, -1);
                int temp = bi.getIntExtra(BatteryManager.EXTRA_TEMPERATURE, 0);
                int volt = bi.getIntExtra(BatteryManager.EXTRA_VOLTAGE, 0);
                String tech = bi.getStringExtra(BatteryManager.EXTRA_TECHNOLOGY);
                bat.add("Battery Level", pct >= 0 ? (pct + "%") : "Unknown");
                bat.add("Charging State", status == BatteryManager.BATTERY_STATUS_CHARGING ? "Charging"
                        : status == BatteryManager.BATTERY_STATUS_FULL ? "Full" : "Discharging");
                bat.add("Temperature", String.format(Locale.US, "%.1f °C", temp / 10.0));
                bat.add("Voltage", volt + " mV");
                bat.add("Technology", tech);
            }
        } catch (Exception ignored) {}
        sections.add(bat);

        Section sec = new Section("Network & Security Settings");
        try {
            ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
            NetworkInfo ni = cm != null ? cm.getActiveNetworkInfo() : null;
            sec.add("Active Network", (ni != null && ni.isConnected()) ? ni.getTypeName() : "Offline");
        } catch (Exception ignored) {}

        try {
            WifiManager wm = (WifiManager) ctx.getApplicationContext().getSystemService(Context.WIFI_SERVICE);
            if (wm != null) {
                WifiInfo wi = wm.getConnectionInfo();
                if (wi != null && wi.getIpAddress() != 0) {
                    int ip = wi.getIpAddress();
                    String ipStr = (ip & 0xFF) + "." + ((ip >> 8) & 0xFF) + "."
                            + ((ip >> 16) & 0xFF) + "." + ((ip >> 24) & 0xFF);
                    sec.add("Local Wi-Fi IP", ipStr);
                }
            }
        } catch (Exception ignored) {}

        try {
            int adb = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.ADB_ENABLED, 0);
            sec.add("USB Debugging (ADB)", adb == 1 ? "Enabled" : "Disabled");
        } catch (Exception ignored) {}

        try {
            int dev = Settings.Global.getInt(ctx.getContentResolver(), Settings.Global.DEVELOPMENT_SETTINGS_ENABLED, 0);
            sec.add("Developer Options", dev == 1 ? "Enabled" : "Disabled");
        } catch (Exception ignored) {}

        try {
            KeyguardManager km = (KeyguardManager) ctx.getSystemService(Context.KEYGUARD_SERVICE);
            if (km != null) {
                sec.add("Device Lock Screen", km.isDeviceSecure() ? "Secured" : "Not Secured");
            }
        } catch (Exception ignored) {}

        sec.add("Block Reach VPN", BlockStore.isVpnRunning() ? "Active (Filtering DNS)" : "Off");
        sections.add(sec);

        return sections;
    }

    private static String formatGb(long bytes) {
        double gb = bytes / (1024.0 * 1024.0 * 1024.0);
        return String.format(Locale.US, "%.2f GB", gb);
    }
}
