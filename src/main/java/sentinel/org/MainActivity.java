package sentinel.org;

import android.Manifest;
import android.animation.ObjectAnimator;
import android.app.Activity;
import android.app.AlertDialog;
import android.content.BroadcastReceiver;
import android.content.ClipData;
import android.content.ComponentName;
import android.content.IntentFilter;
import android.content.ClipboardManager;
import android.content.Context;
import android.content.DialogInterface;
import android.content.Intent;
import android.content.SharedPreferences;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Outline;
import android.graphics.Typeface;
import android.net.Uri;
import android.net.VpnService;
import android.os.Build;
import android.os.Bundle;
import android.os.Environment;
import android.os.Handler;
import android.os.Looper;
import android.os.PowerManager;
import android.provider.Settings;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewGroup;
import android.view.ViewOutlineProvider;
import android.view.Window;
import android.view.WindowManager;
import android.os.Process;
import android.view.animation.DecelerateInterpolator;
import android.webkit.CookieManager;
import android.webkit.RenderProcessGoneDetail;
import android.webkit.WebChromeClient;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebViewRenderProcess;
import android.widget.CheckBox;
import android.widget.CompoundButton;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.HorizontalScrollView;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ProgressBar;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.BufferedReader;
import java.io.File;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.net.URLEncoder;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Sentinel — Open-Source General Security
 *
 * Hardened & crash-proofed 4-page architecture:
 *  0. Shield         — False-positive-free on-device malware scan, blended UI, on-demand Device Info & diagnostic Build ID
 *  1. Safe Web       — Website Audit + pixel-clipped interactable WebView, isolated session teardown,
 *                      lazy/user-selected page saving, and clean Chromium sandbox teardown on exit
 *  2. Block Reach    — Fast 8-thread rootless VPN blocker, Hide IP (DoH) expandable panel, lingering Kill VPN notification,
 *                      auto-sync GitHub on activation, and process exit when VPN is off & app backgrounded
 *  3. APK Decompiler — Async progress-bar Custom File Selector & Installed Apps picker (zero lag) + multi-DEX decompiler
 */
public class MainActivity extends Activity implements BlockStore.Listener, ThreatFeedManager.SyncListener {

    private static final String UI_PREFS = "sentinel_ui_prefs";
    private static final String KEY_DARK = "dark_mode";
    private static final String KEY_ACCENT_INDEX = "accent_color_index";
    private static final String KEY_PICKED_ACCENT = "picked_initial_accent";
    private static final String KEY_LAST_WEB_URL = "last_web_url";
    private static final String KEY_LAST_WEB_ENGINE = "last_web_engine";
    private static final String KEY_USER_PICKED_WEB = "user_picked_web";
    private static final String KEY_PROMPTED_BATTERY = "prompted_unrestricted_battery";

    private static final int REQ_VPN = 4101;
    private static final int REQ_STORAGE = 4102;
    private static final int REQ_NOTIF = 4103;

    private static volatile boolean appForeground = false;

    public static boolean isAppForeground() {
        return appForeground;
    }

    private final Handler mainHandler = new Handler(Looper.getMainLooper());
    private ThemePalette theme;
    private boolean isDark = true;
    private int accentIndex = 0;
    private int currentTab = 0;

    // Root containers
    private FrameLayout rootOverlayHost;
    private FastfadeBannerView fastfadeBanner;
    private FirewallTabController firewallController;
    private int currentFirewallSubTab = 0;
    private final TextView[] fwSubTabs = new TextView[4];
    private final View[] fwSubViews = new View[4];
    private LinearLayout fwProfileStripHost;
    private TextView killSwitchBtn;
    private TextView fallbackBannerTv;
    private LinearLayout mainShell;
    private FrameLayout pageHost;
    private final View[] pages = new View[4];
    private final LinearLayout[] navItems = new LinearLayout[4];
    private final FrameLayout[] navIconPills = new FrameLayout[4];
    private final NavIconView[] navIcons = new NavIconView[4];
    private final TextView[] navLabels = new TextView[4];

    // Top bar
    private LinearLayout topVpnPill;
    private View topVpnDot;
    private TextView topVpnLabel;
    private TextView topSyncBtn;
    private LinearLayout topAccentBtn;
    private TextView topThemeBtn;

    // Page 0: Shield
    private RadarShieldView shieldRadar;
    private ProgressBar shieldProgress;
    private TextView shieldStatusText;
    private TextView shieldRunBtn;
    private LinearLayout shieldResultsBox;
    private boolean deviceScanning = false;

    // Page 1: Safe Web
    private EditText webUrlInput;
    private ProgressBar webAuditProgress;
    private TextView webAuditStatus;
    private LinearLayout webAuditResultsBox;
    private LinearLayout webBasisBox;
    private boolean webBasisExpanded = false;
    private boolean webAuditing = false;

    private WebView safeWebView;
    private ProgressBar webLoadBar;
    private TextView webCurrentTitle;
    private FrameLayout webViewSlotNormal;
    private FrameLayout webViewFullscreenOverlay;
    private boolean webFullscreen = false;
    private boolean webViewEverCreated = false;
    private boolean suppressKillForExternalIntent = false;
    private String activeWebEngine = "";
    private String activeAllowedHost = "";
    private String savedWebUrl = "";
    private int savedWebScrollY = 0;
    private boolean userPickedWebsite = false;
    private final List<TextView> webEngineChips = new ArrayList<>();

    // Page 2: Block Reach + Hide IP
    private RadarShieldView blockRadar;
    private TextView blockToggleBtn;
    private TextView blockStatsText;
    private TextView blockDiagText;
    private TextView tileDnsVal;
    private TextView tileBlockedVal;
    private TextView tileRamVal;
    private LinearLayout privateDnsWarnBox;
    private TextView privateDnsWarnMsg;
    private LinearLayout batteryWarnBox;
    private LinearLayout hideIpExpandedPanel;
    private TextView hideIpToggleBtn;
    private TextView hideIpStatusLabel;
    private TextView publicIpLabel;
    private boolean hideIpExpanded = false;
    private EditText blockDomainInput;
    private CheckBox cbAdsPreset;
    private CheckBox cbMalwarePreset;
    private CheckBox cbGithubPreset;
    private TextView keepAliveStatusBadge;
    private TextView blockEventsCountBadge;
    private TextView blockEventsViewAllBtn;
    private boolean vpnReceiverRegistered = false;
    private final java.util.concurrent.ExecutorService uiSyncExec = java.util.concurrent.Executors.newSingleThreadExecutor();
    private final BroadcastReceiver vpnStateReceiver = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            if (!appForeground || !isActivityAlive()) return;
            uiSyncExec.execute(new Runnable() {
                @Override
                public void run() {
                    BlockStore.syncFromDisk(MainActivity.this);
                    onBlockStateChanged();
                }
            });
        }
    };
    private LinearLayout blockDomainsList;
    private LinearLayout blockEventsList;
    private int lastRenderedBlockListsVersion = -1;
    private Boolean lastRenderedVpnOn = null;

    // Page 3: APK Decompiler
    private TextView storageStatusText;
    private TextView storageGrantBtn;
    private TextView apkLoadedTitle;
    private TextView apkLoadedMeta;
    private EditText apkSearchInput;
    private LinearLayout apkSubTabsBar;
    private LinearLayout apkContentBox;
    private ApkInspectorEngine.ApkReport currentApkReport;
    private int currentApkSubTab = 0;

    // Dynamic on-demand overlay
    private View activeDynamicOverlay = null;
    private boolean pendingVpnAfterNotif = false;

    private final Runnable debouncedBlockUiRefresh = new Runnable() {
        @Override
        public void run() {
            if (isActivityAlive()) refreshBlockReachUi();
        }
    };

    private final Runnable debouncedApkSearch = new Runnable() {
        @Override
        public void run() {
            if (isActivityAlive() && currentApkReport != null) renderApkSubTabContent();
        }
    };

    private boolean isActivityAlive() {
        return !isFinishing() && !isDestroyed();
    }

    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        CrashReporter.install(this);
        ThemePalette.initFonts(this);

        SharedPreferences sp = getSharedPreferences(UI_PREFS, MODE_PRIVATE);
        isDark = sp.getBoolean(KEY_DARK, true);
        accentIndex = sp.getInt(KEY_ACCENT_INDEX, 0);
        if (accentIndex < 0 || accentIndex >= ThemePalette.ACCENTS.length) accentIndex = 0;
        WebSessionStore.Session ws = WebSessionStore.load(this);
        if (ws.hasSavedPage() && !"NextDNS".equalsIgnoreCase(ws.engine) && !ws.url.contains("nextdns.io")) {
            userPickedWebsite = true;
            savedWebUrl = ws.url;
            activeWebEngine = ws.engine;
            savedWebScrollY = ws.scrollY;
            activeAllowedHost = allowedHostForEngine(activeWebEngine);
        }
        theme = ThemePalette.of(isDark, accentIndex);

        try { new File(getFilesDir(), "sentinel_nextdns_vault.dat").delete(); } catch (Throwable ignored) {}
        FirewallEngine.reloadFromDisk(this);
        FirewallEngine.applyScheduleIfDue(this);
        BlockStore.syncFromDisk(this);
        BlockStore.addListener(this);
        ThreatFeedManager.addListener(this);

        buildFullUi();

        // Automated 24-hour GitHub threat-feed sync check
        ThreatFeedManager.maybeAutoSync(this);

        // Never auto-popup crash/exit logs on launch.
        // On first launch, let the user choose their preferred accent color & appearance cleanly.
        if (!sp.getBoolean(KEY_PICKED_ACCENT, false)) {
            mainHandler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (isActivityAlive()) openAccentPickerOverlay(true);
                }
            }, 220);
        } else if (!sp.getBoolean(KEY_PROMPTED_BATTERY, false) && !isBatteryUnrestricted()) {
            sp.edit().putBoolean(KEY_PROMPTED_BATTERY, true).commit();
            mainHandler.postDelayed(new Runnable() {
                @Override
                public void run() {
                    if (isActivityAlive() && !isBatteryUnrestricted()) {
                        showUnrestrictedPowerPrompt();
                    }
                }
            }, 450);
        }
    }

    @Override
    protected void onStart() {
        super.onStart();
        appForeground = true;
        BlockStore.syncFromDisk(this);
        if (!vpnReceiverRegistered) {
            try {
                IntentFilter filter = new IntentFilter(BlockStore.ACTION_VPN_STATE_BROADCAST);
                if (Build.VERSION.SDK_INT >= 33) {
                    registerReceiver(vpnStateReceiver, filter, Context.RECEIVER_NOT_EXPORTED);
                } else {
                    registerReceiver(vpnStateReceiver, filter);
                }
                vpnReceiverRegistered = true;
            } catch (Throwable ignored) {}
        }
    }

    @Override
    protected void onStop() {
        super.onStop();
        appForeground = false;
        if (vpnReceiverRegistered) {
            try { unregisterReceiver(vpnStateReceiver); } catch (Throwable ignored) {}
            vpnReceiverRegistered = false;
        }
        if (safeWebView != null) {
            persistWebResumeStateSync();
            if (webFullscreen) {
                webFullscreen = false;
                if (webViewFullscreenOverlay != null) {
                    webViewFullscreenOverlay.removeAllViews();
                    webViewFullscreenOverlay.setVisibility(View.GONE);
                }
            }
            destroyWebViewCleanly();
        }

        // Cleanly release WebView on background without self-killing the UI process.
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (safeWebView != null) {
            try {
                safeWebView.onPause();
                safeWebView.pauseTimers();
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    safeWebView.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_WAIVED, true);
                }
            } catch (Throwable ignored) {}
        }
    }

    @Override
    protected void onDestroy() {
        appForeground = false;
        mainHandler.removeCallbacksAndMessages(null);
        BlockStore.removeListener(this);
        ThreatFeedManager.removeListener(this);
        destroyWebViewCleanly();
        super.onDestroy();
    }

    private void persistWebResumeStateSync() {
        try {
            String curUrl = safeWebView != null ? safeWebView.getUrl() : savedWebUrl;
            if (curUrl != null && curUrl.startsWith("http") && userPickedWebsite) {
                savedWebUrl = curUrl;
            }
            String curTitle = safeWebView != null && safeWebView.getTitle() != null ? safeWebView.getTitle().trim() : activeWebEngine;
            int scrollY = safeWebView != null ? safeWebView.getScrollY() : savedWebScrollY;
            savedWebScrollY = Math.max(0, scrollY);
            if (userPickedWebsite && savedWebUrl != null && savedWebUrl.startsWith("http")) {
                WebSessionStore.save(this, savedWebUrl, activeWebEngine, curTitle, savedWebScrollY, false);
            }
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                CookieManager.getInstance().flush();
            }
        } catch (Throwable ignored) {}
    }

    private void destroyWebViewCleanly() {
        if (safeWebView == null) return;
        try {
            safeWebView.onPause();
            safeWebView.pauseTimers();
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                safeWebView.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_WAIVED, true);
            }
            if (safeWebView.getParent() instanceof ViewGroup) {
                ((ViewGroup) safeWebView.getParent()).removeView(safeWebView);
            }
            safeWebView.stopLoading();
            safeWebView.loadUrl("about:blank");
            safeWebView.clearHistory();
            safeWebView.clearCache(true);
            safeWebView.clearFormData();
            safeWebView.removeAllViews();
            safeWebView.setWebChromeClient(null);
            // Swallow any late async onRenderProcessGone callback so Chromium NEVER kills the host process
            safeWebView.setWebViewClient(new WebViewClient() {
                @Override
                public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                    return true;
                }
            });
            safeWebView.destroy();
        } catch (Exception ignored) {
        } finally {
            safeWebView = null;
        }
    }

    private void showWebViewIdlePlaceholder(String message) {
        if (webViewSlotNormal == null) return;
        webViewSlotNormal.removeAllViews();
        TextView placeholder = makeLabel(message, 12f, theme.textMuted, false);
        placeholder.setGravity(Gravity.CENTER);
        placeholder.setPadding(dp(20), dp(20), dp(20), dp(20));
        webViewSlotNormal.addView(placeholder, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
    }

    @Override
    protected void onResume() {
        super.onResume();
        suppressKillForExternalIntent = false;
        BlockStore.syncFromDisk(this);
        if (currentTab == 1 && userPickedWebsite && safeWebView == null && !savedWebUrl.isEmpty()) {
            mountWebViewAndLoad(savedWebUrl);
        } else if (safeWebView != null && currentTab == 1) {
            try {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                    safeWebView.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_BOUND, true);
                }
                safeWebView.onResume();
                safeWebView.resumeTimers();
            } catch (Throwable ignored) {}
        }
        refreshStorageBanner();
        refreshBlockReachUi();
    }

    private boolean isBatteryUnrestricted() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.M) return true;
        try {
            PowerManager pm = (PowerManager) getSystemService(Context.POWER_SERVICE);
            return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        } catch (Throwable e) {
            return false;
        }
    }

    private void openUnrestrictedBatterySettings() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
            try {
                Intent i = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
                i.setData(Uri.parse("package:" + getPackageName()));
                suppressKillForExternalIntent = true; startActivity(i);
                return;
            } catch (Throwable ignored) {}
            try {
                suppressKillForExternalIntent = true; startActivity(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS));
                return;
            } catch (Throwable ignored) {}
        }
        try {
            Intent appInfo = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
            appInfo.setData(Uri.parse("package:" + getPackageName()));
            suppressKillForExternalIntent = true; startActivity(appInfo);
        } catch (Throwable ignored) {
            showFastfade("Open Settings -> Apps -> Sentinel -> Battery -> Unrestricted");
        }
    }

    private void openAlwaysOnVpnSettings() {
        try {
            suppressKillForExternalIntent = true; startActivity(new Intent(Settings.ACTION_VPN_SETTINGS));
            showFastfade("Tap Sentinel gear icon -> enable Always-on VPN");
            return;
        } catch (Throwable ignored) {}
        try {
            suppressKillForExternalIntent = true; startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS));
        } catch (Throwable ignored) {
            showFastfade("Open Settings -> Network & Internet -> VPN -> Sentinel -> Always-on VPN");
        }
    }

    private void openVivoOrOemBatterySettings() {
        String[][] oemTargets = {
                {"com.iqoo.powersaving", "com.iqoo.powersaving.PowerSavingManagerActivity"},
                {"com.vivo.abe", "com.vivo.abe.application.lifecycle.BgStartUpManagerActivity"},
                {"com.vivo.permissionmanager", "com.vivo.permissionmanager.activity.BgStartUpManagerActivity"},
                {"com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.BgStartUpManager"},
                {"com.iqoo.secure", "com.iqoo.secure.ui.phoneoptimize.AddWhiteListActivity"}
        };
        for (String[] t : oemTargets) {
            try {
                Intent i = new Intent();
                i.setComponent(new ComponentName(t[0], t[1]));
                suppressKillForExternalIntent = true; startActivity(i);
                showFastfade("Enable High Background Power Consumption & Autostart for Sentinel");
                return;
            } catch (Throwable ignored) {}
        }
        openUnrestrictedBatterySettings();
    }

    private void showUnrestrictedPowerPrompt() {
        try {
            new AlertDialog.Builder(this)
                    .setTitle("Enable Unrestricted Power")
                    .setMessage("To keep Sentinel's Block Reach VPN running reliably without Android/OEM background kills, allow Unrestricted battery usage for Sentinel.")
                    .setPositiveButton("Enable Now", new DialogInterface.OnClickListener() {
                        @Override
                        public void onClick(DialogInterface dialog, int which) {
                            openUnrestrictedBatterySettings();
                        }
                    })
                    .setNegativeButton("Later", null)
                    .show();
        } catch (Throwable ignored) {}
    }

    @Override
    public void onBackPressed() {
        if (activeDynamicOverlay != null) {
            closeDynamicOverlay();
            return;
        }
        if (webFullscreen) {
            setWebFullscreen(false);
            return;
        }
        if (currentTab == 1 && safeWebView != null && safeWebView.canGoBack()) {
            safeWebView.goBack();
            return;
        }

        super.onBackPressed();
    }

    // ==================== SHELL & THEME ====================

    private void applySystemBars() {
        try {
            Window w = getWindow();
            w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
            w.setStatusBarColor(theme.bg);
            w.setNavigationBarColor(theme.navBarBg);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                View decor = w.getDecorView();
                int flags = decor.getSystemUiVisibility();
                if (theme.dark) flags &= ~View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                else flags |= View.SYSTEM_UI_FLAG_LIGHT_STATUS_BAR;
                decor.setSystemUiVisibility(flags);
            }
        } catch (Exception ignored) {}
    }

    private void buildFullUi() {
        applySystemBars();

        activeDynamicOverlay = null;
        webFullscreen = false;
        lastRenderedBlockListsVersion = -1;
        lastRenderedVpnOn = null;
        if (safeWebView != null && safeWebView.getParent() instanceof ViewGroup) {
            ((ViewGroup) safeWebView.getParent()).removeView(safeWebView);
        }

        rootOverlayHost = new FrameLayout(this);
        rootOverlayHost.setBackgroundColor(theme.bg);

        mainShell = new LinearLayout(this);
        mainShell.setOrientation(LinearLayout.VERTICAL);
        mainShell.setBackgroundColor(theme.bg);
        rootOverlayHost.addView(mainShell, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        mainShell.addView(buildTopBar());

        pageHost = new FrameLayout(this);
        mainShell.addView(pageHost, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        firewallController = new FirewallTabController(this, createFirewallHost());
        pages[0] = buildShieldPage();
        pages[1] = buildSafeWebPage();
        pages[2] = buildBlockReachPage();
        pages[3] = buildApkDecompilerPage();

        for (int i = 0; i < 4; i++) {
            pages[i].setVisibility(i == currentTab ? View.VISIBLE : View.GONE);
            pageHost.addView(pages[i], new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }

        mainShell.addView(buildBottomNavBar());
        updateNavVisuals(false);

        webViewFullscreenOverlay = new FrameLayout(this);
        webViewFullscreenOverlay.setBackgroundColor(theme.bg);
        webViewFullscreenOverlay.setVisibility(View.GONE);
        rootOverlayHost.addView(webViewFullscreenOverlay, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));

        fastfadeBanner = new FastfadeBannerView(this, theme);
        rootOverlayHost.addView(fastfadeBanner, fastfadeBanner.createHostLayoutParams());

        setContentView(rootOverlayHost);

        refreshBlockReachUi();
        refreshStorageBanner();
        if (currentApkReport != null) {
            renderApkReport();
        }
    }

    private View buildTopBar() {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(16), dp(12), dp(14), dp(8));
        bar.setBackgroundColor(theme.bg);

        ImageView logo = new ImageView(this);
        logo.setImageResource(R.mipmap.ic_launcher_round);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(32), dp(32));
        logoLp.rightMargin = dp(10);
        bar.addView(logo, logoLp);

        LinearLayout titleWrap = new LinearLayout(this);
        titleWrap.setOrientation(LinearLayout.HORIZONTAL);
        titleWrap.setGravity(Gravity.CENTER_VERTICAL);

        TextView title = makeLabel("Sentinel", 18.5f, theme.textPrimary, true);
        LinearLayout.LayoutParams tLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        tLp.rightMargin = dp(8);
        titleWrap.addView(title, tLp);

        topVpnPill = new LinearLayout(this);
        topVpnPill.setOrientation(LinearLayout.HORIZONTAL);
        topVpnPill.setGravity(Gravity.CENTER_VERTICAL);
        topVpnPill.setPadding(dp(8), dp(4), dp(9), dp(4));
        topVpnPill.setBackground(ThemePalette.pill(this, theme.surfaceElevated));
        ThemePalette.addSpringTouch(topVpnPill);
        topVpnPill.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                switchTab(2);
            }
        });

        topVpnDot = new View(this);
        topVpnDot.setBackground(ThemePalette.circleDot(theme.textMuted));
        LinearLayout.LayoutParams dotLp = new LinearLayout.LayoutParams(dp(7), dp(7));
        dotLp.rightMargin = dp(5);
        topVpnPill.addView(topVpnDot, dotLp);

        topVpnLabel = makeLabel("Standby", 10.5f, theme.textSecondary, true);
        topVpnPill.addView(topVpnLabel);
        titleWrap.addView(topVpnPill);

        bar.addView(titleWrap, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        topSyncBtn = makePillButton(ThreatFeedManager.isSyncing() ? "Syncing..." : "DB",
                theme.accentSoft, theme.accent);
        topSyncBtn.setPadding(dp(10), dp(6), dp(10), dp(6));
        topSyncBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                showGitHubSyncDialog();
            }
        });
        LinearLayout.LayoutParams syncLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        syncLp.rightMargin = dp(6);
        bar.addView(topSyncBtn, syncLp);

        // Accent color switcher pill right beside DB Sync & Theme toggle
        topAccentBtn = new LinearLayout(this);
        topAccentBtn.setOrientation(LinearLayout.HORIZONTAL);
        topAccentBtn.setGravity(Gravity.CENTER_VERTICAL);
        topAccentBtn.setPadding(dp(9), dp(6), dp(9), dp(6));
        topAccentBtn.setBackground(ThemePalette.cardDrawable(this, theme.surfaceElevated, theme.border, 99));
        ThemePalette.addSpringTouch(topAccentBtn);
        View accentSwatch = new View(this);
        accentSwatch.setBackground(ThemePalette.circleDot(theme.accent));
        topAccentBtn.addView(accentSwatch, new LinearLayout.LayoutParams(dp(11), dp(11)));
        topAccentBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openAccentPickerOverlay(false);
            }
        });
        LinearLayout.LayoutParams accLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        accLp.rightMargin = dp(6);
        bar.addView(topAccentBtn, accLp);

        topThemeBtn = makePillButton(isDark ? "Light" : "Dark", theme.surfaceElevated, theme.textPrimary);
        topThemeBtn.setPadding(dp(10), dp(6), dp(10), dp(6));
        topThemeBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                isDark = !isDark;
                getSharedPreferences(UI_PREFS, MODE_PRIVATE).edit().putBoolean(KEY_DARK, isDark).commit();
                theme = ThemePalette.of(isDark, accentIndex);
                buildFullUi();
            }
        });
        bar.addView(topThemeBtn);
        return bar;
    }

    private View buildBottomNavBar() {
        LinearLayout wrapper = new LinearLayout(this);
        wrapper.setOrientation(LinearLayout.VERTICAL);
        wrapper.setBackgroundColor(theme.navBarBg);

        View divider = new View(this);
        divider.setBackgroundColor(theme.borderSubtle);
        wrapper.addView(divider, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(1)));

        LinearLayout nav = new LinearLayout(this);
        nav.setOrientation(LinearLayout.HORIZONTAL);
        nav.setPadding(dp(6), dp(5), dp(6), dp(6));

        NavIconView.Kind[] kinds = {
                NavIconView.Kind.SHIELD,
                NavIconView.Kind.SAFE_WEB,
                NavIconView.Kind.BLOCK_REACH,
                NavIconView.Kind.APK_DECOMPILER
        };
        String[] labels = {"Shield", "Safe Web", "Firewall", "APK Inspector"};

        for (int i = 0; i < 4; i++) {
            final int idx = i;
            LinearLayout item = new LinearLayout(this);
            item.setOrientation(LinearLayout.VERTICAL);
            item.setGravity(Gravity.CENTER);
            item.setPadding(dp(4), dp(6), dp(4), dp(6));

            FrameLayout iconPill = new FrameLayout(this);
            iconPill.setPadding(dp(16), dp(5), dp(16), dp(5));
            NavIconView icon = new NavIconView(this, kinds[i]);
            iconPill.addView(icon, new FrameLayout.LayoutParams(dp(22), dp(22), Gravity.CENTER));
            LinearLayout.LayoutParams pillLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            pillLp.bottomMargin = dp(3);
            item.addView(iconPill, pillLp);

            TextView lb = makeLabel(labels[i], 10.5f, theme.textMuted, true);
            lb.setGravity(Gravity.CENTER);
            lb.setMaxLines(1);
            lb.setEllipsize(TextUtils.TruncateAt.END);
            item.addView(lb);

            item.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    switchTab(idx);
                }
            });

            navItems[i] = item;
            navIconPills[i] = iconPill;
            navIcons[i] = icon;
            navLabels[i] = lb;
            nav.addView(item, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        }
        wrapper.addView(nav);
        return wrapper;
    }

    private void switchTab(int targetIdx) {
        if (targetIdx == currentTab || targetIdx < 0 || targetIdx >= 4) return;
        final View outgoing = pages[currentTab];
        final View incoming = pages[targetIdx];
        final float dir = targetIdx > currentTab ? 1f : -1f;
        currentTab = targetIdx;
        updateNavVisuals(true);

        outgoing.animate().cancel();
        incoming.animate().cancel();

        outgoing.setVisibility(View.GONE);
        incoming.setVisibility(View.VISIBLE);
        incoming.setAlpha(0f);
        incoming.setTranslationX(dir * dp(26));
        incoming.animate()
                .alpha(1f)
                .translationX(0f)
                .setDuration(230)
                .setInterpolator(new DecelerateInterpolator())
                .start();

        CrashReporter.logBreadcrumb(this, "Tab -> " + targetIdx);
        if (safeWebView != null && targetIdx != 1) {
            persistWebResumeStateSync();
            destroyWebViewCleanly();
            showWebViewIdlePlaceholder("sandboxed_process0 terminated to save RAM.\nReturn to Safe Web to resume your saved page.");
            CrashReporter.logBreadcrumb(this, "Terminated WebView sandboxed_process0 on tab switch");
        }
        if (targetIdx == 1 && userPickedWebsite && safeWebView == null && !savedWebUrl.isEmpty()) {
            mountWebViewAndLoad(savedWebUrl);
        }
    }

    private void updateNavVisuals(boolean animate) {
        for (int i = 0; i < 4; i++) {
            boolean active = (i == currentTab);
            navItems[i].setBackground(null);
            if (navIconPills[i] != null) {
                navIconPills[i].setBackground(active ? ThemePalette.pill(this, theme.accentSoft) : null);
            }
            navIcons[i].setIconState(active ? theme.accent : theme.textMuted, active, animate);
            navLabels[i].setTextColor(active ? theme.accent : theme.textMuted);
        }
    }

    // ==================== PAGE 0: SHIELD ====================

    private View buildShieldPage() {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout col = makePageColumn();
        sv.addView(col);

        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setGravity(Gravity.CENTER_HORIZONTAL);
        hero.setPadding(dp(14), dp(14), dp(14), dp(14));
        hero.setBackground(ThemePalette.softBlendedHero(this, theme.bgSoftBlend, theme.bg, theme.borderSubtle, 20));

        shieldRadar = new RadarShieldView(this);
        shieldRadar.applyTheme(theme);
        shieldRadar.showShieldMode("READY");
        LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(dp(112), dp(112));
        rLp.bottomMargin = dp(8);
        hero.addView(shieldRadar, rLp);

        TextView hTitle = makeLabel("On-Device Threat & Malware Scan", 17f, theme.textPrimary, true);
        hTitle.setGravity(Gravity.CENTER);
        hero.addView(hTitle);

        TextView hDesc = makeLabel(
                "Audits sideloaded apps, trojan permission combos, Downloads files, and OS posture with zero false positives on normal Play Store SDKs.",
                12.5f, theme.textSecondary, false);
        hDesc.setGravity(Gravity.CENTER);
        hero.addView(hDesc, marginTopBottom(5, 14));

        shieldProgress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        shieldProgress.setMax(100);
        shieldProgress.setProgress(0);
        shieldProgress.setVisibility(View.GONE);
        hero.addView(shieldProgress, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(8)));

        shieldStatusText = makeLabel("Ready to inspect your device.", 12f, theme.textMuted, false);
        shieldStatusText.setGravity(Gravity.CENTER);
        hero.addView(shieldStatusText, marginTopBottom(6, 14));

        shieldRunBtn = makePrimaryButton("Run Full Scan");
        shieldRunBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startFullDeviceScan();
            }
        });
        hero.addView(shieldRunBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        col.addView(hero, marginBottom(14));

        // Compressed Device Information Button
        LinearLayout deviceBtn = new LinearLayout(this);
        deviceBtn.setOrientation(LinearLayout.HORIZONTAL);
        deviceBtn.setGravity(Gravity.CENTER_VERTICAL);
        deviceBtn.setPadding(dp(15), dp(13), dp(15), dp(13));
        deviceBtn.setBackground(ThemePalette.cardDrawable(this, theme.surface, theme.borderSubtle, 16));
        ThemePalette.addSpringTouch(deviceBtn);
        deviceBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openDeviceInfoOverlay();
            }
        });

        LinearLayout devTextCol = new LinearLayout(this);
        devTextCol.setOrientation(LinearLayout.VERTICAL);
        devTextCol.addView(makeLabel("Device Information", 14f, theme.textPrimary, true));
        devTextCol.addView(makeLabel(DeviceInfoCollector.getCompactHeaderSummary(), 11.8f, theme.textSecondary, false), marginTop(2));
        deviceBtn.addView(devTextCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        deviceBtn.addView(makePillButton("Details", theme.accentSoft, theme.accent));
        col.addView(deviceBtn, marginBottom(14));

        LinearLayout basisCard = makeSoftCard();
        LinearLayout basisHead = new LinearLayout(this);
        basisHead.setOrientation(LinearLayout.HORIZONTAL);
        basisHead.setGravity(Gravity.CENTER_VERTICAL);
        basisHead.addView(makeLabel("Detection Basis", 13.5f, theme.textPrimary, true),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        final TextView basisToggle = makePillButton("Show", theme.surfaceElevated, theme.textSecondary);
        basisHead.addView(basisToggle);
        basisCard.addView(basisHead);

        final TextView basisBody = makeLabel(
                "Exact Malware Intel: Matches sideloaded endpoints against URLhaus & Phishing.Database (Play Store SDKs allowlisted).\n"
                + "Trojan Heuristics: Flags non-store apps combining SMS with overlay or silent install permissions.\n"
                + "File & OS Checks: Detects disguised .apk files, EICAR signatures in Downloads, and ADB status.",
                11.5f, theme.textSecondary, false);
        basisBody.setVisibility(View.GONE);
        basisCard.addView(basisBody, marginTop(6));
        basisCard.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean show = basisBody.getVisibility() != View.VISIBLE;
                basisBody.setVisibility(show ? View.VISIBLE : View.GONE);
                basisToggle.setText(show ? "Hide" : "Show");
            }
        });
        col.addView(basisCard, marginBottom(10));

        shieldResultsBox = new LinearLayout(this);
        shieldResultsBox.setOrientation(LinearLayout.VERTICAL);
        col.addView(shieldResultsBox);

        final String buildCode = DeviceInfoCollector.getDeviceBuildCode();
        TextView buildFooter = makeLabel("Build " + buildCode, 11f, theme.textMuted, false);
        buildFooter.setGravity(Gravity.CENTER);
        buildFooter.setPadding(dp(8), dp(10), dp(8), dp(6));
        buildFooter.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyText("Sentinel Build Number", buildCode);
            }
        });
        col.addView(buildFooter);

        return sv;
    }

    private void startFullDeviceScan() {
        if (deviceScanning) return;
        deviceScanning = true;
        shieldRunBtn.setText("Scanning Device...");
        shieldProgress.setVisibility(View.VISIBLE);
        animateProgress(shieldProgress, 6);
        shieldRadar.setAccentColors(theme.accent, theme.accentSecondary);
        shieldRadar.showShieldMode("SCANNING");
        shieldRadar.setActiveAnimation(true);
        shieldResultsBox.removeAllViews();

        final Context appCtx = getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                final DeviceScannerEngine.DeviceScanResult res = DeviceScannerEngine.runFullDeviceScan(
                        appCtx,
                        new DeviceScannerEngine.ProgressCallback() {
                            @Override
                            public void onProgress(final int percent, final String detail) {
                                mainHandler.post(new Runnable() {
                                    @Override
                                    public void run() {
                                        if (!isActivityAlive()) return;
                                        animateProgress(shieldProgress, percent);
                                        shieldStatusText.setText(detail);
                                    }
                                });
                            }
                        });

                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (!isActivityAlive()) return;
                        deviceScanning = false;
                        shieldRunBtn.setText("Run Full Scan Again");
                        shieldProgress.setVisibility(View.GONE);
                        shieldRadar.setActiveAnimation(false);

                        int ringColor = res.threatsFound > 0 ? theme.danger
                                : (res.warningsFound > 0 ? theme.warning : theme.success);
                        shieldRadar.setAccentColors(ringColor, theme.accentSecondary);
                        shieldRadar.setScore(res.score, res.verdict);
                        shieldStatusText.setText("Scanned " + res.appsScanned + " apps & " + res.filesScanned
                                + " files in " + String.format(Locale.US, "%.1fs", res.durationMs / 1000.0)
                                + "  •  " + res.threatsFound + " threats, " + res.warningsFound + " warnings");

                        renderDeviceScanResults(res);
                    }
                });
                } catch (final Throwable t) {
                    CrashReporter.logBreadcrumb(appCtx, "Device scan error: " + t.getClass().getSimpleName());
                    mainHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            if (!isActivityAlive()) return;
                            deviceScanning = false;
                            shieldRunBtn.setText("Run Full Scan");
                            shieldProgress.setVisibility(View.GONE);
                            shieldRadar.setActiveAnimation(false);
                            shieldStatusText.setText("Scan interrupted: " + t.getClass().getSimpleName());
                        }
                    });
                }
            }
        }, "SentinelDeviceScan").start();
    }

    private void renderDeviceScanResults(DeviceScannerEngine.DeviceScanResult res) {
        if (shieldResultsBox == null) return;
        shieldResultsBox.removeAllViews();
        for (DeviceScannerEngine.ThreatFinding f : res.findings) {
            LinearLayout card = makeSoftCard();
            int badgeBg;
            int badgeFg;
            switch (f.risk) {
                case THREAT: badgeBg = theme.dangerSoft; badgeFg = theme.danger; break;
                case WARN: badgeBg = theme.warningSoft; badgeFg = theme.warning; break;
                case SAFE: badgeBg = theme.successSoft; badgeFg = theme.success; break;
                default: badgeBg = theme.accentSoft; badgeFg = theme.accent; break;
            }
            LinearLayout top = new LinearLayout(this);
            top.setOrientation(LinearLayout.HORIZONTAL);
            TextView badge = makePillButton(f.risk.name() + "  •  " + f.category, badgeBg, badgeFg);
            badge.setTextSize(10.5f);
            top.addView(badge);
            card.addView(top);

            card.addView(makeLabel(f.title, 14f, theme.textPrimary, true), marginTop(6));
            card.addView(makeLabel(f.basis, 12f, theme.textSecondary, false), marginTop(4));
            if (f.action != null && !f.action.isEmpty()) {
                card.addView(makeLabel("Action: " + f.action, 11.5f, badgeFg, true), marginTop(5));
            }
            shieldResultsBox.addView(card, marginBottom(10));
        }
    }

    // ==================== PAGE 1: SAFE WEB ====================

    private View buildSafeWebPage() {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout col = makePageColumn();
        sv.addView(col);

        LinearLayout auditCard = makeSoftCard();
        auditCard.addView(makeLabel("Website Security Audit", 16f, theme.textPrimary, true));
        auditCard.addView(makeLabel(
                "Enter any URL or domain to audit its transport encryption, OWASP headers, and threat reputation, or pick a security tool below.",
                12f, theme.textSecondary, false), marginTopBottom(4, 10));

        webUrlInput = makeInput("Enter website or domain (e.g., example.com)");
        auditCard.addView(webUrlInput, marginBottom(10));

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        TextView runAuditBtn = makePrimaryButton("Run Website Audit");
        runAuditBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                startWebsiteAudit();
            }
        });
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.rightMargin = dp(8);
        btnRow.addView(runAuditBtn, lp1);

        TextView basisToggleBtn = makeSecondaryButton("Audit Basis");
        basisToggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                webBasisExpanded = !webBasisExpanded;
                if (webBasisExpanded) {
                    webBasisBox.setAlpha(0f);
                    webBasisBox.setVisibility(View.VISIBLE);
                    webBasisBox.animate().alpha(1f).setDuration(200).start();
                } else {
                    webBasisBox.setVisibility(View.GONE);
                }
            }
        });
        btnRow.addView(basisToggleBtn);
        auditCard.addView(btnRow);

        webBasisBox = new LinearLayout(this);
        webBasisBox.setOrientation(LinearLayout.VERTICAL);
        webBasisBox.setPadding(dp(12), dp(10), dp(12), dp(10));
        webBasisBox.setBackground(ThemePalette.roundedRect(this, theme.surfaceElevated, 12));
        webBasisBox.setVisibility(webBasisExpanded ? View.VISIBLE : View.GONE);
        webBasisBox.addView(makeLabel("How Website Security Audit Scores a Site", 13f, theme.accent, true));
        webBasisBox.addView(makeLabel(
                "1. Phishing Heuristics: Checks punycode lookalikes, raw IP hosts, deep subdomain spoofing, and '@' tricks.\n"
                + "2. DNS & IP Integrity: Verifies active DNS resolution.\n"
                + "3. SSL/TLS & Certificate Trust: Inspects TLS version, cipher suite, CA trust, and expiry.\n"
                + "4. OWASP Security Headers: Checks HTTPS redirect, HSTS, CSP, X-Frame-Options, nosniff, and Referrer-Policy.\n"
                + "5. Port Exposure: Checks whether sensitive ports (FTP 21, Telnet 23, MySQL 3306) are publicly reachable.\n"
                + "6. Threat Intelligence: Cross-checks confirmed malware/phishing feeds and URLhaus.",
                11.5f, theme.textSecondary, false), marginTop(4));
        auditCard.addView(webBasisBox, marginTop(10));

        webAuditProgress = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        webAuditProgress.setMax(100);
        webAuditProgress.setVisibility(View.GONE);
        auditCard.addView(webAuditProgress, marginTop(8));

        webAuditStatus = makeLabel("", 12f, theme.textSecondary, false);
        webAuditStatus.setVisibility(View.GONE);
        auditCard.addView(webAuditStatus, marginTop(4));

        webAuditResultsBox = new LinearLayout(this);
        webAuditResultsBox.setOrientation(LinearLayout.VERTICAL);
        auditCard.addView(webAuditResultsBox, marginTop(6));
        col.addView(auditCard, marginBottom(14));

        // Pixel-Aligned, Interactable Security WebView Card (Build 12 UI)
        LinearLayout webCard = makeSoftCard();
        LinearLayout wHead = new LinearLayout(this);
        wHead.setOrientation(LinearLayout.HORIZONTAL);
        wHead.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout wHeadCol = new LinearLayout(this);
        wHeadCol.setOrientation(LinearLayout.VERTICAL);
        wHeadCol.addView(makeLabel("Trusted Security WebView", 15.5f, theme.textPrimary, true));
        webCurrentTitle = makeLabel(
                userPickedWebsite && !activeWebEngine.isEmpty()
                        ? ("Saved: " + activeWebEngine)
                        : "Select a website tool below to open",
                11.5f, theme.textSecondary, false);
        wHeadCol.addView(webCurrentTitle);
        wHead.addView(wHeadCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView expandBtn = makePillButton("Expand", theme.accentSoft, theme.accent);
        expandBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (safeWebView == null) {
                    showFastfade("Select a website first");
                    return;
                }
                setWebFullscreen(true);
            }
        });
        wHead.addView(expandBtn);
        webCard.addView(wHead, marginBottom(10));

        HorizontalScrollView hsv = new HorizontalScrollView(this);
        hsv.setHorizontalScrollBarEnabled(false);
        LinearLayout chipRow = new LinearLayout(this);
        chipRow.setOrientation(LinearLayout.HORIZONTAL);
        webEngineChips.clear();

        final String[] engines = {
                "VirusTotal", "Safe Browsing", "SSL Labs", "URLScan.io", "ScamAdviser", "OWASP GitHub"
        };

        for (final String eng : engines) {
            TextView chip = makePillButton(eng, theme.surfaceElevated, theme.textPrimary);
            chip.setTag(eng);
            chip.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    loadWebEngine(eng, webUrlInput.getText().toString().trim());
                }
            });
            LinearLayout.LayoutParams cLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            cLp.rightMargin = dp(8);
            chipRow.addView(chip, cLp);
            webEngineChips.add(chip);
        }
        hsv.addView(chipRow);
        webCard.addView(hsv, marginBottom(8));
        updateWebEngineChipVisuals();

        LinearLayout ctrlRow = new LinearLayout(this);
        ctrlRow.setOrientation(LinearLayout.HORIZONTAL);
        ctrlRow.setGravity(Gravity.CENTER_VERTICAL);
        TextView backBtn = makePillButton("Back", theme.surfaceElevated, theme.textSecondary);
        backBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (safeWebView != null && safeWebView.canGoBack()) safeWebView.goBack();
            }
        });
        TextView reloadBtn = makePillButton("Reload", theme.surfaceElevated, theme.textSecondary);
        reloadBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (safeWebView != null) {
                    safeWebView.reload();
                } else if (!savedWebUrl.isEmpty()) {
                    mountWebViewAndLoad(savedWebUrl);
                }
            }
        });
        TextView clearCookieBtn = makePillButton("Clear Cookies", theme.surfaceElevated, theme.textSecondary);
        clearCookieBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    CookieManager.getInstance().removeAllCookies(null);
                    CookieManager.getInstance().flush();
                } catch (Exception ignored) {}
                showFastfade("Cookies Cleared", "Safe Web session cookies purged", FastfadeBannerView.TONE_ACCENT);
            }
        });
        LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bLp.rightMargin = dp(8);
        TextView killWvBtn = makePillButton("Kill", theme.dangerSoft, theme.danger);
        killWvBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (safeWebView != null) {
                    persistWebResumeStateSync();
                    destroyWebViewCleanly();
                    showWebViewIdlePlaceholder("sandboxed_process0 killed (saved URL + scroll).\nTap Reload or pick a tool above to resume.");
                    showFastfade("WebView sandboxed_process0 terminated");
                }
            }
        });
        ctrlRow.addView(backBtn, bLp);
        ctrlRow.addView(reloadBtn, bLp);
        ctrlRow.addView(killWvBtn, bLp);
        ctrlRow.addView(clearCookieBtn);
        webCard.addView(ctrlRow, marginBottom(8));

        webLoadBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        webLoadBar.setMax(100);
        webLoadBar.setVisibility(View.GONE);
        webCard.addView(webLoadBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(4)));

        // Outer frame with crisp border & inner rounded-clip WebView container
        FrameLayout webOuterBorder = new FrameLayout(this);
        webOuterBorder.setBackground(ThemePalette.cardDrawable(this, theme.inputBg, theme.border, 14));
        webOuterBorder.setPadding(dp(1), dp(1), dp(1), dp(1));

        webViewSlotNormal = new FrameLayout(this);
        webViewSlotNormal.setBackgroundColor(theme.inputBg);
        final float clipRad = dp(13);
        webViewSlotNormal.setOutlineProvider(new ViewOutlineProvider() {
            @Override
            public void getOutline(View view, Outline outline) {
                outline.setRoundRect(0, 0, view.getWidth(), view.getHeight(), clipRad);
            }
        });
        webViewSlotNormal.setClipToOutline(true);

        if (safeWebView != null) {
            if (safeWebView.getParent() instanceof ViewGroup) {
                ((ViewGroup) safeWebView.getParent()).removeView(safeWebView);
            }
            webViewSlotNormal.addView(safeWebView, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        } else {
            TextView placeholder = makeLabel(
                    "Choose VirusTotal, Safe Browsing, SSL Labs, URLScan.io, or another tool above.\nYour exact URL & scroll position are saved to file, and Chromium is hard-killed on background while VPN (:vpn) stays ON.",
                    12f, theme.textMuted, false);
            placeholder.setGravity(Gravity.CENTER);
            placeholder.setPadding(dp(20), dp(20), dp(20), dp(20));
            webViewSlotNormal.addView(placeholder, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }

        webOuterBorder.addView(webViewSlotNormal, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(490)));
        webCard.addView(webOuterBorder, new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, dp(492)));

        col.addView(webCard, marginBottom(12));
        return sv;
    }

    private void mountWebViewAndLoad(String urlToLoad) {
        if (safeWebView == null) {
            try {
                safeWebView = new WebView(this);
                webViewEverCreated = true;
            } catch (Throwable t) {
                CrashReporter.logBreadcrumb(this, "WebView init failed: " + t.getClass().getSimpleName());
                showFastfade("WebView unavailable on this device right now");
                return;
            }
            WebSettings ws = safeWebView.getSettings();
            ws.setJavaScriptEnabled(true);
            ws.setDomStorageEnabled(true);
            ws.setDatabaseEnabled(true);
            ws.setSupportZoom(true);
            ws.setBuiltInZoomControls(true);
            ws.setDisplayZoomControls(false);
            ws.setUseWideViewPort(true);
            ws.setLoadWithOverviewMode(true);
            ws.setAllowFileAccess(false);
            ws.setAllowContentAccess(false);
            ws.setAllowFileAccessFromFileURLs(false);
            ws.setAllowUniversalAccessFromFileURLs(false);
            ws.setGeolocationEnabled(false);
            ws.setMediaPlaybackRequiresUserGesture(true);
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                safeWebView.setRendererPriorityPolicy(WebView.RENDERER_PRIORITY_BOUND, true);
            }
            safeWebView.resumeTimers();

            safeWebView.setOnTouchListener(new View.OnTouchListener() {
                @Override
                public boolean onTouch(View v, MotionEvent event) {
                    if (v.getParent() != null) {
                        v.getParent().requestDisallowInterceptTouchEvent(true);
                    }
                    return false;
                }
            });

            try {
                CookieManager cm = CookieManager.getInstance();
                cm.setAcceptCookie(true);
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.LOLLIPOP) {
                    cm.setAcceptThirdPartyCookies(safeWebView, true);
                }
            } catch (Throwable ignored) {}

            safeWebView.setWebChromeClient(new WebChromeClient() {
                @Override
                public void onProgressChanged(WebView view, int newProgress) {
                    if (webLoadBar != null) {
                        webLoadBar.setVisibility(newProgress < 100 ? View.VISIBLE : View.GONE);
                        webLoadBar.setProgress(newProgress);
                    }
                }
            });

            safeWebView.setWebViewClient(new WebViewClient() {
                @Override
                public boolean shouldOverrideUrlLoading(WebView view, WebResourceRequest request) {
                    Uri uri = request.getUrl();
                    String host = uri != null && uri.getHost() != null ? uri.getHost().toLowerCase(Locale.US) : "";
                    if (isAllowedHost(host, activeAllowedHost, activeWebEngine)) {
                        return false;
                    }
                    showFastfade("Navigation locked to " + activeWebEngine + " so you stay focused.");
                    return true;
                }

                @Override
                public void onPageFinished(WebView view, String url) {
                    super.onPageFinished(view, url);
                    if (safeWebView == null || !isActivityAlive()) return;
                    try {
                        if (url != null && url.startsWith("http") && userPickedWebsite) {
                            savedWebUrl = url;
                            String t = view.getTitle() != null ? view.getTitle().trim() : activeWebEngine;
                            WebSessionStore.save(MainActivity.this, url, activeWebEngine, t, view.getScrollY(), false);
                        }
                        if (savedWebScrollY > 0) {
                            final int y = savedWebScrollY;
                            savedWebScrollY = 0;
                            view.postDelayed(new Runnable() {
                                @Override
                                public void run() {
                                    if (safeWebView != null && isActivityAlive()) safeWebView.scrollTo(0, y);
                                }
                            }, 200L);
                        }
                        if (webCurrentTitle != null) {
                            webCurrentTitle.setText("Active: " + activeWebEngine + " (Saved)");
                        }
                        String cssTrim = "javascript:(function(){"
                                + "var s=document.createElement('style');"
                                + "s.innerHTML='footer, .footer, #footer, .cookie-banner, #onetrust-banner-sdk, .ad-banner, aside.sidebar { display:none !important; } body { overflow-x:auto !important; }';"
                                + "document.head.appendChild(s);"
                                + "})();";
                        view.evaluateJavascript(cssTrim, null);
                        if ("SSL Labs".equals(activeWebEngine)) {
                            String sslFit = "javascript:(function(){"
                                    + "var m=document.querySelector('meta[name=viewport]');"
                                    + "if(!m){m=document.createElement('meta');m.name='viewport';document.head.appendChild(m);}"
                                    + "m.content='width=980, initial-scale=0.42, maximum-scale=3.0, user-scalable=yes';"
                                    + "})();";
                            view.evaluateJavascript(sslFit, null);
                        }
                    } catch (Throwable ignored) {}
                }

                @Override
                public boolean onRenderProcessGone(WebView view, RenderProcessGoneDetail detail) {
                    boolean didCrash = Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && detail != null && detail.didCrash();
                    CrashReporter.logBreadcrumb(MainActivity.this, "WebView renderer gone (didCrash=" + didCrash + ") - recovered cleanly");
                    if (webFullscreen) {
                        webFullscreen = false;
                        if (webViewFullscreenOverlay != null) {
                            webViewFullscreenOverlay.removeAllViews();
                            webViewFullscreenOverlay.setVisibility(View.GONE);
                        }
                    }
                    destroyWebViewCleanly();
                    if (isActivityAlive() && webViewSlotNormal != null) {
                        webViewSlotNormal.removeAllViews();
                        TextView msg = makeLabel(
                                "WebView renderer restarted to keep Sentinel stable.\nTap Reload or pick a tool above to reopen.",
                                12f, theme.textSecondary, false);
                        msg.setGravity(Gravity.CENTER);
                        msg.setPadding(dp(20), dp(20), dp(20), dp(20));
                        webViewSlotNormal.addView(msg, new FrameLayout.LayoutParams(
                                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
                    }
                    return true;
                }
            });

            if (webViewSlotNormal != null) {
                webViewSlotNormal.removeAllViews();
                webViewSlotNormal.addView(safeWebView, new FrameLayout.LayoutParams(
                        ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            }
        }

        safeWebView.loadUrl(urlToLoad);
    }

    private void loadWebEngine(String engine, String rawTarget) {
        activeWebEngine = engine;
        activeAllowedHost = allowedHostForEngine(engine);
        userPickedWebsite = true;
        savedWebScrollY = 0;
        updateWebEngineChipVisuals();

        String host = SecurityScanEngine.extractHost(rawTarget);
        String fullUrl = SecurityScanEngine.normalizeUrl(rawTarget);
        String targetUrl;
        try {
            switch (engine) {
                case "Safe Browsing":
                    targetUrl = host.isEmpty()
                            ? "https://transparencyreport.google.com/safe-browsing/search"
                            : "https://transparencyreport.google.com/safe-browsing/search?url=" + URLEncoder.encode(fullUrl, "UTF-8");
                    break;
                case "SSL Labs":
                    targetUrl = host.isEmpty()
                            ? "https://www.ssllabs.com/ssltest/"
                            : "https://www.ssllabs.com/ssltest/analyze.html?d=" + URLEncoder.encode(host, "UTF-8");
                    break;
                case "URLScan.io":
                    targetUrl = host.isEmpty()
                            ? "https://urlscan.io/"
                            : "https://urlscan.io/search/#" + URLEncoder.encode(host, "UTF-8");
                    break;
                case "ScamAdviser":
                    targetUrl = host.isEmpty()
                            ? "https://www.scamadviser.com/"
                            : "https://www.scamadviser.com/check-website/" + URLEncoder.encode(host, "UTF-8");
                    break;
                case "OWASP GitHub":
                    targetUrl = "https://github.com/OWASP/CheatSheetSeries";
                    break;
                default:
                    targetUrl = host.isEmpty()
                            ? "https://www.virustotal.com/gui/home/url"
                            : "https://www.virustotal.com/gui/search/" + URLEncoder.encode(host, "UTF-8");
                    break;
            }
        } catch (Exception e) {
            targetUrl = "https://www.virustotal.com/gui/home/url";
        }

        savedWebUrl = targetUrl;
        WebSessionStore.save(this, targetUrl, engine, engine, 0, false);

        if (webCurrentTitle != null) {
            webCurrentTitle.setText("Loading " + engine + "...");
        }
        mountWebViewAndLoad(targetUrl);
    }

    private void setWebFullscreen(boolean full) {
        if (webFullscreen == full || safeWebView == null) return;
        webFullscreen = full;
        if (safeWebView.getParent() instanceof ViewGroup) {
            ((ViewGroup) safeWebView.getParent()).removeView(safeWebView);
        }

        if (full) {
            webViewFullscreenOverlay.removeAllViews();
            LinearLayout fsCol = new LinearLayout(this);
            fsCol.setOrientation(LinearLayout.VERTICAL);
            fsCol.setBackgroundColor(theme.bg);

            LinearLayout fsBar = new LinearLayout(this);
            fsBar.setOrientation(LinearLayout.HORIZONTAL);
            fsBar.setGravity(Gravity.CENTER_VERTICAL);
            fsBar.setPadding(dp(14), dp(10), dp(14), dp(10));
            fsBar.setBackgroundColor(theme.navBarBg);

            TextView fsTitle = makeLabel(activeWebEngine + "  •  Expanded Window", 14.5f, theme.textPrimary, true);
            fsBar.addView(fsTitle, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView closeBtn = makePillButton("Exit Full Screen", theme.dangerSoft, theme.danger);
            closeBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    setWebFullscreen(false);
                }
            });
            fsBar.addView(closeBtn);
            fsCol.addView(fsBar);

            fsCol.addView(safeWebView, new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
            webViewFullscreenOverlay.addView(fsCol, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
            webViewFullscreenOverlay.setAlpha(0f);
            webViewFullscreenOverlay.setVisibility(View.VISIBLE);
            webViewFullscreenOverlay.animate().alpha(1f).setDuration(180).start();
        } else {
            webViewFullscreenOverlay.removeAllViews();
            webViewFullscreenOverlay.setVisibility(View.GONE);
            webViewSlotNormal.removeAllViews();
            webViewSlotNormal.addView(safeWebView, new FrameLayout.LayoutParams(
                    ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        }
    }

    private void updateWebEngineChipVisuals() {
        for (TextView chip : webEngineChips) {
            boolean sel = activeWebEngine.equals(chip.getTag());
            chip.setBackground(ThemePalette.pill(this, sel ? theme.accent : theme.surfaceElevated));
            chip.setTextColor(sel ? Color.WHITE : theme.textPrimary);
        }
    }

    private static String allowedHostForEngine(String engine) {
        if ("Safe Browsing".equals(engine)) return "google.com";
        if ("SSL Labs".equals(engine)) return "ssllabs.com";
        if ("URLScan.io".equals(engine)) return "urlscan.io";
        if ("ScamAdviser".equals(engine)) return "scamadviser.com";
        if ("OWASP GitHub".equals(engine)) return "github.com";
        return "virustotal.com";
    }

    private static boolean isAllowedHost(String host, String allowedRoot, String engine) {
        if (host.isEmpty()) return false;
        if (host.equals(allowedRoot) || host.endsWith("." + allowedRoot)
                || host.endsWith("gstatic.com") || host.endsWith("googleapis.com")
                || host.endsWith("cloudflare.com") || host.endsWith("hcaptcha.com")) {
            return true;
        }
        return false;
    }

    private void startWebsiteAudit() {
        final String raw = webUrlInput.getText().toString().trim();
        if (raw.isEmpty()) {
            showFastfade("Enter a website or domain first");
            return;
        }
        if (webAuditing) return;
        webAuditing = true;
        webAuditProgress.setVisibility(View.VISIBLE);
        animateProgress(webAuditProgress, 10);
        webAuditStatus.setVisibility(View.VISIBLE);
        webAuditStatus.setText("Running multi-layer website security audit...");
        webAuditResultsBox.removeAllViews();

        final Context appCtx = getApplicationContext();
        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                final String host = SecurityScanEngine.extractHost(raw);
                final boolean inMalwareFeed = ThreatFeedManager.isMalwareDomain(appCtx, host);
                final SecurityScanEngine.ScanResult res = SecurityScanEngine.runFullScan(raw,
                        new SecurityScanEngine.ProgressCallback() {
                            @Override
                            public void onStep(final int percent, final String statusText) {
                                mainHandler.post(new Runnable() {
                                    @Override
                                    public void run() {
                                        if (!isActivityAlive()) return;
                                        animateProgress(webAuditProgress, percent);
                                        webAuditStatus.setText(statusText);
                                    }
                                });
                            }
                        });

                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (!isActivityAlive()) return;
                        webAuditing = false;
                        webAuditProgress.setVisibility(View.GONE);
                        int finalScore = inMalwareFeed ? Math.min(res.score, 20) : res.score;
                        String grade = inMalwareFeed ? "FLAGGED MALICIOUS" : res.grade;
                        webAuditStatus.setText("Score: " + finalScore + "/100 (" + grade + ")  •  " + res.targetHost);
                        renderWebsiteAuditResults(res, inMalwareFeed);
                    }
                });
                } catch (final Throwable t) {
                    CrashReporter.logBreadcrumb(appCtx, "Website audit error: " + t.getClass().getSimpleName());
                    mainHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            if (!isActivityAlive()) return;
                            webAuditing = false;
                            webAuditProgress.setVisibility(View.GONE);
                            webAuditStatus.setText("Audit interrupted: " + t.getClass().getSimpleName());
                        }
                    });
                }
            }
        }, "SentinelWebAudit").start();
    }

    private void renderWebsiteAuditResults(final SecurityScanEngine.ScanResult res, boolean inMalwareFeed) {
        if (webAuditResultsBox == null) return;
        webAuditResultsBox.removeAllViews();
        if (inMalwareFeed) {
            LinearLayout alert = new LinearLayout(this);
            alert.setOrientation(LinearLayout.VERTICAL);
            alert.setPadding(dp(12), dp(10), dp(12), dp(10));
            alert.setBackground(ThemePalette.cardDrawable(this, theme.dangerSoft, theme.danger, 12));
            alert.addView(makeLabel("HIGH RISK  •  Confirmed in Malware/Phishing Feed", 13f, theme.danger, true));
            alert.addView(makeLabel("'" + res.targetHost + "' matched Phishing.Database / URLhaus. Consider blocking it in Block Reach.", 11.5f, theme.textPrimary, false), marginTop(4));
            webAuditResultsBox.addView(alert, marginBottom(8));
        }

        for (SecurityScanEngine.Finding f : res.findings) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.VERTICAL);
            row.setPadding(dp(10), dp(8), dp(10), dp(8));
            int fg = f.severity == SecurityScanEngine.Severity.HIGH ? theme.danger
                    : f.severity == SecurityScanEngine.Severity.WARN ? theme.warning
                    : f.severity == SecurityScanEngine.Severity.PASS ? theme.success : theme.accent;
            row.setBackground(ThemePalette.roundedRect(this, theme.surfaceElevated, 10));
            row.addView(makeLabel("[" + f.severity.name() + "] " + f.category + " — " + f.title, 12.5f, fg, true));
            row.addView(makeLabel(f.detail, 11.5f, theme.textSecondary, false), marginTop(2));
            if (f.tip != null && !f.tip.isEmpty()) {
                row.addView(makeLabel("Fix: " + f.tip, 11f, theme.textPrimary, false), marginTop(2));
            }
            webAuditResultsBox.addView(row, marginBottom(6));
        }

        TextView copyBtn = makeSecondaryButton("Copy Audit Report");
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyText("Sentinel Audit Report", res.toShareableReport());
            }
        });
        webAuditResultsBox.addView(copyBtn, marginTop(4));
    }

    // ==================== PAGE 2: BLOCK REACH + HIDE IP ====================

    private View buildBlockReachPage() {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout rootCol = makePageColumn();
        sv.addView(rootCol);

        // Clean 4-pill segmented sub-bar (Overview · Rules · Apps · Auto)
        LinearLayout segBar = new LinearLayout(this);
        segBar.setOrientation(LinearLayout.HORIZONTAL);
        segBar.setPadding(dp(4), dp(4), dp(4), dp(4));
        segBar.setBackground(ThemePalette.cardDrawable(this, theme.surface, theme.borderSubtle, 11));
        String[] segNames = {"Overview", "DNS & Rules", "Apps", "Auto"};
        for (int i = 0; i < 4; i++) {
            final int idx = i;
            TextView tab = makeLabel(segNames[i], 11.5f, theme.textSecondary, true);
            tab.setGravity(Gravity.CENTER);
            tab.setSingleLine(true);
            tab.setPadding(dp(6), dp(7), dp(6), dp(7));
            tab.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    switchFirewallSubTab(idx);
                }
            });
            fwSubTabs[i] = tab;
            segBar.addView(tab, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        }
        rootCol.addView(segBar, marginBottom(10));

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        fwSubViews[0] = col;
        rootCol.addView(col);

        fwSubViews[1] = firewallController.buildDnsRulesSubPage();
        fwSubViews[2] = firewallController.buildAppsSubPage();
        fwSubViews[3] = firewallController.buildAutoBackupSubPage();
        for (int i = 1; i < 4; i++) {
            fwSubViews[i].setVisibility(View.GONE);
            rootCol.addView(fwSubViews[i]);
        }
        switchFirewallSubTab(currentFirewallSubTab);

        // Profile Strip at top of Overview
        fwProfileStripHost = new LinearLayout(this);
        fwProfileStripHost.setOrientation(LinearLayout.VERTICAL);
        fwProfileStripHost.addView(firewallController.buildProfileStrip());
        col.addView(fwProfileStripHost, marginBottom(10));

        LinearLayout hero = new LinearLayout(this);
        hero.setOrientation(LinearLayout.VERTICAL);
        hero.setGravity(Gravity.CENTER_HORIZONTAL);
        hero.setPadding(dp(14), dp(12), dp(14), dp(12));
        hero.setBackground(ThemePalette.softBlendedHero(this, theme.bgSoftBlend, theme.bg, theme.borderSubtle, 20));

        blockRadar = new RadarShieldView(this);
        blockRadar.applyTheme(theme);
        LinearLayout.LayoutParams rLp = new LinearLayout.LayoutParams(dp(104), dp(104));
        rLp.bottomMargin = dp(6);
        hero.addView(blockRadar, rLp);

        hero.addView(makeLabel("Block Reach  •  DNS Firewall", 15.5f, theme.textPrimary, true), marginBottom(4));

        blockStatsText = makeLabel("", 12f, theme.accent, true);
        blockStatsText.setGravity(Gravity.CENTER);
        hero.addView(blockStatsText, marginBottom(4));

        // 3-Column Material 3 Tonal Telemetry Strip
        LinearLayout telemetryRow = new LinearLayout(this);
        telemetryRow.setOrientation(LinearLayout.HORIZONTAL);

        tileDnsVal = makeLabel("0 / 0", 13f, theme.textPrimary, true);
        tileDnsVal.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tileBlockedVal = makeLabel("0", 13f, theme.accent, true);
        tileBlockedVal.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);
        tileRamVal = makeLabel("Standby", 13f, theme.success, true);
        tileRamVal.setTypeface(Typeface.MONOSPACE, Typeface.BOLD);

        LinearLayout t1 = makeTelemetryTile("DNS RX / OK", tileDnsVal);
        LinearLayout t2 = makeTelemetryTile("BLOCKED", tileBlockedVal);
        LinearLayout t3 = makeTelemetryTile(":vpn PROCESS", tileRamVal);

        LinearLayout.LayoutParams tl1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tl1.rightMargin = dp(6);
        LinearLayout.LayoutParams tl2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        tl2.rightMargin = dp(6);
        LinearLayout.LayoutParams tl3 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);

        telemetryRow.addView(t1, tl1);
        telemetryRow.addView(t2, tl2);
        telemetryRow.addView(t3, tl3);
        hero.addView(telemetryRow, marginTopBottom(4, 8));

        blockDiagText = makeLabel("Standby", 10.5f, theme.textMuted, false);
        blockDiagText.setVisibility(View.GONE);
        hero.addView(blockDiagText);

        privateDnsWarnBox = new LinearLayout(this);
        privateDnsWarnBox.setOrientation(LinearLayout.VERTICAL);
        privateDnsWarnBox.setPadding(dp(12), dp(10), dp(12), dp(10));
        privateDnsWarnBox.setBackground(ThemePalette.cardDrawable(this, theme.warningSoft, theme.warning, 12));
        privateDnsWarnBox.setVisibility(View.GONE);
        privateDnsWarnMsg = makeLabel("", 11.5f, theme.warning, true);
        privateDnsWarnBox.addView(privateDnsWarnMsg, marginBottom(6));
        TextView openDnsSettingsBtn = makePillButton("Open Network Settings (Set Private DNS to Off/Auto)", theme.surface, theme.textPrimary);
        openDnsSettingsBtn.setGravity(Gravity.CENTER);
        openDnsSettingsBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    suppressKillForExternalIntent = true; startActivity(new Intent(Settings.ACTION_WIRELESS_SETTINGS));
                } catch (Exception e) {
                    try { suppressKillForExternalIntent = true; startActivity(new Intent(Settings.ACTION_SETTINGS)); } catch (Exception ignored) {}
                }
            }
        });
        privateDnsWarnBox.addView(openDnsSettingsBtn);
        hero.addView(privateDnsWarnBox, marginBottom(10));

        batteryWarnBox = new LinearLayout(this);
        batteryWarnBox.setOrientation(LinearLayout.VERTICAL);
        batteryWarnBox.setPadding(dp(12), dp(10), dp(12), dp(10));
        batteryWarnBox.setBackground(ThemePalette.cardDrawable(this, theme.accentSoft, theme.accent, 12));
        batteryWarnBox.setVisibility(View.GONE);
        batteryWarnBox.addView(makeLabel("Background power is restricted — OEMs may kill the VPN when idle.", 11.5f, theme.accent, true), marginBottom(6));
        TextView enableBatBtn = makePillButton("Enable Unrestricted Power", theme.surface, theme.textPrimary);
        enableBatBtn.setGravity(Gravity.CENTER);
        enableBatBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openUnrestrictedBatterySettings();
            }
        });
        batteryWarnBox.addView(enableBatBtn);
        hero.addView(batteryWarnBox, marginBottom(10));

        blockToggleBtn = makePrimaryButton("Turn ON Block Reach");
        blockToggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                toggleBlockReachVpn();
            }
        });
        hero.addView(blockToggleBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        // Emergency Kill Switch + DNS Leak Check quick row
        LinearLayout quickOps = new LinearLayout(this);
        quickOps.setOrientation(LinearLayout.HORIZONTAL);
        boolean ksActive = FirewallEngine.isEmergencyKillSwitch(this);
        killSwitchBtn = makePillButton(ksActive ? "Kill Switch: ACTIVE" : "Emergency Kill Switch",
                ksActive ? theme.danger : theme.dangerSoft,
                ksActive ? Color.WHITE : theme.danger);
        killSwitchBtn.setGravity(Gravity.CENTER);
        killSwitchBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean next = !FirewallEngine.isEmergencyKillSwitch(MainActivity.this);
                FirewallEngine.setEmergencyKillSwitch(MainActivity.this, next);
                if (BlockStore.isVpnRunning()) reloadBlockReachVpn();
                refreshBlockReachUi();
                showFastfade(next ? "Emergency Kill Switch ON" : "Kill Switch Released",
                        next ? "Blocking all DNS resolution through VPN" : "Normal profile rules restored",
                        next ? FastfadeBannerView.TONE_DANGER : FastfadeBannerView.TONE_SUCCESS);
            }
        });
        LinearLayout.LayoutParams ksLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1.15f);
        ksLp.rightMargin = dp(8);
        quickOps.addView(killSwitchBtn, ksLp);

        TextView leakBtn = makePillButton("DNS Leak Check", theme.surfaceElevated, theme.textPrimary);
        leakBtn.setGravity(Gravity.CENTER);
        leakBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                firewallController.runDnsLeakCheck();
            }
        });
        quickOps.addView(leakBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.85f));
        hero.addView(quickOps, marginTop(8));

        fallbackBannerTv = makeLabel("", 10.8f, theme.warning, true);
        fallbackBannerTv.setPadding(dp(10), dp(6), dp(10), dp(6));
        fallbackBannerTv.setBackground(ThemePalette.cardDrawable(this, theme.warningSoft, theme.warning, 8));
        fallbackBannerTv.setVisibility(View.GONE);
        hero.addView(fallbackBannerTv, marginTop(8));

        // Expandable "Hide IP" widget right below "Turn ON Block Reach"
        LinearLayout hideIpRow = new LinearLayout(this);
        hideIpRow.setOrientation(LinearLayout.HORIZONTAL);
        hideIpRow.setGravity(Gravity.CENTER_VERTICAL);
        hideIpRow.setPadding(dp(14), dp(11), dp(14), dp(11));
        hideIpRow.setBackground(ThemePalette.cardDrawable(this, theme.surface, theme.borderSubtle, 14));
        ThemePalette.addSpringTouch(hideIpRow);
        hideIpRow.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                hideIpExpanded = !hideIpExpanded;
                if (hideIpExpanded) {
                    hideIpExpandedPanel.setAlpha(0f);
                    hideIpExpandedPanel.setVisibility(View.VISIBLE);
                    hideIpExpandedPanel.animate().alpha(1f).setDuration(200).start();
                } else {
                    hideIpExpandedPanel.setVisibility(View.GONE);
                }
            }
        });

        LinearLayout hCol = new LinearLayout(this);
        hCol.setOrientation(LinearLayout.VERTICAL);
        hCol.addView(makeLabel("Hide IP & DNS Privacy", 13.5f, theme.textPrimary, true));
        hideIpStatusLabel = makeLabel("Tap to configure encrypted DNS-over-HTTPS (DoH)", 11.2f, theme.textSecondary, false);
        hCol.addView(hideIpStatusLabel);
        hideIpRow.addView(hCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        hideIpRow.addView(makePillButton("Options", theme.purpleSoft, theme.purple));
        hero.addView(hideIpRow, marginTop(10));

        hideIpExpandedPanel = new LinearLayout(this);
        hideIpExpandedPanel.setOrientation(LinearLayout.VERTICAL);
        hideIpExpandedPanel.setPadding(dp(14), dp(12), dp(14), dp(12));
        hideIpExpandedPanel.setBackground(ThemePalette.roundedRect(this, theme.surfaceElevated, 14));
        hideIpExpandedPanel.setVisibility(hideIpExpanded ? View.VISIBLE : View.GONE);

        hideIpExpandedPanel.addView(makeLabel(
                "Encrypts all DNS lookups through Cloudflare DNS-over-HTTPS (1.1.1.1/dns-query) so your ISP and local Wi-Fi cannot track or log which sites you visit.",
                11.8f, theme.textSecondary, false), marginBottom(10));

        hideIpToggleBtn = makeSecondaryButton("Enable Hide IP (DoH)");
        hideIpToggleBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean next = !BlockStore.isHideIpEnabled(MainActivity.this);
                BlockStore.setHideIpEnabled(MainActivity.this, next);
                if (BlockStore.isVpnRunning()) reloadBlockReachVpn();
                showFastfade(next ? "Hide IP (Encrypted DoH) enabled" : "Hide IP disabled");
            }
        });
        hideIpExpandedPanel.addView(hideIpToggleBtn, marginBottom(8));

        LinearLayout ipCheckRow = new LinearLayout(this);
        ipCheckRow.setOrientation(LinearLayout.HORIZONTAL);
        ipCheckRow.setGravity(Gravity.CENTER_VERTICAL);
        publicIpLabel = makeLabel("Public IP: Tap Check", 11.8f, theme.textPrimary, true);
        ipCheckRow.addView(publicIpLabel, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView checkIpBtn = makePillButton("Check IP", theme.accentSoft, theme.accent);
        checkIpBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                fetchPublicIpAsync();
            }
        });
        ipCheckRow.addView(checkIpBtn);
        hideIpExpandedPanel.addView(ipCheckRow);
        hero.addView(hideIpExpandedPanel, marginTop(8));

        // Permanent 24/7 persistence status + OS hardening shortcuts (no toggle needed)
        LinearLayout keepAliveCard = new LinearLayout(this);
        keepAliveCard.setOrientation(LinearLayout.VERTICAL);
        keepAliveCard.setPadding(dp(12), dp(10), dp(12), dp(10));
        keepAliveCard.setBackground(ThemePalette.cardDrawable(this, theme.surface, theme.borderSubtle, 12));

        keepAliveStatusBadge = makeLabel("24/7 Keep-Alive engages automatically while VPN is ON",
                11.2f, theme.textSecondary, true);
        keepAliveCard.addView(keepAliveStatusBadge, marginBottom(8));

        LinearLayout keepBtnRow = new LinearLayout(this);
        keepBtnRow.setOrientation(LinearLayout.HORIZONTAL);

        TextView alwaysOnBtn = makePillButton("Always-On VPN", theme.accentSoft, theme.accent);
        alwaysOnBtn.setGravity(Gravity.CENTER);
        alwaysOnBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openAlwaysOnVpnSettings();
            }
        });
        LinearLayout.LayoutParams aLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        aLp.rightMargin = dp(8);
        keepBtnRow.addView(alwaysOnBtn, aLp);

        TextView oemBatBtn = makePillButton("OEM Power", theme.surfaceElevated, theme.textPrimary);
        oemBatBtn.setGravity(Gravity.CENTER);
        oemBatBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openVivoOrOemBatterySettings();
            }
        });
        keepBtnRow.addView(oemBatBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        keepAliveCard.addView(keepBtnRow);
        hero.addView(keepAliveCard, marginTop(10));

        col.addView(hero, marginBottom(14));

        LinearLayout addCard = makeSoftCard();
        addCard.addView(makeLabel("Block a URL or Domain", 14.5f, theme.textPrimary, true));
        addCard.addView(makeLabel("Enter any URL or domain to block. Rules take effect whenever Block Reach is ON.", 11.5f, theme.textSecondary, false), marginTopBottom(4, 8));

        blockDomainInput = makeInput("e.g., ads.example.com or https://tracker.site");
        addCard.addView(blockDomainInput, marginBottom(8));

        TextView addBtn = makePrimaryButton("Block This Domain");
        addBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String raw = blockDomainInput.getText().toString().trim();
                String norm = BlockStore.normalizeDomain(raw);
                if (norm.isEmpty()) {
                    showFastfade("Enter a valid domain like example.com");
                    return;
                }
                BlockStore.addDomain(MainActivity.this, norm);
                blockDomainInput.setText("");
                showFastfade("Added " + norm);
                if (BlockStore.isVpnRunning()) reloadBlockReachVpn();
            }
        });
        addCard.addView(addBtn, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));

        cbAdsPreset = makeCheckbox("Block Ads & Trackers starter list (" + BlockStore.ADS_TRACKERS_PRESET.length + " domains)",
                BlockStore.isAdsPresetEnabled(this));
        cbAdsPreset.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                BlockStore.setAdsPresetEnabled(MainActivity.this, isChecked);
                if (BlockStore.isVpnRunning()) reloadBlockReachVpn();
            }
        });
        addCard.addView(cbAdsPreset, marginTop(10));

        cbMalwarePreset = makeCheckbox("Block Malware test domains (" + BlockStore.MALWARE_TEST_PRESET.length + " domains)",
                BlockStore.isMalwarePresetEnabled(this));
        cbMalwarePreset.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                BlockStore.setMalwarePresetEnabled(MainActivity.this, isChecked);
                if (BlockStore.isVpnRunning()) reloadBlockReachVpn();
            }
        });
        addCard.addView(cbMalwarePreset, marginTop(4));

        cbGithubPreset = makeCheckbox("Auto-block GitHub Malware & Tracker DB (" + ThreatFeedManager.getDomainCount(this) + " domains)",
                ThreatFeedManager.isBlockGithubInVpn(this));
        cbGithubPreset.setOnCheckedChangeListener(new CompoundButton.OnCheckedChangeListener() {
            @Override
            public void onCheckedChanged(CompoundButton buttonView, boolean isChecked) {
                ThreatFeedManager.setBlockGithubInVpn(MainActivity.this, isChecked);
                if (BlockStore.isVpnRunning()) reloadBlockReachVpn();
            }
        });
        addCard.addView(cbGithubPreset, marginTop(4));
        col.addView(addCard, marginBottom(14));

        LinearLayout listCard = makeSoftCard();
        listCard.addView(makeLabel("Blocked URLs & Domains", 14.5f, theme.textPrimary, true));
        blockDomainsList = new LinearLayout(this);
        blockDomainsList.setOrientation(LinearLayout.VERTICAL);
        listCard.addView(blockDomainsList, marginTop(8));
        col.addView(listCard, marginBottom(14));

        LinearLayout logCard = makeSoftCard();
        LinearLayout logHead = new LinearLayout(this);
        logHead.setOrientation(LinearLayout.HORIZONTAL);
        logHead.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout logTitleWrap = new LinearLayout(this);
        logTitleWrap.setOrientation(LinearLayout.HORIZONTAL);
        logTitleWrap.setGravity(Gravity.CENTER_VERTICAL);
        logTitleWrap.addView(makeLabel("Live Blocked Activity", 13.5f, theme.textPrimary, true));
        blockEventsCountBadge = makeLabel("0", 10.5f, theme.textSecondary, true);
        blockEventsCountBadge.setPadding(dp(7), dp(2), dp(7), dp(2));
        blockEventsCountBadge.setBackground(ThemePalette.pill(this, theme.surfaceElevated));
        LinearLayout.LayoutParams cntLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        cntLp.leftMargin = dp(7);
        logTitleWrap.addView(blockEventsCountBadge, cntLp);
        logHead.addView(logTitleWrap, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        blockEventsViewAllBtn = makePillButton("All", theme.accentSoft, theme.accent);
        blockEventsViewAllBtn.setPadding(dp(10), dp(4), dp(10), dp(4));
        blockEventsViewAllBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                firewallController.openLiveQueryLogOverlay();
            }
        });
        LinearLayout.LayoutParams vaLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        vaLp.rightMargin = dp(6);
        logHead.addView(blockEventsViewAllBtn, vaLp);

        TextView clearBtn = makePillButton("Clear", theme.surfaceElevated, theme.textSecondary);
        clearBtn.setPadding(dp(10), dp(4), dp(10), dp(4));
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                BlockStore.clearRecentEvents(MainActivity.this);
            }
        });
        logHead.addView(clearBtn);
        logCard.addView(logHead);

        blockEventsList = new LinearLayout(this);
        blockEventsList.setOrientation(LinearLayout.VERTICAL);
        blockEventsList.setPadding(dp(10), dp(8), dp(10), dp(8));
        blockEventsList.setBackground(ThemePalette.cardDrawable(this, theme.inputBg, theme.borderSubtle, 10));
        logCard.addView(blockEventsList, marginTop(8));
        col.addView(logCard, marginBottom(14));

        return sv;
    }

    private void fetchPublicIpAsync() {
        if (publicIpLabel != null) publicIpLabel.setText("Public IP: Checking...");
        new Thread(new Runnable() {
            @Override
            public void run() {
                String result = "Offline";
                HttpURLConnection conn = null;
                try {
                    URL u = new URL("https://api.ipify.org");
                    conn = (HttpURLConnection) u.openConnection();
                    conn.setConnectTimeout(4000);
                    conn.setReadTimeout(4000);
                    if (conn.getResponseCode() == 200) {
                        try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                            String line = br.readLine();
                            if (line != null && !line.trim().isEmpty()) result = line.trim();
                        }
                    }
                } catch (Exception ignored) {
                } finally {
                    if (conn != null) conn.disconnect();
                }
                final String finalIp = result;
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (!isActivityAlive() || publicIpLabel == null) return;
                        boolean doh = BlockStore.isHideIpEnabled(MainActivity.this);
                        publicIpLabel.setText("Public IP: " + finalIp + (doh ? " (DoH Active)" : ""));
                    }
                });
            }
        }, "SentinelIpCheck").start();
    }

    private void toggleBlockReachVpn() {
        BlockStore.syncFromDisk(this);
        if (BlockStore.isVpnRunning()) {
            BlockStore.setVpnDesired(this, false);
            VpnWatchdogReceiver.cancelWatchdog(this);
            Intent i = new Intent(this, BlockReachVpnService.class);
            i.setAction(BlockReachVpnService.ACTION_STOP);
            try {
                startService(i);
            } catch (Throwable t) {
                try { stopService(i); } catch (Throwable ignored) {}
            }
            showFastfade("Block Reach turned OFF");
        } else {
            // Request notification permission first on Android 13+ so it never collides with the VPN consent dialog
            if (Build.VERSION.SDK_INT >= 33
                    && checkSelfPermission("android.permission.POST_NOTIFICATIONS") != PackageManager.PERMISSION_GRANTED) {
                pendingVpnAfterNotif = true;
                suppressKillForExternalIntent = true; requestPermissions(new String[]{"android.permission.POST_NOTIFICATIONS"}, REQ_NOTIF);
                return;
            }
            prepareAndStartVpn();
        }
    }

    private void prepareAndStartVpn() {
        try {
            Intent prep = VpnService.prepare(this);
            if (prep != null) {
                suppressKillForExternalIntent = true; startActivityForResult(prep, REQ_VPN);
            } else {
                startBlockReachVpnService();
            }
        } catch (Throwable t) {
            CrashReporter.logBreadcrumb(this, "VpnService.prepare failed: " + t.getClass().getSimpleName());
            showFastfade("Could not open VPN permission dialog on this device");
        }
    }

    private void startBlockReachVpnService() {
        Intent i = new Intent(this, BlockReachVpnService.class);
        i.setAction(BlockReachVpnService.ACTION_START);
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                startForegroundService(i);
            } else {
                startService(i);
            }
        } catch (Throwable t) {
            CrashReporter.logBreadcrumb(this, "startBlockReachVpnService failed: " + t.getClass().getSimpleName());
            showFastfade("Unable to start VPN service right now");
            return;
        }
        ThreatFeedManager.maybeAutoSync(this);
        showFastfade("Block Reach ON — DNS filtering active");
    }

    private void reloadBlockReachVpn() {
        Intent i = new Intent(this, BlockReachVpnService.class);
        i.setAction(BlockReachVpnService.ACTION_RELOAD);
        try {
            startService(i);
        } catch (Throwable ignored) {}
    }

    private void refreshBlockReachUi() {
        if (blockRadar == null || !isActivityAlive() || !appForeground) return;
        boolean on = BlockStore.isVpnRunning();
        boolean hideIp = BlockStore.isHideIpEnabled(this);
        int rules = BlockStore.getAllActiveBlockedDomains(this).size();
        int gh = ThreatFeedManager.isBlockGithubInVpn(this) ? ThreatFeedManager.getDomainCount(this) : 0;
        int hits = BlockStore.getTotalBlockedHits(this);

        if (lastRenderedVpnOn == null || lastRenderedVpnOn != on) {
            lastRenderedVpnOn = on;
            blockRadar.setAccentColors(on ? theme.success : theme.accent, theme.accentSecondary);
            blockRadar.showShieldMode(on ? "ACTIVE" : "OFF");
            blockRadar.setActiveAnimation(on);
            blockToggleBtn.setText(on ? "Turn OFF Block Reach" : "Turn ON Block Reach");
            blockToggleBtn.setTextColor(on ? Color.WHITE : theme.accentOnPrimary);
            blockToggleBtn.setBackground(ThemePalette.roundedRect(this, on ? theme.danger : theme.accent, 11));
        }
        blockStatsText.setText((on ? "Filtering DNS cleanly" : "Standby") + "  •  " + (rules + gh) + " rules  •  " + hits + " blocked");
        if (blockDiagText != null) {
            blockDiagText.setText(BlockStore.getVpnDiagnosticsLine());
        }
        if (tileDnsVal != null) {
            tileDnsVal.setText(BlockStore.getVpnRxCount() + " / " + BlockStore.getVpnOkCount());
        }
        if (tileBlockedVal != null) {
            tileBlockedVal.setText(String.valueOf(hits));
        }
        if (tileRamVal != null) {
            long rss = BlockStore.getVpnRssMb();
            tileRamVal.setText(on ? ((rss > 0 ? rss + "MB" : "Active") + (BlockStore.isWakeLockHeld() ? " WL" : "")) : "Off");
            tileRamVal.setTextColor(on ? theme.success : theme.textMuted);
        }
        if (topVpnPill != null && topVpnDot != null && topVpnLabel != null) {
            long rss = BlockStore.getVpnRssMb();
            topVpnPill.setBackground(ThemePalette.pill(this, on ? theme.successSoft : theme.surfaceElevated));
            topVpnDot.setBackground(ThemePalette.circleDot(on ? theme.success : theme.textMuted));
            topVpnLabel.setText(on ? ("VPN ON" + (rss > 0 ? " • " + rss + "MB" : "")) : "Standby");
            topVpnLabel.setTextColor(on ? theme.success : theme.textSecondary);
        }
        if (privateDnsWarnBox != null && privateDnsWarnMsg != null) {
            String privHost = BlockStore.getActivePrivateDnsHost();
            if (on && privHost != null && !privHost.isEmpty()) {
                privateDnsWarnMsg.setText("Android Private DNS (" + privHost + ") is active and overrides local VPN DNS blocking. Set Private DNS to Off or Automatic for Block Reach to filter traffic.");
                privateDnsWarnBox.setVisibility(View.VISIBLE);
            } else {
                privateDnsWarnBox.setVisibility(View.GONE);
            }
        }
        if (batteryWarnBox != null) {
            batteryWarnBox.setVisibility(isBatteryUnrestricted() ? View.GONE : View.VISIBLE);
        }

        if (hideIpStatusLabel != null) {
            hideIpStatusLabel.setText(hideIp ? "Encrypted DoH DNS Privacy is ENABLED" : "Tap to configure encrypted DNS-over-HTTPS (DoH)");
        }
        if (hideIpToggleBtn != null) {
            hideIpToggleBtn.setText(hideIp ? "Disable Hide IP (DoH)" : "Enable Hide IP (DoH)");
        }
        if (cbGithubPreset != null) {
            cbGithubPreset.setText("Auto-block GitHub Malware & Tracker DB (" + ThreatFeedManager.getDomainCount(this) + " domains)");
        }
        if (killSwitchBtn != null) {
            boolean ks = FirewallEngine.isEmergencyKillSwitch(this);
            killSwitchBtn.setText(ks ? "Kill Switch: ACTIVE" : "Emergency Kill Switch");
            killSwitchBtn.setBackground(ThemePalette.pill(this, ks ? theme.danger : theme.dangerSoft));
            killSwitchBtn.setTextColor(ks ? Color.WHITE : theme.danger);
        }
        if (fallbackBannerTv != null) {
            String fb = BlockStore.getDnsFallbackReason();
            if (on && fb != null && !fb.isEmpty()) {
                fallbackBannerTv.setText("DNS Fallback: " + fb);
                fallbackBannerTv.setVisibility(View.VISIBLE);
            } else {
                fallbackBannerTv.setVisibility(View.GONE);
            }
        }
        if (keepAliveStatusBadge != null) {
            keepAliveStatusBadge.setText(on
                    ? "24/7 Keep-Alive ACTIVE (WakeLock + Wi-Fi Lock locked)"
                    : "24/7 Keep-Alive engages automatically while VPN is ON");
            keepAliveStatusBadge.setTextColor(on ? theme.success : theme.textSecondary);
        }

        int ver = BlockStore.getListsVersion();
        if (ver == lastRenderedBlockListsVersion) return;
        lastRenderedBlockListsVersion = ver;

        blockDomainsList.removeAllViews();
        List<String> custom = BlockStore.getCustomDomains(this);
        if (custom.isEmpty()) {
            blockDomainsList.addView(makeLabel("No custom domains blocked yet.", 12f, theme.textMuted, false));
        } else {
            for (final String d : custom) {
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(dp(12), dp(9), dp(12), dp(9));
                row.setBackground(ThemePalette.roundedRect(this, theme.surfaceElevated, 10));

                int dHits = BlockStore.getHitsForDomain(d);
                TextView tv = makeLabel(d + (dHits > 0 ? "  (" + dHits + " hits)" : ""), 13f, theme.textPrimary, true);
                row.addView(tv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                TextView rm = makePillButton("Unblock", theme.dangerSoft, theme.danger);
                rm.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        BlockStore.removeDomain(MainActivity.this, d);
                        showFastfade("Unblocked " + d);
                        if (BlockStore.isVpnRunning()) reloadBlockReachVpn();
                    }
                });
                row.addView(rm);
                blockDomainsList.addView(row, marginBottom(6));
            }
        }

        blockEventsList.removeAllViews();
        List<String> events = BlockStore.getRecentEvents();
        if (blockEventsCountBadge != null) {
            blockEventsCountBadge.setText(String.valueOf(events.size()));
            blockEventsCountBadge.setTextColor(events.isEmpty() ? theme.textMuted : theme.danger);
            blockEventsCountBadge.setBackground(ThemePalette.pill(this, events.isEmpty() ? theme.surfaceElevated : theme.dangerSoft));
        }
        if (blockEventsViewAllBtn != null) {
            blockEventsViewAllBtn.setText(events.size() > 4 ? ("All (" + events.size() + ")") : "Log");
        }
        if (events.isEmpty()) {
            blockEventsList.addView(makeLabel("Idle — blocked domains appear here in real time.", 11.5f, theme.textMuted, false));
        } else {
            int maxCompact = Math.min(4, events.size());
            for (int i = 0; i < maxCompact; i++) {
                String ev = events.get(i);
                String timePart = "";
                String domPart = ev;
                int firstGap = ev.indexOf("  ");
                if (firstGap > 0) {
                    timePart = ev.substring(0, firstGap).trim();
                    domPart = ev.substring(firstGap).replace("BLOCKED", "").replace("(Blocked)", "").trim();
                }
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.HORIZONTAL);
                row.setGravity(Gravity.CENTER_VERTICAL);
                row.setPadding(0, dp(3), 0, dp(3));

                TextView tTv = makeLabel(timePart.isEmpty() ? "--:--" : timePart, 10.5f, theme.textMuted, false);
                tTv.setTypeface(Typeface.MONOSPACE);
                LinearLayout.LayoutParams tLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                tLp.rightMargin = dp(8);
                row.addView(tTv, tLp);

                TextView dTv = makeLabel(domPart, 11.5f, theme.textPrimary, true);
                dTv.setTypeface(Typeface.MONOSPACE);
                dTv.setSingleLine(true);
                dTv.setEllipsize(TextUtils.TruncateAt.MIDDLE);
                row.addView(dTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                boolean isBlk = ev.contains("  BLOCKED  ");
                domPart = domPart.replace("ALLOW", "").trim();
                TextView tag = makeLabel(isBlk ? "BLOCK" : "ALLOW", 9f, isBlk ? theme.danger : theme.success, true);
                tag.setPadding(dp(5), dp(1), dp(5), dp(1));
                tag.setBackground(ThemePalette.roundedRect(this, isBlk ? theme.dangerSoft : theme.successSoft, 4));
                LinearLayout.LayoutParams tagLp = new LinearLayout.LayoutParams(
                        ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                tagLp.leftMargin = dp(6);
                row.addView(tag, tagLp);

                blockEventsList.addView(row);
            }
            if (events.size() > maxCompact) {
                TextView more = makeLabel("+" + (events.size() - maxCompact) + " more — tap All to inspect",
                        10.5f, theme.accent, true);
                more.setPadding(0, dp(5), 0, 0);
                more.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        firewallController.openLiveQueryLogOverlay();
                    }
                });
                blockEventsList.addView(more);
            }
        }
    }

    // ==================== PAGE 3: APK DECOMPILER (ZERO-LAG ASYNC PICKERS) ====================

    private View buildApkDecompilerPage() {
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        LinearLayout col = makePageColumn();
        sv.addView(col);

        LinearLayout storageCard = makeSoftCard();
        LinearLayout stRow = new LinearLayout(this);
        stRow.setOrientation(LinearLayout.HORIZONTAL);
        stRow.setGravity(Gravity.CENTER_VERTICAL);

        LinearLayout stCol = new LinearLayout(this);
        stCol.setOrientation(LinearLayout.VERTICAL);
        stCol.addView(makeLabel("Full Storage Access", 14f, theme.textPrimary, true));
        storageStatusText = makeLabel("Checking storage permission...", 11.5f, theme.textSecondary, false);
        stCol.addView(storageStatusText);
        stRow.addView(stCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        storageGrantBtn = makePillButton("Grant Access", theme.accentSoft, theme.accent);
        storageGrantBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                requestFullStoragePermission();
            }
        });
        stRow.addView(storageGrantBtn);
        storageCard.addView(stRow);
        col.addView(storageCard, marginBottom(12));

        LinearLayout pickCard = makeSoftCard();
        pickCard.addView(makeLabel("APK Decompiler", 16.5f, theme.textPrimary, true));
        pickCard.addView(makeLabel(
                "Browse folders with Sentinel's custom file selector or pick an installed app to decompile DEX bytecode, Java-like classes, AndroidManifest.xml, and strings.",
                12f, theme.textSecondary, false), marginTopBottom(4, 10));

        LinearLayout btnRow = new LinearLayout(this);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        TextView browseBtn = makePrimaryButton("Custom File Selector");
        browseBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (!hasFullStoragePermission()) {
                    showFastfade("Grant Full Storage Access first to browse folders.");
                    requestFullStoragePermission();
                    return;
                }
                openCustomFileSelector(Environment.getExternalStorageDirectory(), true);
            }
        });
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.rightMargin = dp(8);
        btnRow.addView(browseBtn, lp1);

        TextView appsBtn = makeSecondaryButton("Installed Apps");
        appsBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openInstalledAppsPicker();
            }
        });
        btnRow.addView(appsBtn);
        pickCard.addView(btnRow);
        col.addView(pickCard, marginBottom(12));

        LinearLayout workCard = makeSoftCard();
        apkLoadedTitle = makeLabel("No APK Loaded Yet", 15f, theme.textPrimary, true);
        apkLoadedMeta = makeLabel("Select an .apk file or installed app above to decompile its classes*.dex and manifest.", 12f, theme.textSecondary, false);
        workCard.addView(apkLoadedTitle);
        workCard.addView(apkLoadedMeta, marginTopBottom(3, 10));

        apkSearchInput = makeInput("Search DEX classes, methods, strings, or files...");
        apkSearchInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                mainHandler.removeCallbacks(debouncedApkSearch);
                if (currentApkReport != null) {
                    mainHandler.postDelayed(debouncedApkSearch, 150);
                }
            }
        });
        workCard.addView(apkSearchInput, marginBottom(10));

        HorizontalScrollView subHsv = new HorizontalScrollView(this);
        subHsv.setHorizontalScrollBarEnabled(false);
        apkSubTabsBar = new LinearLayout(this);
        apkSubTabsBar.setOrientation(LinearLayout.HORIZONTAL);
        String[] subNames = {"DEX Classes", "Manifest XML", "Strings & URLs", "Files & Libs", "Security"};
        for (int i = 0; i < subNames.length; i++) {
            final int sIdx = i;
            TextView tab = makePillButton(subNames[i], theme.surfaceElevated, theme.textPrimary);
            tab.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    currentApkSubTab = sIdx;
                    updateApkSubTabVisuals();
                    renderApkSubTabContent();
                }
            });
            LinearLayout.LayoutParams tLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            tLp.rightMargin = dp(8);
            apkSubTabsBar.addView(tab, tLp);
        }
        subHsv.addView(apkSubTabsBar);
        workCard.addView(subHsv, marginBottom(10));
        updateApkSubTabVisuals();

        apkContentBox = new LinearLayout(this);
        apkContentBox.setOrientation(LinearLayout.VERTICAL);
        workCard.addView(apkContentBox);
        col.addView(workCard, marginBottom(14));

        return sv;
    }

    private boolean hasFullStoragePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            return Environment.isExternalStorageManager();
        }
        return checkSelfPermission(Manifest.permission.READ_EXTERNAL_STORAGE) == PackageManager.PERMISSION_GRANTED;
    }

    private void requestFullStoragePermission() {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                Intent i = new Intent(Settings.ACTION_MANAGE_APP_ALL_FILES_ACCESS_PERMISSION);
                i.setData(Uri.parse("package:" + getPackageName()));
                suppressKillForExternalIntent = true; startActivity(i);
            } catch (Throwable e) {
                try {
                    suppressKillForExternalIntent = true; startActivity(new Intent(Settings.ACTION_MANAGE_ALL_FILES_ACCESS_PERMISSION));
                } catch (Throwable e2) {
                    showFastfade("Open Android Settings -> Apps -> Sentinel -> Permissions to grant storage access.");
                }
            }
        } else {
            suppressKillForExternalIntent = true; requestPermissions(new String[]{
                    Manifest.permission.READ_EXTERNAL_STORAGE,
                    Manifest.permission.WRITE_EXTERNAL_STORAGE
            }, REQ_STORAGE);
        }
    }

    private void refreshStorageBanner() {
        if (storageStatusText == null || !isActivityAlive()) return;
        boolean granted = hasFullStoragePermission();
        storageStatusText.setText(granted
                ? "All-files storage access granted — custom file selector & Downloads scan ready."
                : "Required for custom folder browsing and full Downloads malware scanning.");
        storageGrantBtn.setText(granted ? "Granted" : "Grant Access");
        storageGrantBtn.setBackground(ThemePalette.pill(this, granted ? theme.successSoft : theme.accentSoft));
        storageGrantBtn.setTextColor(granted ? theme.success : theme.accent);
    }

    private void loadAndDecompileApk(final File apkFile, final String displayName) {
        apkLoadedTitle.setText("Decompiling " + displayName + "...");
        apkLoadedMeta.setText("Parsing all classes*.dex files, decoding AndroidManifest.xml, and analyzing bytecode...");
        apkContentBox.removeAllViews();
        ProgressBar pb = new ProgressBar(this);
        LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(dp(36), dp(36));
        pLp.gravity = Gravity.CENTER_HORIZONTAL;
        pLp.topMargin = dp(16);
        apkContentBox.addView(pb, pLp);

        new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    final ApkInspectorEngine.ApkReport report = ApkInspectorEngine.decompileApk(apkFile);
                    mainHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            if (!isActivityAlive()) return;
                            currentApkReport = report;
                            renderApkReport();
                        }
                    });
                } catch (final Throwable e) {
                    CrashReporter.logBreadcrumb(MainActivity.this, "APK decompile error: " + e.getClass().getSimpleName());
                    mainHandler.post(new Runnable() {
                        @Override
                        public void run() {
                            if (!isActivityAlive()) return;
                            apkLoadedTitle.setText("Failed to decompile APK");
                            apkLoadedMeta.setText(e.getMessage() != null ? e.getMessage() : e.toString());
                            apkContentBox.removeAllViews();
                        }
                    });
                }
            }
        }, "SentinelApkDecompile").start();
    }

    private void renderApkReport() {
        if (currentApkReport == null || !isActivityAlive()) return;
        ApkInspectorEngine.ApkReport r = currentApkReport;
        String pkg = r.manifest.packageName.isEmpty() ? r.fileName : r.manifest.packageName;
        apkLoadedTitle.setText(pkg + (r.manifest.versionName.isEmpty() ? "" : "  " + r.manifest.versionName));
        apkLoadedMeta.setText(r.dexFiles.size() + " DEX file(s)  •  " + r.allClasses.size() + " classes  •  "
                + r.manifest.permissions.size() + " permissions  •  " + ApkInspectorEngine.formatSize(r.fileSizeBytes));
        renderApkSubTabContent();
    }

    private void updateApkSubTabVisuals() {
        if (apkSubTabsBar == null) return;
        for (int i = 0; i < apkSubTabsBar.getChildCount(); i++) {
            TextView tv = (TextView) apkSubTabsBar.getChildAt(i);
            boolean active = (i == currentApkSubTab);
            tv.setBackground(ThemePalette.pill(this, active ? theme.accent : theme.surfaceElevated));
            tv.setTextColor(active ? Color.WHITE : theme.textPrimary);
        }
    }

    private void renderApkSubTabContent() {
        if (apkContentBox == null || !isActivityAlive()) return;
        apkContentBox.removeAllViews();
        if (currentApkReport == null) return;

        String q = apkSearchInput != null ? apkSearchInput.getText().toString().trim().toLowerCase(Locale.US) : "";
        ApkInspectorEngine.ApkReport r = currentApkReport;

        if (currentApkSubTab == 0) {
            for (DexDecompiler.DexFileSummary ds : r.dexFiles) {
                TextView sum = makeLabel(
                        ds.fileName + " (" + ds.dexVersion + ", " + ApkInspectorEngine.formatSize(ds.sizeBytes) + ") — "
                        + ds.classCount + " classes, " + ds.methodCount + " methods, " + ds.stringCount + " strings",
                        11.5f, theme.accent, true);
                apkContentBox.addView(sum, marginBottom(6));
            }
            if (r.dexFiles.isEmpty()) {
                apkContentBox.addView(makeLabel("No classes*.dex files found in this archive.", 12.5f, theme.warning, false));
                return;
            }

            List<DexDecompiler.DecompiledClass> matched = new ArrayList<>();
            final String pkgPrefix = r.manifest.packageName;
            for (DexDecompiler.DecompiledClass c : r.allClasses) {
                if (q.isEmpty() || c.className.toLowerCase(Locale.US).contains(q)) {
                    matched.add(c);
                }
            }
            if (!pkgPrefix.isEmpty()) {
                Collections.sort(matched, new Comparator<DexDecompiler.DecompiledClass>() {
                    @Override
                    public int compare(DexDecompiler.DecompiledClass a, DexDecompiler.DecompiledClass b) {
                        boolean aOwn = a.className.startsWith(pkgPrefix);
                        boolean bOwn = b.className.startsWith(pkgPrefix);
                        if (aOwn != bOwn) return aOwn ? -1 : 1;
                        return a.className.compareTo(b.className);
                    }
                });
            }

            apkContentBox.addView(makeLabel("Showing " + Math.min(matched.size(), 120) + " of " + matched.size() + " classes (tap any class to view decompiled source):", 11.5f, theme.textMuted, false), marginBottom(8));
            int limit = Math.min(matched.size(), 120);
            for (int i = 0; i < limit; i++) {
                final DexDecompiler.DecompiledClass cls = matched.get(i);
                LinearLayout row = new LinearLayout(this);
                row.setOrientation(LinearLayout.VERTICAL);
                row.setPadding(dp(11), dp(8), dp(11), dp(8));
                row.setBackground(ThemePalette.roundedRect(this, theme.surfaceElevated, 10));
                row.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        openDecompiledSourceOverlay(cls);
                    }
                });
                row.addView(makeLabel(cls.className, 12.5f, theme.textPrimary, true));
                row.addView(makeLabel(cls.dexFileName + "  •  " + cls.fieldCount + " fields, " + cls.methodCount + " methods", 11f, theme.textSecondary, false));
                apkContentBox.addView(row, marginBottom(6));
            }
        } else if (currentApkSubTab == 1) {
            TextView copyXml = makeSecondaryButton("Copy Decoded AndroidManifest.xml");
            copyXml.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    copyText("AndroidManifest.xml", r.manifest.decodedXml);
                }
            });
            apkContentBox.addView(copyXml, marginBottom(8));

            TextView xmlView = makeLabel(r.manifest.decodedXml, 11f, theme.textPrimary, false);
            xmlView.setTypeface(Typeface.MONOSPACE);
            xmlView.setTextIsSelectable(true);
            apkContentBox.addView(xmlView);
        } else if (currentApkSubTab == 2) {
            int shown = 0;
            for (String s : r.interestingStrings) {
                if (!q.isEmpty() && !s.toLowerCase(Locale.US).contains(q)) continue;
                TextView tv = makeLabel(s, 11.5f, s.startsWith("[") ? theme.warning : theme.accent, false);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setTextIsSelectable(true);
                apkContentBox.addView(tv, marginBottom(5));
                if (++shown >= 150) break;
            }
            if (shown == 0) {
                apkContentBox.addView(makeLabel("No matching URLs or notable strings found.", 12f, theme.textMuted, false));
            }
        } else if (currentApkSubTab == 3) {
            if (!r.nativeLibs.isEmpty()) {
                apkContentBox.addView(makeLabel("Native Libraries (.so):", 13f, theme.accent, true), marginBottom(4));
                for (String lib : r.nativeLibs) {
                    apkContentBox.addView(makeLabel("  " + lib, 11.5f, theme.textPrimary, false), marginBottom(3));
                }
            }
            apkContentBox.addView(makeLabel("Archive Entries (" + r.archiveEntries.size() + "):", 13f, theme.accent, true), marginTopBottom(8, 4));
            int shown = 0;
            for (String e : r.archiveEntries) {
                if (!q.isEmpty() && !e.toLowerCase(Locale.US).contains(q)) continue;
                TextView tv = makeLabel(e, 11f, theme.textSecondary, false);
                tv.setTypeface(Typeface.MONOSPACE);
                apkContentBox.addView(tv, marginBottom(3));
                if (++shown >= 160) break;
            }
        } else {
            for (String note : r.securityNotes) {
                int c = note.startsWith("[HIGH]") ? theme.danger
                        : note.startsWith("[WARN]") ? theme.warning
                        : note.startsWith("[PASS]") ? theme.success : theme.accent;
                LinearLayout card = new LinearLayout(this);
                card.setOrientation(LinearLayout.VERTICAL);
                card.setPadding(dp(11), dp(9), dp(11), dp(9));
                card.setBackground(ThemePalette.roundedRect(this, theme.surfaceElevated, 10));
                card.addView(makeLabel(note, 12.5f, c, true));
                apkContentBox.addView(card, marginBottom(6));
            }
        }
    }

    // ==================== ON-DEMAND DYNAMIC OVERLAYS (ASYNC & LAG-FREE) ====================

    private void openDeviceInfoOverlay() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);
        container.addView(makeOverlayHeader("Device Information", "Live hardware, OS, display, battery & security settings"));

        ScrollView sv = new ScrollView(this);
        LinearLayout col = makePageColumn();
        sv.addView(col);

        List<DeviceInfoCollector.Section> sections = DeviceInfoCollector.collectAll(this);
        for (DeviceInfoCollector.Section sec : sections) {
            LinearLayout card = makeSoftCard();
            card.addView(makeLabel(sec.title, 14.5f, theme.accent, true), marginBottom(8));
            for (String[] row : sec.rows) {
                LinearLayout r = new LinearLayout(this);
                r.setOrientation(LinearLayout.HORIZONTAL);
                r.setPadding(0, dp(4), 0, dp(4));
                TextView k = makeLabel(row[0], 12f, theme.textSecondary, false);
                TextView v = makeLabel(row[1], 12f, theme.textPrimary, true);
                v.setGravity(Gravity.END);
                r.addView(k, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.44f));
                r.addView(v, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.56f));
                card.addView(r);
            }
            col.addView(card, marginBottom(12));
        }

        TextView crashBtn = makeSecondaryButton(CrashReporter.hasCrashReport(this)
                ? "View Last Crash Report"
                : "Crash Report Log (No Crashes Recorded)");
        crashBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                openCrashReportOverlay();
            }
        });
        col.addView(crashBtn, marginBottom(12));

        container.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        showDynamicOverlay(container);
    }

    private void openAccentPickerOverlay(final boolean firstLaunch) {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);
        container.addView(makeOverlayHeader(
                firstLaunch ? "Appearance Setup" : "Accent Color",
                firstLaunch ? "Choose your surface theme and accent color" : "10 curated accents · Instant live switch"));

        ScrollView sv = new ScrollView(this);
        LinearLayout col = makePageColumn();
        col.setPadding(dp(14), dp(10), dp(14), dp(20));

        // Surface Theme Toggle Row
        LinearLayout modeCard = makeSoftCard();
        LinearLayout modeRow = new LinearLayout(this);
        modeRow.setOrientation(LinearLayout.HORIZONTAL);
        modeRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout mTxt = new LinearLayout(this);
        mTxt.setOrientation(LinearLayout.VERTICAL);
        mTxt.addView(makeLabel("Surface Theme", 13.5f, theme.textPrimary, true));
        mTxt.addView(makeLabel(isDark ? "Carbon Dark" : "Neutral Light", 11.5f, theme.textSecondary, false));
        modeRow.addView(mTxt, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView toggleModeBtn = makePillButton(isDark ? "Switch to Light" : "Switch to Dark",
                theme.surfaceElevated, theme.textPrimary);
        toggleModeBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                isDark = !isDark;
                getSharedPreferences(UI_PREFS, MODE_PRIVATE).edit()
                        .putBoolean(KEY_DARK, isDark)
                        .commit();
                theme = ThemePalette.of(isDark, accentIndex);
                buildFullUi();
                openAccentPickerOverlay(firstLaunch);
            }
        });
        modeRow.addView(toggleModeBtn);
        modeCard.addView(modeRow);
        col.addView(modeCard, marginBottom(12));

        // 2x5 Grid of 10 Professional Accent Presets
        LinearLayout gridCard = makeSoftCard();
        gridCard.addView(makeLabel("ACCENT PALETTE", 10.5f, theme.textMuted, true), marginBottom(10));

        for (int i = 0; i < ThemePalette.ACCENTS.length; i += 2) {
            LinearLayout row = new LinearLayout(this);
            row.setOrientation(LinearLayout.HORIZONTAL);
            for (int j = 0; j < 2 && (i + j) < ThemePalette.ACCENTS.length; j++) {
                final int idx = i + j;
                final ThemePalette.AccentPreset preset = ThemePalette.ACCENTS[idx];
                boolean selected = (idx == accentIndex);

                LinearLayout tile = new LinearLayout(this);
                tile.setOrientation(LinearLayout.HORIZONTAL);
                tile.setGravity(Gravity.CENTER_VERTICAL);
                tile.setPadding(dp(11), dp(11), dp(11), dp(11));
                tile.setBackground(ThemePalette.cardDrawable(
                        this,
                        selected ? theme.accentSoft : theme.surfaceElevated,
                        selected ? preset.swatchColor(isDark) : theme.borderSubtle,
                        10));
                ThemePalette.addSpringTouch(tile);

                View dot = new View(this);
                dot.setBackground(ThemePalette.circleDot(preset.swatchColor(isDark)));
                LinearLayout.LayoutParams dLp = new LinearLayout.LayoutParams(dp(16), dp(16));
                dLp.rightMargin = dp(10);
                tile.addView(dot, dLp);

                TextView nameTv = makeLabel(preset.name, 12.5f,
                        selected ? theme.textPrimary : theme.textSecondary, selected);
                nameTv.setSingleLine(true);
                tile.addView(nameTv, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                if (selected) {
                    TextView activeMark = makeLabel("ON", 9.5f, preset.swatchColor(isDark), true);
                    tile.addView(activeMark);
                }

                tile.setOnClickListener(new View.OnClickListener() {
                    @Override
                    public void onClick(View v) {
                        accentIndex = idx;
                        SharedPreferences.Editor ed = getSharedPreferences(UI_PREFS, MODE_PRIVATE).edit();
                        ed.putInt(KEY_ACCENT_INDEX, accentIndex);
                        if (firstLaunch) ed.putBoolean(KEY_PICKED_ACCENT, true);
                        ed.commit();
                        theme = ThemePalette.of(isDark, accentIndex);
                        buildFullUi();
                        if (!firstLaunch) {
                            showFastfade("Accent: " + preset.name);
                        } else {
                            openAccentPickerOverlay(true);
                        }
                    }
                });

                LinearLayout.LayoutParams tLp = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
                if (j == 0) tLp.rightMargin = dp(8);
                row.addView(tile, tLp);
            }
            gridCard.addView(row, marginBottom(8));
        }
        col.addView(gridCard, marginBottom(14));

        TextView doneBtn = makePrimaryButton(firstLaunch ? "Continue to Sentinel" : "Done");
        doneBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                if (firstLaunch) {
                    SharedPreferences sp = getSharedPreferences(UI_PREFS, MODE_PRIVATE);
                    sp.edit().putBoolean(KEY_PICKED_ACCENT, true).commit();
                    closeDynamicOverlay();
                    if (!sp.getBoolean(KEY_PROMPTED_BATTERY, false) && !isBatteryUnrestricted()) {
                        sp.edit().putBoolean(KEY_PROMPTED_BATTERY, true).commit();
                        showUnrestrictedPowerPrompt();
                    }
                } else {
                    closeDynamicOverlay();
                }
            }
        });
        col.addView(doneBtn);

        sv.addView(col);
        container.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        showDynamicOverlay(container);
    }

    private void openBlockedActivityOverlay() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);
        final List<String> events = BlockStore.getRecentEvents();
        container.addView(makeOverlayHeader("Blocked Activity Log", events.size() + " recent DNS blocks"));

        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setPadding(dp(14), dp(8), dp(14), dp(8));

        TextView copyBtn = makePillButton("Copy Log", theme.accentSoft, theme.accent);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                StringBuilder sb = new StringBuilder();
                for (String e : events) sb.append(e).append('\n');
                copyText("Sentinel Blocked Log", sb.toString());
            }
        });
        LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bLp.rightMargin = dp(8);
        actionRow.addView(copyBtn, bLp);

        TextView clearBtn = makePillButton("Clear", theme.dangerSoft, theme.danger);
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                BlockStore.clearRecentEvents(MainActivity.this);
                closeDynamicOverlay();
            }
        });
        actionRow.addView(clearBtn);
        container.addView(actionRow);

        ScrollView sv = new ScrollView(this);
        LinearLayout col = makePageColumn();
        if (events.isEmpty()) {
            col.addView(makeLabel("No blocked attempts recorded yet.", 12.5f, theme.textMuted, false));
        } else {
            for (String ev : events) {
                TextView tv = makeLabel(ev, 11.5f, theme.textPrimary, false);
                tv.setTypeface(Typeface.MONOSPACE);
                tv.setPadding(dp(10), dp(7), dp(10), dp(7));
                tv.setBackground(ThemePalette.cardDrawable(this, theme.surface, theme.borderSubtle, 8));
                col.addView(tv, marginBottom(6));
            }
        }
        sv.addView(col);
        container.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        showDynamicOverlay(container);
    }

    private void openCrashReportOverlay() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);
        container.addView(makeOverlayHeader("Sentinel Crash Report", "Device Build ID: " + DeviceInfoCollector.getDeviceBuildCode()));

        String crumbs = CrashReporter.readBreadcrumbs(this);
        final String reportText = CrashReporter.hasCrashReport(this)
                ? CrashReporter.readCrashReport(this)
                : ("No uncaught crashes or abnormal OS kills recorded.\n\nDevice Build ID: "
                   + DeviceInfoCollector.getDeviceBuildCode()
                   + "\nDevice: " + DeviceInfoCollector.getCompactHeaderSummary()
                   + (crumbs.isEmpty() ? "" : ("\n\n=== DIAGNOSTIC BREADCRUMBS ===\n" + crumbs)));

        LinearLayout actionRow = new LinearLayout(this);
        actionRow.setOrientation(LinearLayout.HORIZONTAL);
        actionRow.setPadding(dp(14), dp(8), dp(14), dp(8));

        TextView copyBtn = makePillButton("Copy Report", theme.accentSoft, theme.accent);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyText("Sentinel Crash Report", reportText);
            }
        });
        TextView shareBtn = makePillButton("Share", theme.purpleSoft, theme.purple);
        shareBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                try {
                    Intent send = new Intent(Intent.ACTION_SEND);
                    send.setType("text/plain");
                    send.putExtra(Intent.EXTRA_SUBJECT, "Sentinel Crash Report - " + DeviceInfoCollector.getDeviceBuildCode());
                    send.putExtra(Intent.EXTRA_TEXT, reportText);
                    startActivity(Intent.createChooser(send, "Share Crash Report"));
                } catch (Exception ignored) {}
            }
        });
        TextView clearBtn = makePillButton("Clear Log", theme.dangerSoft, theme.danger);
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                CrashReporter.clearCrashReport(MainActivity.this);
                showFastfade("Crash log cleared");
                closeDynamicOverlay();
            }
        });

        LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        bLp.rightMargin = dp(8);
        actionRow.addView(copyBtn, bLp);
        actionRow.addView(shareBtn, bLp);
        actionRow.addView(clearBtn);
        container.addView(actionRow);

        ScrollView vScroll = new ScrollView(this);
        HorizontalScrollView hScroll = new HorizontalScrollView(this);
        TextView tv = new TextView(this);
        tv.setText(reportText);
        tv.setTextColor(theme.textPrimary);
        tv.setTextSize(11.5f);
        tv.setTypeface(Typeface.MONOSPACE);
        tv.setPadding(dp(14), dp(8), dp(14), dp(24));
        tv.setTextIsSelectable(true);
        hScroll.addView(tv);
        vScroll.addView(hScroll);
        container.addView(vScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        showDynamicOverlay(container);
    }

    /**
     * Async Custom File Selector with immediate ProgressBar (zero UI lag).
     */
    private void openCustomFileSelector(final File startDir, final boolean apkOnly) {
        final File[] currentDir = {startDir != null && startDir.exists() ? startDir : Environment.getExternalStorageDirectory()};
        final boolean[] filterApk = {apkOnly};

        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);
        container.addView(makeOverlayHeader("File Selector", "Browse internal storage or Downloads for an .apk file"));

        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setPadding(dp(14), dp(8), dp(14), dp(8));
        final TextView pathLabel = makeLabel(currentDir[0].getAbsolutePath(), 11.5f, theme.accent, true);
        pathLabel.setSingleLine(true);
        pathLabel.setEllipsize(TextUtils.TruncateAt.START);
        bar.addView(pathLabel, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        container.addView(bar);

        LinearLayout quickRow = new LinearLayout(this);
        quickRow.setOrientation(LinearLayout.HORIZONTAL);
        quickRow.setPadding(dp(14), 0, dp(14), dp(8));

        final ProgressBar dirLoadingBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        dirLoadingBar.setIndeterminate(true);
        dirLoadingBar.setVisibility(View.VISIBLE);

        final ScrollView listScroll = new ScrollView(this);
        final LinearLayout listCol = makePageColumn();
        listScroll.addView(listCol);

        final Runnable[] loadDirAsync = new Runnable[1];
        loadDirAsync[0] = new Runnable() {
            @Override
            public void run() {
                final File dir = currentDir[0];
                final boolean onlyApk = filterApk[0];
                pathLabel.setText(dir.getAbsolutePath());
                dirLoadingBar.setVisibility(View.VISIBLE);
                listCol.removeAllViews();
                listCol.addView(makeLabel("Reading directory...", 12.5f, theme.textMuted, false));

                new Thread(new Runnable() {
                    @Override
                    public void run() {
                        final File parent = dir.getParentFile();
                        final boolean canUp = parent != null && parent.canRead();
                        File[] raw = dir.listFiles();
                        final List<File> sorted = new ArrayList<>();
                        if (raw != null) {
                            Arrays.sort(raw, new Comparator<File>() {
                                @Override
                                public int compare(File a, File b) {
                                    if (a.isDirectory() != b.isDirectory()) return a.isDirectory() ? -1 : 1;
                                    return a.getName().compareToIgnoreCase(b.getName());
                                }
                            });
                            for (File f : raw) {
                                if (f.getName().startsWith(".")) continue;
                                if (!f.isDirectory() && onlyApk && !f.getName().toLowerCase(Locale.US).endsWith(".apk")) continue;
                                sorted.add(f);
                            }
                        }

                        mainHandler.post(new Runnable() {
                            @Override
                            public void run() {
                                if (!isActivityAlive() || activeDynamicOverlay == null) return;
                                dirLoadingBar.setVisibility(View.GONE);
                                listCol.removeAllViews();

                                if (canUp) {
                                    LinearLayout upRow = new LinearLayout(MainActivity.this);
                                    upRow.setOrientation(LinearLayout.HORIZONTAL);
                                    upRow.setGravity(Gravity.CENTER_VERTICAL);
                                    upRow.setPadding(dp(12), dp(10), dp(12), dp(10));
                                    upRow.setBackground(ThemePalette.roundedRect(MainActivity.this, theme.surfaceElevated, 12));
                                    TextView upTag = makePillButton("UP", theme.accentSoft, theme.accent);
                                    upTag.setTextSize(10f);
                                    LinearLayout.LayoutParams tLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                                    tLp.rightMargin = dp(10);
                                    upRow.addView(upTag, tLp);
                                    upRow.addView(makeLabel("Parent Folder", 13f, theme.textPrimary, true));
                                    upRow.setOnClickListener(new View.OnClickListener() {
                                        @Override
                                        public void onClick(View v) {
                                            currentDir[0] = parent;
                                            loadDirAsync[0].run();
                                        }
                                    });
                                    listCol.addView(upRow, marginBottom(6));
                                }

                                if (sorted.isEmpty()) {
                                    listCol.addView(makeLabel("No matching .apk files in this folder. Switch filter to All or open Downloads.", 12f, theme.textMuted, false));
                                    return;
                                }

                                int limit = Math.min(sorted.size(), 200);
                                for (int i = 0; i < limit; i++) {
                                    final File f = sorted.get(i);
                                    final boolean isDir = f.isDirectory();
                                    final boolean isApk = f.getName().toLowerCase(Locale.US).endsWith(".apk");

                                    LinearLayout row = new LinearLayout(MainActivity.this);
                                    row.setOrientation(LinearLayout.HORIZONTAL);
                                    row.setGravity(Gravity.CENTER_VERTICAL);
                                    row.setPadding(dp(12), dp(10), dp(12), dp(10));
                                    row.setBackground(ThemePalette.cardDrawable(MainActivity.this, theme.surface, theme.borderSubtle, 12));

                                    String tagText = isDir ? "DIR" : (isApk ? "APK" : "FILE");
                                    int tagBg = isDir ? theme.accentSoft : (isApk ? theme.successSoft : theme.surfaceElevated);
                                    int tagFg = isDir ? theme.accent : (isApk ? theme.success : theme.textSecondary);
                                    TextView badge = makePillButton(tagText, tagBg, tagFg);
                                    badge.setTextSize(10f);
                                    LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
                                    bLp.rightMargin = dp(10);
                                    row.addView(badge, bLp);

                                    LinearLayout txtCol = new LinearLayout(MainActivity.this);
                                    txtCol.setOrientation(LinearLayout.VERTICAL);
                                    txtCol.addView(makeLabel(f.getName(), 13f, isApk ? theme.success : theme.textPrimary, true));
                                    if (!isDir) {
                                        txtCol.addView(makeLabel(ApkInspectorEngine.formatSize(f.length()), 11f, theme.textSecondary, false));
                                    }
                                    row.addView(txtCol, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

                                    row.setOnClickListener(new View.OnClickListener() {
                                        @Override
                                        public void onClick(View v) {
                                            if (isDir) {
                                                currentDir[0] = f;
                                                loadDirAsync[0].run();
                                            } else if (isApk) {
                                                closeDynamicOverlay();
                                                loadAndDecompileApk(f, f.getName());
                                            } else {
                                                showFastfade("Select an .apk file to decompile.");
                                            }
                                        }
                                    });
                                    listCol.addView(row, marginBottom(6));
                                }
                            }
                        });
                    }
                }, "SentinelDirLoader").start();
            }
        };

        TextView dlJump = makePillButton("Downloads", theme.accentSoft, theme.accent);
        dlJump.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                File dl = Environment.getExternalStoragePublicDirectory(Environment.DIRECTORY_DOWNLOADS);
                if (dl.exists()) { currentDir[0] = dl; loadDirAsync[0].run(); }
            }
        });
        TextView rootJump = makePillButton("Internal", theme.surfaceElevated, theme.textPrimary);
        rootJump.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                currentDir[0] = Environment.getExternalStorageDirectory();
                loadDirAsync[0].run();
            }
        });
        final TextView filterBtn = makePillButton(filterApk[0] ? "Filter: .APK" : "Filter: All", theme.purpleSoft, theme.purple);
        filterBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                filterApk[0] = !filterApk[0];
                filterBtn.setText(filterApk[0] ? "Filter: .APK" : "Filter: All");
                loadDirAsync[0].run();
            }
        });

        LinearLayout.LayoutParams qLp = new LinearLayout.LayoutParams(ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        qLp.rightMargin = dp(8);
        quickRow.addView(dlJump, qLp);
        quickRow.addView(rootJump, qLp);
        quickRow.addView(filterBtn);
        container.addView(quickRow);
        container.addView(dirLoadingBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(4)));
        container.addView(listScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        showDynamicOverlay(container);
        loadDirAsync[0].run();
    }

    /**
     * Async Installed Apps Picker with immediate ProgressBar (zero UI lag).
     */
    private void openInstalledAppsPicker() {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);
        container.addView(makeOverlayHeader("Installed Apps", "Pick any installed app to decompile its base APK"));

        final EditText search = makeInput("Filter apps by name or package...");
        LinearLayout searchWrap = new LinearLayout(this);
        searchWrap.setPadding(dp(14), dp(8), dp(14), dp(6));
        searchWrap.addView(search, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT));
        container.addView(searchWrap);

        final ProgressBar loadingBar = new ProgressBar(this, null, android.R.attr.progressBarStyleHorizontal);
        loadingBar.setIndeterminate(true);
        container.addView(loadingBar, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, dp(4)));

        ScrollView sv = new ScrollView(this);
        final LinearLayout listCol = makePageColumn();
        listCol.addView(makeLabel("Loading installed apps...", 12.5f, theme.textMuted, false));
        sv.addView(listCol);
        container.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        showDynamicOverlay(container);

        final List<String[]> loadedApps = new ArrayList<>(); // [label, packageName, sourceDir]
        final Runnable renderApps = new Runnable() {
            @Override
            public void run() {
                if (!isActivityAlive()) return;
                listCol.removeAllViews();
                String q = search.getText().toString().trim().toLowerCase(Locale.US);
                int shown = 0;
                for (final String[] entry : loadedApps) {
                    if (!q.isEmpty() && !entry[0].toLowerCase(Locale.US).contains(q)
                            && !entry[1].toLowerCase(Locale.US).contains(q)) continue;
                    LinearLayout row = new LinearLayout(MainActivity.this);
                    row.setOrientation(LinearLayout.VERTICAL);
                    row.setPadding(dp(12), dp(9), dp(12), dp(9));
                    row.setBackground(ThemePalette.cardDrawable(MainActivity.this, theme.surface, theme.borderSubtle, 12));
                    row.addView(makeLabel(entry[0], 13.5f, theme.textPrimary, true));
                    row.addView(makeLabel(entry[1], 11f, theme.textSecondary, false));
                    row.setOnClickListener(new View.OnClickListener() {
                        @Override
                        public void onClick(View v) {
                            closeDynamicOverlay();
                            loadAndDecompileApk(new File(entry[2]), entry[0]);
                        }
                    });
                    listCol.addView(row, marginBottom(6));
                    if (++shown >= 120) break;
                }
                if (shown == 0) {
                    listCol.addView(makeLabel("No matching apps found.", 12f, theme.textMuted, false));
                }
            }
        };

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int start, int count, int after) {}
            @Override public void onTextChanged(CharSequence s, int start, int before, int count) {}
            @Override public void afterTextChanged(Editable s) {
                if (!loadedApps.isEmpty()) renderApps.run();
            }
        });

        final PackageManager pm = getPackageManager();
        new Thread(new Runnable() {
            @Override
            public void run() {
                final List<String[]> tmp = new ArrayList<>();
                try {
                    for (PackageInfo pi : pm.getInstalledPackages(0)) {
                        if (pi.applicationInfo != null && pi.applicationInfo.sourceDir != null) {
                            String label = pi.packageName;
                            try { label = pi.applicationInfo.loadLabel(pm).toString(); } catch (Exception ignored) {}
                            tmp.add(new String[]{label, pi.packageName, pi.applicationInfo.sourceDir});
                        }
                    }
                    Collections.sort(tmp, new Comparator<String[]>() {
                        @Override
                        public int compare(String[] a, String[] b) {
                            return a[0].compareToIgnoreCase(b[0]);
                        }
                    });
                } catch (Exception ignored) {}

                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        if (!isActivityAlive() || activeDynamicOverlay == null) return;
                        loadingBar.setVisibility(View.GONE);
                        loadedApps.clear();
                        loadedApps.addAll(tmp);
                        renderApps.run();
                    }
                });
            }
        }, "SentinelAppsLoader").start();
    }

    private void openDecompiledSourceOverlay(final DexDecompiler.DecompiledClass cls) {
        LinearLayout container = new LinearLayout(this);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);
        container.addView(makeOverlayHeader(cls.className, cls.dexFileName + "  •  Reconstructed Java & Dalvik Bytecode"));

        final String source = cls.getDecompiledSource();

        LinearLayout actionBar = new LinearLayout(this);
        actionBar.setOrientation(LinearLayout.HORIZONTAL);
        actionBar.setPadding(dp(14), dp(8), dp(14), dp(6));
        TextView copyBtn = makePillButton("Copy Source", theme.accentSoft, theme.accent);
        copyBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                copyText(cls.className, source);
            }
        });
        actionBar.addView(copyBtn);
        container.addView(actionBar);

        ScrollView vScroll = new ScrollView(this);
        HorizontalScrollView hScroll = new HorizontalScrollView(this);
        TextView codeView = new TextView(this);
        codeView.setText(source);
        codeView.setTextColor(theme.textPrimary);
        codeView.setTextSize(11.5f);
        codeView.setTypeface(Typeface.MONOSPACE);
        codeView.setPadding(dp(14), dp(10), dp(14), dp(24));
        codeView.setTextIsSelectable(true);
        hScroll.addView(codeView);
        vScroll.addView(hScroll);
        container.addView(vScroll, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));

        showDynamicOverlay(container);
    }

    private View makeOverlayHeader(String title, String subtitle) {
        LinearLayout bar = new LinearLayout(this);
        bar.setOrientation(LinearLayout.HORIZONTAL);
        bar.setGravity(Gravity.CENTER_VERTICAL);
        bar.setPadding(dp(14), dp(12), dp(14), dp(12));
        bar.setBackgroundColor(theme.navBarBg);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        TextView t = makeLabel(title, 15.5f, theme.textPrimary, true);
        t.setSingleLine(true);
        t.setEllipsize(TextUtils.TruncateAt.MIDDLE);
        col.addView(t);
        col.addView(makeLabel(subtitle, 11f, theme.textSecondary, false));
        bar.addView(col, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

        TextView close = makePillButton("Close", theme.dangerSoft, theme.danger);
        close.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                closeDynamicOverlay();
            }
        });
        bar.addView(close);
        return bar;
    }

    private void showDynamicOverlay(View overlayView) {
        closeDynamicOverlay();
        if (rootOverlayHost == null) return;
        activeDynamicOverlay = overlayView;
        overlayView.setAlpha(0f);
        overlayView.setTranslationY(dp(26));
        rootOverlayHost.addView(overlayView, new FrameLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.MATCH_PARENT));
        overlayView.animate()
                .alpha(1f)
                .translationY(0f)
                .setDuration(220)
                .setInterpolator(new DecelerateInterpolator())
                .start();
    }

    private void closeDynamicOverlay() {
        if (activeDynamicOverlay != null && rootOverlayHost != null) {
            final View toRemove = activeDynamicOverlay;
            activeDynamicOverlay = null;
            toRemove.animate()
                    .alpha(0f)
                    .translationY(dp(18))
                    .setDuration(140)
                    .withEndAction(new Runnable() {
                        @Override
                        public void run() {
                            if (rootOverlayHost != null) {
                                rootOverlayHost.removeView(toRemove);
                            }
                        }
                    }).start();
        }
    }

    // ==================== GITHUB 24H AUTO-SYNC DIALOG ====================

    private void showGitHubSyncDialog() {
        if (!isActivityAlive()) return;
        String msg = "Malware & Phishing indicators: " + ThreatFeedManager.getMalwareDomainCount(this) + "\n"
                + "Total Block Reach rules (incl. trackers): " + ThreatFeedManager.getDomainCount(this) + "\n"
                + "Sources: URLhaus, Phishing.Database & StevenBlack/hosts\n"
                + "Last synced: " + ThreatFeedManager.getLastSyncFormatted(this) + "\n"
                + "Auto-Update every 24 hours: " + (ThreatFeedManager.isAutoSync24hEnabled(this) ? "ENABLED" : "DISABLED");

        try { new AlertDialog.Builder(this)
                .setTitle("GitHub Threat Intelligence")
                .setMessage(msg)
                .setPositiveButton("Update Now", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        ThreatFeedManager.syncNowAsync(MainActivity.this, null);
                    }
                })
                .setNeutralButton(ThreatFeedManager.isAutoSync24hEnabled(this) ? "Disable 24h Auto" : "Enable 24h Auto",
                        new DialogInterface.OnClickListener() {
                            @Override
                            public void onClick(DialogInterface dialog, int which) {
                                boolean next = !ThreatFeedManager.isAutoSync24hEnabled(MainActivity.this);
                                ThreatFeedManager.setAutoSync24hEnabled(MainActivity.this, next);
                                showFastfade(next ? "24h Auto-Update enabled" : "24h Auto-Update paused");
                            }
                        })
                .setNegativeButton("Close", null)
                .show();
        } catch (Throwable ignored) {}
    }

    // ==================== CALLBACKS ====================

    @Override
    protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQ_VPN && resultCode == RESULT_OK) {
            startBlockReachVpnService();
        }
    }

    @Override
    public void onRequestPermissionsResult(int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode == REQ_STORAGE) {
            refreshStorageBanner();
        } else if (requestCode == REQ_NOTIF && pendingVpnAfterNotif) {
            pendingVpnAfterNotif = false;
            prepareAndStartVpn();
        }
    }

    @Override
    public void onBlockStateChanged() {
        // Debounce UI rebuilds so rapid DNS query bursts never flood the main thread
        mainHandler.removeCallbacks(debouncedBlockUiRefresh);
        mainHandler.postDelayed(debouncedBlockUiRefresh, 250);
    }

    @Override
    public void onSyncStatus(final boolean syncing, final String message) {
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (!isActivityAlive()) return;
                if (topSyncBtn != null) {
                    topSyncBtn.setText(syncing ? "Sync..." : "DB");
                }
                if (!syncing && message != null && !message.isEmpty()) {
                    showFastfade(message);
                    refreshBlockReachUi();
                }
            }
        });
    }

    // ==================== UI HELPERS ====================

    private int dp(int v) {
        return ThemePalette.dp(this, v);
    }

    private void animateProgress(ProgressBar pb, int target) {
        if (pb == null) return;
        ObjectAnimator anim = ObjectAnimator.ofInt(pb, "progress", pb.getProgress(), target);
        anim.setDuration(220);
        anim.setInterpolator(new DecelerateInterpolator());
        anim.start();
    }

    private LinearLayout makePageColumn() {
        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setPadding(dp(12), dp(4), dp(12), dp(14));
        return col;
    }

    private LinearLayout makeTelemetryTile(String caption, TextView valueView) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER_HORIZONTAL);
        tile.setPadding(dp(8), dp(9), dp(8), dp(9));
        tile.setBackground(ThemePalette.cardDrawable(this, theme.surface, theme.borderSubtle, 12));
        TextView cap = makeLabel(caption, 9.5f, theme.textMuted, true);
        cap.setGravity(Gravity.CENTER);
        tile.addView(cap, marginBottom(2));
        valueView.setGravity(Gravity.CENTER);
        tile.addView(valueView);
        return tile;
    }

    private LinearLayout makeSoftCard() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(14), dp(12), dp(14), dp(12));
        card.setBackground(ThemePalette.cardDrawable(this, theme.surface, theme.borderSubtle, 12));
        return card;
    }

    private TextView makeLabel(String text, float sp, int color, boolean bold) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextSize(sp);
        tv.setTextColor(color);
        tv.setTypeface(bold ? ThemePalette.fontBold() : ThemePalette.fontRegular());
        return tv;
    }

    private TextView makePrimaryButton(String text) {
        TextView btn = new TextView(this);
        btn.setText(text);
        btn.setTextColor(theme.accentOnPrimary);
        btn.setTextSize(13.5f);
        btn.setTypeface(ThemePalette.fontBold());
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(dp(14), dp(11), dp(14), dp(11));
        btn.setBackground(ThemePalette.roundedRect(this, theme.accent, 10));
        ThemePalette.addSpringTouch(btn);
        return btn;
    }

    private TextView makeSecondaryButton(String text) {
        TextView btn = new TextView(this);
        btn.setText(text);
        btn.setTextColor(theme.accent);
        btn.setTextSize(13f);
        btn.setTypeface(ThemePalette.fontMedium());
        btn.setGravity(Gravity.CENTER);
        btn.setPadding(dp(14), dp(11), dp(14), dp(11));
        btn.setBackground(ThemePalette.cardDrawable(this, theme.accentSoft, theme.border, 10));
        ThemePalette.addSpringTouch(btn);
        return btn;
    }

    private TextView makePillButton(String text, int bg, int fg) {
        TextView tv = new TextView(this);
        tv.setText(text);
        tv.setTextColor(fg);
        tv.setTextSize(12f);
        tv.setTypeface(ThemePalette.fontMedium());
        tv.setPadding(dp(12), dp(6), dp(12), dp(6));
        tv.setBackground(ThemePalette.pill(this, bg));
        ThemePalette.addSpringTouch(tv);
        return tv;
    }

    private EditText makeInput(String hint) {
        EditText et = new EditText(this);
        et.setHint(hint);
        et.setHintTextColor(theme.textMuted);
        et.setTextColor(theme.textPrimary);
        et.setTextSize(13.5f);
        et.setTypeface(ThemePalette.fontRegular());
        et.setSingleLine(true);
        et.setPadding(dp(13), dp(11), dp(13), dp(11));
        et.setBackground(ThemePalette.cardDrawable(this, theme.inputBg, theme.borderSubtle, 13));
        return et;
    }

    private CheckBox makeCheckbox(String text, boolean checked) {
        CheckBox cb = new CheckBox(this);
        cb.setText(text);
        cb.setTextColor(theme.textPrimary);
        cb.setTextSize(12.5f);
        cb.setTypeface(ThemePalette.fontRegular());
        cb.setChecked(checked);
        return cb;
    }

    private LinearLayout.LayoutParams marginBottom(int dpVal) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(dpVal);
        return lp;
    }

    private LinearLayout.LayoutParams marginTop(int dpVal) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(dpVal);
        return lp;
    }

    private LinearLayout.LayoutParams marginTopBottom(int topDp, int botDp) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.topMargin = dp(topDp);
        lp.bottomMargin = dp(botDp);
        return lp;
    }

    private void switchFirewallSubTab(int idx) {
        if (idx < 0 || idx >= 4) return;
        currentFirewallSubTab = idx;
        for (int i = 0; i < 4; i++) {
            boolean sel = (i == idx);
            if (fwSubTabs[i] != null) {
                fwSubTabs[i].setBackground(sel ? ThemePalette.roundedRect(this, theme.accent, 8) : null);
                fwSubTabs[i].setTextColor(sel ? theme.accentOnPrimary : theme.textSecondary);
            }
            if (fwSubViews[i] != null) {
                fwSubViews[i].setVisibility(sel ? View.VISIBLE : View.GONE);
            }
        }
        if (idx == 1 && firewallController != null) {
            firewallController.renderWildcardRulesList();
        } else if (idx == 2 && firewallController != null) {
            firewallController.ensureAppsLoaded();
        }
    }

    private FirewallTabController.Host createFirewallHost() {
        return new FirewallTabController.Host() {
            @Override public ThemePalette getThemePalette() { return theme; }
            @Override public void notifyFastfade(String title, String detail, int tone) { showFastfade(title, detail, tone); }
            @Override public void reloadVpnIfRunning() { if (BlockStore.isVpnRunning()) reloadBlockReachVpn(); }
            @Override public void refreshFirewallUi() {
                if (fwProfileStripHost != null && firewallController != null) {
                    fwProfileStripHost.removeAllViews();
                    fwProfileStripHost.addView(firewallController.buildProfileStrip());
                }
                refreshBlockReachUi();
            }
            @Override public void showOverlay(View overlay) { showDynamicOverlay(overlay); }
            @Override public void closeOverlay() { closeDynamicOverlay(); }
            @Override public void copyToClipboard(String label, String text) { copyText(label, text); }
            @Override public LinearLayout makeCard() { return makeSoftCard(); }
            @Override public TextView makeLabel(String text, float sp, int color, boolean bold) { return MainActivity.this.makeLabel(text, sp, color, bold); }
            @Override public TextView makePrimaryBtn(String text) { return makePrimaryButton(text); }
            @Override public TextView makeSecondaryBtn(String text) { return makeSecondaryButton(text); }
            @Override public TextView makePill(String text, int bg, int fg) { return makePillButton(text, bg, fg); }
            @Override public EditText makeInputField(String hint) { return makeInput(hint); }
            @Override public View makeOverlayHeaderView(String title, String subtitle) { return makeOverlayHeader(title, subtitle); }
        };
    }

    private void showFastfade(final String message) {
        showFastfade(message, "", FastfadeBannerView.TONE_ACCENT);
    }

    private void showFastfade(final String title, final String detail, final int tone) {
        if (title == null || title.trim().isEmpty()) return;
        mainHandler.post(new Runnable() {
            @Override
            public void run() {
                if (isActivityAlive() && fastfadeBanner != null) {
                    fastfadeBanner.show(title, detail, tone);
                }
            }
        });
    }

    private void copyText(String label, String content) {
        try {
            ClipboardManager cm = (ClipboardManager) getSystemService(Context.CLIPBOARD_SERVICE);
            if (cm != null) {
                cm.setPrimaryClip(ClipData.newPlainText(label, content));
                showFastfade("Copied to clipboard");
            }
        } catch (Exception ignored) {}
    }
}
