package sentinel.org;

import android.app.AlertDialog;
import android.content.Context;
import android.content.DialogInterface;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.ConnectivityManager;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;
import android.text.Editable;
import android.text.TextUtils;
import android.text.TextWatcher;
import android.view.Gravity;
import android.view.View;
import android.view.ViewGroup;
import android.widget.EditText;
import android.widget.HorizontalScrollView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.net.InetAddress;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;

/**
 * Modular UI controller for Sentinel's v3.0 Local Firewall & Advanced DNS sub-tabs:
 *  - DNS & Rules (Wildcards, Allow/Block, Safe Rule Tester, Domain Intel, False-Positive Protection)
 *  - Apps (Per-App Internet Policies, Wi-Fi/Mobile rules, Temporary Permissions with countdown)
 *  - Auto & Backup (Scheduled Profiles, Wi-Fi Trigger, Battery Saver, Rule Audit Log, JSON Backup/Restore)
 *  - Full Searchable Live DNS Query Log overlay & DNS Leak Check
 */
public final class FirewallTabController {

    public interface Host {
        ThemePalette getThemePalette();
        void notifyFastfade(String title, String detail, int tone);
        void reloadVpnIfRunning();
        void refreshFirewallUi();
        void showOverlay(View overlay);
        void closeOverlay();
        void copyToClipboard(String label, String text);
        LinearLayout makeCard();
        TextView makeLabel(String text, float sp, int color, boolean bold);
        TextView makePrimaryBtn(String text);
        TextView makeSecondaryBtn(String text);
        TextView makePill(String text, int bg, int fg);
        EditText makeInputField(String hint);
        View makeOverlayHeaderView(String title, String subtitle);
    }

    private static final class AppRowData {
        final String label;
        final String pkg;
        final boolean hasInternet;
        final boolean isSystem;

        AppRowData(String label, String pkg, boolean hasInternet, boolean isSystem) {
            this.label = label;
            this.pkg = pkg;
            this.hasInternet = hasInternet;
            this.isSystem = isSystem;
        }
    }

    private final Context ctx;
    private final Host host;
    private final Handler mainHandler = new Handler(Looper.getMainLooper());

    private LinearLayout rulesListContainer;
    private TextView testerResultView;
    private LinearLayout appsListContainer;
    private SentinelSpinnerView appsSpinner;
    private EditText appsSearchInput;
    private List<AppRowData> cachedApps = null;
    private LinearLayout auditListContainer;
    private TextView scheduleStatusTv;
    private TextView wifiStatusTv;
    private TextView batterySaverBtn;

    public FirewallTabController(Context ctx, Host host) {
        this.ctx = ctx;
        this.host = host;
    }

    private int dp(int v) {
        return ThemePalette.dp(ctx, v);
    }

    private LinearLayout.LayoutParams mb(int d) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        lp.bottomMargin = dp(d);
        return lp;
    }

    // ==================== PROFILE CHIPS STRIP (FOR OVERVIEW) ====================

    public View buildProfileStrip() {
        ThemePalette theme = host.getThemePalette();
        LinearLayout card = host.makeCard();

        LinearLayout head = new LinearLayout(ctx);
        head.setOrientation(LinearLayout.HORIZONTAL);
        head.setGravity(Gravity.CENTER_VERTICAL);
        head.addView(host.makeLabel("DNS PROFILE", 10.5f, theme.textMuted, true),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        String reason = FirewallEngine.getActiveProfileReason(ctx);
        head.addView(host.makeLabel(reason, 10.5f, theme.accent, true));
        card.addView(head, mb(8));

        HorizontalScrollView hsv = new HorizontalScrollView(ctx);
        hsv.setHorizontalScrollBarEnabled(false);
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);

        FirewallEngine.DnsProfile active = FirewallEngine.getActiveProfile(ctx);
        for (final FirewallEngine.DnsProfile p : FirewallEngine.getProfiles(ctx)) {
            boolean sel = active != null && p.id.equals(active.id);
            TextView chip = host.makePill(p.name,
                    sel ? theme.accent : theme.surfaceElevated,
                    sel ? theme.accentOnPrimary : theme.textSecondary);
            chip.setPadding(dp(12), dp(6), dp(12), dp(6));
            chip.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    FirewallEngine.activateProfile(ctx, p.id, "Manual");
                    host.reloadVpnIfRunning();
                    host.notifyFastfade("Profile: " + p.name, p.description, FastfadeBannerView.TONE_ACCENT);
                    host.refreshFirewallUi();
                }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.rightMargin = dp(6);
            row.addView(chip, lp);
        }
        hsv.addView(row);
        card.addView(hsv, mb(6));

        if (active != null) {
            String dnsLine = "Primary: " + active.primaryDns
                    + "  ·  Fallback: " + active.backupDns
                    + (active.dohEnabled ? "  ·  DoH" : "  ·  UDP");
            TextView meta = host.makeLabel(dnsLine, 11f, theme.textSecondary, false);
            meta.setTypeface(Typeface.MONOSPACE);
            card.addView(meta);
        }
        return card;
    }

    // ==================== SUB-TAB 1: DNS & RULES ====================

    public View buildDnsRulesSubPage() {
        final ThemePalette theme = host.getThemePalette();
        LinearLayout col = new LinearLayout(ctx);
        col.setOrientation(LinearLayout.VERTICAL);

        // Rule & Wildcard Input Card + Safe Rule Tester
        LinearLayout addCard = host.makeCard();
        addCard.addView(host.makeLabel("RULES, WILDCARDS & DOMAIN INTEL", 10.5f, theme.textMuted, true), mb(6));
        addCard.addView(host.makeLabel(
                "Supports exact domains & wildcards (*.example.com). Allow rules take precedence over Block rules.",
                11.5f, theme.textSecondary, false), mb(8));

        final EditText patternInput = host.makeInputField("e.g. *.doubleclick.net or tracker.site");
        addCard.addView(patternInput, mb(6));
        final EditText noteInput = host.makeInputField("Optional note/label (e.g. Ad network)");
        addCard.addView(noteInput, mb(8));

        LinearLayout btnRow = new LinearLayout(ctx);
        btnRow.setOrientation(LinearLayout.HORIZONTAL);

        TextView blockBtn = host.makePrimaryBtn("Block");
        blockBtn.setBackground(ThemePalette.roundedRect(ctx, theme.danger, 10));
        blockBtn.setTextColor(Color.WHITE);
        blockBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                final String raw = patternInput.getText().toString().trim();
                final String note = noteInput.getText().toString().trim();
                final String norm = FirewallEngine.normalizeWildcardPattern(raw);
                if (norm.isEmpty()) {
                    host.notifyFastfade("Invalid pattern", "Enter a domain or wildcard like *.ads.com", FastfadeBannerView.TONE_WARNING);
                    return;
                }
                String fpWarn = DomainIntelEngine.getFalsePositiveWarning(norm);
                if (!fpWarn.isEmpty()) {
                    new AlertDialog.Builder(ctx)
                            .setTitle("False-Positive Warning")
                            .setMessage(fpWarn + "\n\nDo you still want to block \"" + norm + "\"?")
                            .setPositiveButton("Block Anyway", new DialogInterface.OnClickListener() {
                                @Override
                                public void onClick(DialogInterface d, int w) {
                                    applyWildcardAdd(norm, false, note, patternInput, noteInput);
                                }
                            })
                            .setNeutralButton("Temp Allow 15m", new DialogInterface.OnClickListener() {
                                @Override
                                public void onClick(DialogInterface d, int w) {
                                    FirewallEngine.grantTempDomainAllow(ctx, norm.replace("*.", ""), 15);
                                    host.reloadVpnIfRunning();
                                    host.notifyFastfade("Temp Allow (15m)", norm, FastfadeBannerView.TONE_SUCCESS);
                                }
                            })
                            .setNegativeButton("Cancel", null)
                            .show();
                } else {
                    applyWildcardAdd(norm, false, note, patternInput, noteInput);
                }
            }
        });

        TextView allowBtn = host.makePrimaryBtn("Allow");
        allowBtn.setBackground(ThemePalette.roundedRect(ctx, theme.success, 10));
        allowBtn.setTextColor(Color.WHITE);
        allowBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String norm = FirewallEngine.normalizeWildcardPattern(patternInput.getText().toString().trim());
                String note = noteInput.getText().toString().trim();
                if (norm.isEmpty()) {
                    host.notifyFastfade("Invalid pattern", "Enter a domain or wildcard to allowlist", FastfadeBannerView.TONE_WARNING);
                    return;
                }
                applyWildcardAdd(norm, true, note, patternInput, noteInput);
            }
        });

        TextView testBtn = host.makeSecondaryBtn("Test");
        testBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String raw = patternInput.getText().toString().trim();
                if (raw.isEmpty()) {
                    host.notifyFastfade("Enter a domain", "Type a domain to dry-run rules & Domain Intel", FastfadeBannerView.TONE_WARNING);
                    return;
                }
                String probe = raw.startsWith("*.") ? ("sub." + raw.substring(2)) : raw;
                FirewallEngine.RuleEvalResult eval = FirewallEngine.evaluateDomain(ctx, probe);
                DomainIntelEngine.IntelResult intel = DomainIntelEngine.classify(ctx, probe);
                StringBuilder sb = new StringBuilder();
                sb.append("DRY-RUN: ").append(eval.decision).append("  (").append(eval.reason).append(")\n");
                if (!eval.matchedRule.isEmpty()) sb.append("Matched: ").append(eval.matchedRule).append("\n");
                if (eval.hasConflict) sb.append("Conflict: Allow rule overrides a matching Block rule.\n");
                sb.append("Intel: ").append(intel.category).append(" · ").append(intel.reputation).append("\n");
                sb.append(intel.explanation);
                if (intel.falsePositiveRisk) sb.append("\nWarning: ").append(intel.falsePositiveWarning);
                testerResultView.setText(sb.toString());
                testerResultView.setTextColor(eval.blocked ? theme.danger : theme.success);
                testerResultView.setVisibility(View.VISIBLE);
            }
        });

        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp1.rightMargin = dp(6);
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        lp2.rightMargin = dp(6);
        LinearLayout.LayoutParams lp3 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 0.85f);
        btnRow.addView(blockBtn, lp1);
        btnRow.addView(allowBtn, lp2);
        btnRow.addView(testBtn, lp3);
        addCard.addView(btnRow);

        testerResultView = host.makeLabel("", 11.2f, theme.textPrimary, false);
        testerResultView.setTypeface(Typeface.MONOSPACE);
        testerResultView.setPadding(dp(10), dp(8), dp(10), dp(8));
        testerResultView.setBackground(ThemePalette.cardDrawable(ctx, theme.inputBg, theme.borderSubtle, 8));
        testerResultView.setVisibility(View.GONE);
        LinearLayout.LayoutParams trLp = new LinearLayout.LayoutParams(
                ViewGroup.LayoutParams.MATCH_PARENT, ViewGroup.LayoutParams.WRAP_CONTENT);
        trLp.topMargin = dp(8);
        addCard.addView(testerResultView, trLp);
        col.addView(addCard, mb(12));

        // Active Wildcard & Custom Allow/Block Rules Card
        LinearLayout listCard = host.makeCard();
        listCard.addView(host.makeLabel("ACTIVE ALLOW / BLOCK & WILDCARD RULES", 10.5f, theme.textMuted, true), mb(8));
        rulesListContainer = new LinearLayout(ctx);
        rulesListContainer.setOrientation(LinearLayout.VERTICAL);
        listCard.addView(rulesListContainer);
        col.addView(listCard, mb(12));
        renderWildcardRulesList();

        return col;
    }

    private void applyWildcardAdd(String norm, boolean allow, String note, EditText patIn, EditText noteIn) {
        FirewallEngine.addWildcardRule(ctx, norm, allow, note);
        patIn.setText("");
        noteIn.setText("");
        host.reloadVpnIfRunning();
        renderWildcardRulesList();
        host.notifyFastfade(allow ? "Allowlist Rule Added" : "Block Rule Added", norm,
                allow ? FastfadeBannerView.TONE_SUCCESS : FastfadeBannerView.TONE_ACCENT);
    }

    public void renderWildcardRulesList() {
        if (rulesListContainer == null) return;
        ThemePalette theme = host.getThemePalette();
        rulesListContainer.removeAllViews();
        List<FirewallEngine.WildcardRule> rules = FirewallEngine.getWildcardRules(ctx);
        if (rules.isEmpty()) {
            rulesListContainer.addView(host.makeLabel(
                    "No custom wildcard or allowlist rules yet. Add one above or test any domain.",
                    11.5f, theme.textMuted, false));
            return;
        }
        for (final FirewallEngine.WildcardRule r : rules) {
            LinearLayout row = new LinearLayout(ctx);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(10), dp(8), dp(10), dp(8));
            row.setBackground(ThemePalette.cardDrawable(ctx, theme.surfaceElevated, theme.borderSubtle, 9));

            TextView badge = host.makeLabel(r.allow ? "ALLOW" : "BLOCK", 9.5f,
                    r.allow ? theme.success : theme.danger, true);
            badge.setPadding(dp(6), dp(2), dp(6), dp(2));
            badge.setBackground(ThemePalette.roundedRect(ctx, r.allow ? theme.successSoft : theme.dangerSoft, 5));
            LinearLayout.LayoutParams bLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            bLp.rightMargin = dp(8);
            row.addView(badge, bLp);

            LinearLayout info = new LinearLayout(ctx);
            info.setOrientation(LinearLayout.VERTICAL);
            TextView patTv = host.makeLabel(r.pattern, 12f,
                    r.enabled ? theme.textPrimary : theme.textMuted, true);
            patTv.setTypeface(Typeface.MONOSPACE);
            patTv.setSingleLine(true);
            patTv.setEllipsize(TextUtils.TruncateAt.MIDDLE);
            info.addView(patTv);
            if (!r.note.isEmpty() || !r.enabled) {
                String sub = (!r.enabled ? "Paused" : "") + (!r.enabled && !r.note.isEmpty() ? " · " : "") + r.note;
                info.addView(host.makeLabel(sub, 10.5f, theme.textMuted, false));
            }
            row.addView(info, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            TextView pauseBtn = host.makePill(r.enabled ? "Pause" : "Resume", theme.surface, theme.textSecondary);
            pauseBtn.setPadding(dp(8), dp(4), dp(8), dp(4));
            pauseBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    FirewallEngine.toggleWildcardRule(ctx, r.pattern);
                    host.reloadVpnIfRunning();
                    renderWildcardRulesList();
                }
            });
            LinearLayout.LayoutParams pLp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            pLp.rightMargin = dp(5);
            row.addView(pauseBtn, pLp);

            TextView delBtn = host.makePill("Del", theme.dangerSoft, theme.danger);
            delBtn.setPadding(dp(8), dp(4), dp(8), dp(4));
            delBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    FirewallEngine.removeWildcardRule(ctx, r.pattern);
                    host.reloadVpnIfRunning();
                    renderWildcardRulesList();
                    host.notifyFastfade("Rule Removed", r.pattern, FastfadeBannerView.TONE_ACCENT);
                }
            });
            row.addView(delBtn);

            rulesListContainer.addView(row, mb(6));
        }
    }

    // ==================== SUB-TAB 2: PER-APP FIREWALL ====================

    public View buildAppsSubPage() {
        ThemePalette theme = host.getThemePalette();
        LinearLayout col = new LinearLayout(ctx);
        col.setOrientation(LinearLayout.VERTICAL);

        LinearLayout card = host.makeCard();
        card.addView(host.makeLabel("PER-APP INTERNET & NETWORK POLICIES", 10.5f, theme.textMuted, true), mb(4));
        card.addView(host.makeLabel(
                "Configure Allow, Block All, Wi-Fi Only, Mobile Only, Background Restricted, or 5/15/60m Temporary Permits. Note: Android allows one active VPN slot and OEMs may limit background-state enforcement without root.",
                11f, theme.textSecondary, false), mb(8));

        appsSearchInput = host.makeInputField("Search apps or package names...");
        appsSearchInput.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable s) { renderAppsList(); }
        });
        card.addView(appsSearchInput, mb(8));

        appsSpinner = new SentinelSpinnerView(ctx, theme);
        LinearLayout.LayoutParams spLp = new LinearLayout.LayoutParams(dp(24), dp(24));
        spLp.gravity = Gravity.CENTER_HORIZONTAL;
        spLp.bottomMargin = dp(8);
        card.addView(appsSpinner, spLp);

        appsListContainer = new LinearLayout(ctx);
        appsListContainer.setOrientation(LinearLayout.VERTICAL);
        card.addView(appsListContainer);
        col.addView(card, mb(12));

        appsSpinner.setSpinning(false);
        return col;
    }

    public void ensureAppsLoaded() {
        loadInstalledAppsAsync();
    }

    private void loadInstalledAppsAsync() {
        if (cachedApps != null) {
            if (appsSpinner != null) appsSpinner.setSpinning(false);
            renderAppsList();
            return;
        }
        if (appsSpinner != null) appsSpinner.setSpinning(true);
        new Thread(new Runnable() {
            @Override
            public void run() {
                final List<AppRowData> list = new ArrayList<>();
                try {
                    PackageManager pm = ctx.getPackageManager();
                    List<PackageInfo> pkgs = pm.getInstalledPackages(PackageManager.GET_PERMISSIONS);
                    for (PackageInfo pi : pkgs) {
                        if (pi.applicationInfo == null) continue;
                        if (ctx.getPackageName().equals(pi.packageName)) continue;
                        boolean hasNet = false;
                        if (pi.requestedPermissions != null) {
                            for (String perm : pi.requestedPermissions) {
                                if ("android.permission.INTERNET".equals(perm)) {
                                    hasNet = true;
                                    break;
                                }
                            }
                        }
                        if (!hasNet) continue;
                        boolean isSys = (pi.applicationInfo.flags & ApplicationInfo.FLAG_SYSTEM) != 0;
                        String label = String.valueOf(pm.getApplicationLabel(pi.applicationInfo));
                        list.add(new AppRowData(label, pi.packageName, true, isSys));
                    }
                    Collections.sort(list, new Comparator<AppRowData>() {
                        @Override
                        public int compare(AppRowData a, AppRowData b) {
                            boolean aRes = !FirewallEngine.POLICY_ALLOW.equals(FirewallEngine.getAppPolicy(ctx, a.pkg));
                            boolean bRes = !FirewallEngine.POLICY_ALLOW.equals(FirewallEngine.getAppPolicy(ctx, b.pkg));
                            if (aRes != bRes) return aRes ? -1 : 1;
                            if (a.isSystem != b.isSystem) return a.isSystem ? 1 : -1;
                            return a.label.compareToIgnoreCase(b.label);
                        }
                    });
                } catch (Throwable ignored) {}
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        cachedApps = list;
                        if (appsSpinner != null) appsSpinner.setSpinning(false);
                        renderAppsList();
                    }
                });
            }
        }, "SentinelAppsLoader").start();
    }

    private void renderAppsList() {
        if (appsListContainer == null || cachedApps == null) return;
        ThemePalette theme = host.getThemePalette();
        appsListContainer.removeAllViews();
        String q = appsSearchInput != null ? appsSearchInput.getText().toString().trim().toLowerCase(Locale.US) : "";

        int shown = 0;
        for (final AppRowData app : cachedApps) {
            if (!q.isEmpty()
                    && !app.label.toLowerCase(Locale.US).contains(q)
                    && !app.pkg.toLowerCase(Locale.US).contains(q)) {
                continue;
            }
            if (shown >= 50) break;
            shown++;

            final String pol = FirewallEngine.getAppPolicy(ctx, app.pkg);
            long tempRem = FirewallEngine.getTempAppRemainingMs(ctx, app.pkg);

            LinearLayout row = new LinearLayout(ctx);
            row.setOrientation(LinearLayout.HORIZONTAL);
            row.setGravity(Gravity.CENTER_VERTICAL);
            row.setPadding(dp(10), dp(8), dp(10), dp(8));
            row.setBackground(ThemePalette.cardDrawable(ctx, theme.surfaceElevated, theme.borderSubtle, 9));

            LinearLayout info = new LinearLayout(ctx);
            info.setOrientation(LinearLayout.VERTICAL);
            TextView nameTv = host.makeLabel(app.label, 12.5f, theme.textPrimary, true);
            nameTv.setSingleLine(true);
            nameTv.setEllipsize(TextUtils.TruncateAt.END);
            info.addView(nameTv);

            String sub = app.pkg + (tempRem > 0 ? (" · Temp " + Math.max(1, tempRem / 60_000L) + "m left") : "");
            TextView pkgTv = host.makeLabel(sub, 10f, tempRem > 0 ? theme.success : theme.textMuted, false);
            pkgTv.setTypeface(Typeface.MONOSPACE);
            pkgTv.setSingleLine(true);
            pkgTv.setEllipsize(TextUtils.TruncateAt.END);
            info.addView(pkgTv);
            row.addView(info, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));

            String polText = policyLabel(pol);
            int pBg = FirewallEngine.POLICY_ALLOW.equals(pol) ? theme.surface : theme.dangerSoft;
            int pFg = FirewallEngine.POLICY_ALLOW.equals(pol) ? theme.textSecondary : theme.danger;
            if (FirewallEngine.POLICY_WIFI_ONLY.equals(pol) || FirewallEngine.POLICY_MOBILE_ONLY.equals(pol)) {
                pBg = theme.accentSoft;
                pFg = theme.accent;
            }
            TextView polBtn = host.makePill(polText, pBg, pFg);
            polBtn.setPadding(dp(9), dp(5), dp(9), dp(5));
            polBtn.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    showAppPolicyDialog(app);
                }
            });
            row.addView(polBtn);

            appsListContainer.addView(row, mb(6));
        }
        if (shown == 0) {
            appsListContainer.addView(host.makeLabel("No matching apps found.", 11.5f, theme.textMuted, false));
        }
    }

    private void showAppPolicyDialog(final AppRowData app) {
        final String[] labels = {
                "Allow All Networks",
                "Block All Internet",
                "Wi-Fi Only (Block Mobile Data)",
                "Mobile Data Only (Block Wi-Fi)",
                "Background Restricted (Best-Effort)",
                "Temp Allow — 5 Minutes",
                "Temp Allow — 15 Minutes",
                "Temp Allow — 60 Minutes"
        };
        new AlertDialog.Builder(ctx)
                .setTitle(app.label)
                .setItems(labels, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface dialog, int which) {
                        if (which == 0) FirewallEngine.setAppPolicy(ctx, app.pkg, FirewallEngine.POLICY_ALLOW);
                        else if (which == 1) FirewallEngine.setAppPolicy(ctx, app.pkg, FirewallEngine.POLICY_BLOCK_ALL);
                        else if (which == 2) FirewallEngine.setAppPolicy(ctx, app.pkg, FirewallEngine.POLICY_WIFI_ONLY);
                        else if (which == 3) FirewallEngine.setAppPolicy(ctx, app.pkg, FirewallEngine.POLICY_MOBILE_ONLY);
                        else if (which == 4) FirewallEngine.setAppPolicy(ctx, app.pkg, FirewallEngine.POLICY_BG_RESTRICTED);
                        else if (which == 5) FirewallEngine.grantTempAppAllow(ctx, app.pkg, 5);
                        else if (which == 6) FirewallEngine.grantTempAppAllow(ctx, app.pkg, 15);
                        else if (which == 7) FirewallEngine.grantTempAppAllow(ctx, app.pkg, 60);
                        host.reloadVpnIfRunning();
                        renderAppsList();
                        host.notifyFastfade(app.label, labels[which], FastfadeBannerView.TONE_ACCENT);
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private static String policyLabel(String pol) {
        if (FirewallEngine.POLICY_BLOCK_ALL.equals(pol)) return "Blocked";
        if (FirewallEngine.POLICY_WIFI_ONLY.equals(pol)) return "Wi-Fi Only";
        if (FirewallEngine.POLICY_MOBILE_ONLY.equals(pol)) return "Mobile Only";
        if (FirewallEngine.POLICY_BG_RESTRICTED.equals(pol)) return "Bg Restrict";
        return "Allow";
    }

    // ==================== SUB-TAB 3: AUTOMATION, AUDIT & BACKUP ====================

    public View buildAutoBackupSubPage() {
        final ThemePalette theme = host.getThemePalette();
        LinearLayout col = new LinearLayout(ctx);
        col.setOrientation(LinearLayout.VERTICAL);

        // Smart Automation Card
        LinearLayout autoCard = host.makeCard();
        autoCard.addView(host.makeLabel("SMART AUTOMATION & POWER", 10.5f, theme.textMuted, true), mb(8));

        // 1. Scheduled Profile
        LinearLayout schRow = new LinearLayout(ctx);
        schRow.setOrientation(LinearLayout.HORIZONTAL);
        schRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout schInfo = new LinearLayout(ctx);
        schInfo.setOrientation(LinearLayout.VERTICAL);
        schInfo.addView(host.makeLabel("Scheduled Profile", 12.5f, theme.textPrimary, true));
        scheduleStatusTv = host.makeLabel(formatScheduleLine(), 11f, theme.textSecondary, false);
        schInfo.addView(scheduleStatusTv);
        schRow.addView(schInfo, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView schBtn = host.makePill("Configure", theme.accentSoft, theme.accent);
        schBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) { showScheduleDialog(); }
        });
        schRow.addView(schBtn);
        autoCard.addView(schRow, mb(10));

        // 2. Wi-Fi Trigger
        LinearLayout wifiRow = new LinearLayout(ctx);
        wifiRow.setOrientation(LinearLayout.HORIZONTAL);
        wifiRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout wifiInfo = new LinearLayout(ctx);
        wifiInfo.setOrientation(LinearLayout.VERTICAL);
        wifiInfo.addView(host.makeLabel("Wi-Fi Network Trigger", 12.5f, theme.textPrimary, true));
        wifiStatusTv = host.makeLabel(formatWifiTriggerLine(), 11f, theme.textSecondary, false);
        wifiInfo.addView(wifiStatusTv);
        wifiRow.addView(wifiInfo, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView wifiBtn = host.makePill("Set SSID", theme.surfaceElevated, theme.textPrimary);
        wifiBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) { showWifiTriggerDialog(); }
        });
        wifiRow.addView(wifiBtn);
        autoCard.addView(wifiRow, mb(10));

        // 3. Battery Saver Mode
        LinearLayout batRow = new LinearLayout(ctx);
        batRow.setOrientation(LinearLayout.HORIZONTAL);
        batRow.setGravity(Gravity.CENTER_VERTICAL);
        LinearLayout batInfo = new LinearLayout(ctx);
        batInfo.setOrientation(LinearLayout.VERTICAL);
        batInfo.addView(host.makeLabel("Battery Saver Mode", 12.5f, theme.textPrimary, true));
        batInfo.addView(host.makeLabel("Throttles live query UI flushes while keeping DNS firewall active.", 10.8f, theme.textSecondary, false));
        batRow.addView(batInfo, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        boolean bsOn = FirewallEngine.isBatterySaverMode(ctx);
        batterySaverBtn = host.makePill(bsOn ? "ON" : "OFF",
                bsOn ? theme.successSoft : theme.surfaceElevated,
                bsOn ? theme.success : theme.textSecondary);
        batterySaverBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                boolean next = !FirewallEngine.isBatterySaverMode(ctx);
                FirewallEngine.setBatterySaverMode(ctx, next);
                batterySaverBtn.setText(next ? "ON" : "OFF");
                batterySaverBtn.setBackground(ThemePalette.pill(ctx, next ? theme.successSoft : theme.surfaceElevated));
                batterySaverBtn.setTextColor(next ? theme.success : theme.textSecondary);
                host.reloadVpnIfRunning();
                host.notifyFastfade(next ? "Battery Saver ON" : "Battery Saver OFF",
                        next ? "Reduced telemetry polling; firewall active" : "Full real-time DNS query logging restored",
                        FastfadeBannerView.TONE_ACCENT);
            }
        });
        batRow.addView(batterySaverBtn);
        autoCard.addView(batRow);
        col.addView(autoCard, mb(12));

        // Backup & Restore Card (Readable JSON)
        LinearLayout bkCard = host.makeCard();
        bkCard.addView(host.makeLabel("BACKUP & RESTORE (READABLE JSON)", 10.5f, theme.textMuted, true), mb(6));
        bkCard.addView(host.makeLabel(
                "Export all DNS profiles, wildcard rules, allowlists, per-app policies, and automation settings locally.",
                11.2f, theme.textSecondary, false), mb(8));

        LinearLayout bkRow = new LinearLayout(ctx);
        bkRow.setOrientation(LinearLayout.HORIZONTAL);
        TextView expBtn = host.makePrimaryBtn("Export JSON");
        expBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                String json = FirewallEngine.exportBackupJson(ctx);
                host.copyToClipboard("Sentinel v3 Backup JSON", json);
                host.notifyFastfade("Backup Exported", "Readable JSON copied to clipboard", FastfadeBannerView.TONE_SUCCESS);
            }
        });
        TextView impBtn = host.makeSecondaryBtn("Restore JSON");
        impBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) { showRestoreDialog(); }
        });
        LinearLayout.LayoutParams b1 = new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f);
        b1.rightMargin = dp(8);
        bkRow.addView(expBtn, b1);
        bkRow.addView(impBtn, new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        bkCard.addView(bkRow);
        col.addView(bkCard, mb(12));

        // Rule History & Audit Log Card
        LinearLayout audCard = host.makeCard();
        LinearLayout audHead = new LinearLayout(ctx);
        audHead.setOrientation(LinearLayout.HORIZONTAL);
        audHead.setGravity(Gravity.CENTER_VERTICAL);
        audHead.addView(host.makeLabel("RULE HISTORY & AUDIT LOG", 10.5f, theme.textMuted, true),
                new LinearLayout.LayoutParams(0, ViewGroup.LayoutParams.WRAP_CONTENT, 1f));
        TextView clrAud = host.makePill("Clear", theme.surfaceElevated, theme.textSecondary);
        clrAud.setPadding(dp(9), dp(4), dp(9), dp(4));
        clrAud.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                FirewallEngine.clearAuditHistory(ctx);
                renderAuditList();
                host.notifyFastfade("Audit Log Cleared", "", FastfadeBannerView.TONE_ACCENT);
            }
        });
        audHead.addView(clrAud);
        audCard.addView(audHead, mb(8));

        auditListContainer = new LinearLayout(ctx);
        auditListContainer.setOrientation(LinearLayout.VERTICAL);
        audCard.addView(auditListContainer);
        col.addView(audCard, mb(12));
        renderAuditList();

        return col;
    }

    private String formatScheduleLine() {
        if (!FirewallEngine.isScheduleEnabled(ctx)) return "Off — tap Configure to automate profiles by time";
        return "Active: " + FirewallEngine.getScheduleProfileId(ctx)
                + " (" + FirewallEngine.getScheduleStartHour(ctx) + ":00 - " + FirewallEngine.getScheduleEndHour(ctx) + ":00)";
    }

    private String formatWifiTriggerLine() {
        if (!FirewallEngine.isWifiTriggerEnabled(ctx)) return "Off — associate a Wi-Fi SSID with a profile";
        return "SSID \"" + FirewallEngine.getWifiTriggerSsid(ctx) + "\" -> " + FirewallEngine.getWifiTriggerProfileId(ctx);
    }

    private void showScheduleDialog() {
        final String[] presets = {
                "School Profile (08:00 - 15:00)",
                "Privacy Profile (22:00 - 07:00)",
                "Gaming Profile (18:00 - 22:00)",
                "Disable Schedule"
        };
        new AlertDialog.Builder(ctx)
                .setTitle("Scheduled Profile Automation")
                .setItems(presets, new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int which) {
                        if (which == 0) FirewallEngine.setScheduleConfig(ctx, true, "school", 8, 15);
                        else if (which == 1) FirewallEngine.setScheduleConfig(ctx, true, "privacy", 22, 7);
                        else if (which == 2) FirewallEngine.setScheduleConfig(ctx, true, "gaming", 18, 22);
                        else FirewallEngine.setScheduleConfig(ctx, false, "school", 8, 15);
                        FirewallEngine.applyScheduleIfDue(ctx);
                        if (scheduleStatusTv != null) scheduleStatusTv.setText(formatScheduleLine());
                        renderAuditList();
                        host.reloadVpnIfRunning();
                        host.notifyFastfade("Schedule Updated", presets[which], FastfadeBannerView.TONE_ACCENT);
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showWifiTriggerDialog() {
        final EditText ssidIn = host.makeInputField("Wi-Fi SSID (e.g. SchoolWiFi)");
        ssidIn.setText(FirewallEngine.getWifiTriggerSsid(ctx));
        new AlertDialog.Builder(ctx)
                .setTitle("Wi-Fi Profile Trigger")
                .setMessage("Switch to Privacy profile when connected to this Wi-Fi SSID (requires location/Wi-Fi permission on Android 10+):")
                .setView(ssidIn)
                .setPositiveButton("Enable", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        String ssid = ssidIn.getText().toString().trim();
                        FirewallEngine.setWifiTriggerConfig(ctx, !ssid.isEmpty(), ssid, "privacy");
                        if (wifiStatusTv != null) wifiStatusTv.setText(formatWifiTriggerLine());
                        renderAuditList();
                        host.notifyFastfade("Wi-Fi Trigger Saved", ssid.isEmpty() ? "Disabled" : ssid, FastfadeBannerView.TONE_ACCENT);
                    }
                })
                .setNeutralButton("Disable", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        FirewallEngine.setWifiTriggerConfig(ctx, false, "", "privacy");
                        if (wifiStatusTv != null) wifiStatusTv.setText(formatWifiTriggerLine());
                        renderAuditList();
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showRestoreDialog() {
        final EditText jsonIn = host.makeInputField("Paste exported Sentinel JSON backup here...");
        jsonIn.setSingleLine(false);
        jsonIn.setMinLines(4);
        jsonIn.setMaxLines(8);
        new AlertDialog.Builder(ctx)
                .setTitle("Restore from JSON Backup")
                .setMessage("Paste your exported JSON. Schema is validated before applying.")
                .setView(jsonIn)
                .setPositiveButton("Validate & Restore", new DialogInterface.OnClickListener() {
                    @Override
                    public void onClick(DialogInterface d, int w) {
                        String res = FirewallEngine.importBackupJson(ctx, jsonIn.getText().toString());
                        if ("OK".equals(res)) {
                            host.reloadVpnIfRunning();
                            host.refreshFirewallUi();
                            renderAuditList();
                            host.notifyFastfade("Backup Restored", "Profiles & rules applied cleanly", FastfadeBannerView.TONE_SUCCESS);
                        } else {
                            host.notifyFastfade("Restore Failed", res, FastfadeBannerView.TONE_DANGER);
                        }
                    }
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void renderAuditList() {
        if (auditListContainer == null) return;
        ThemePalette theme = host.getThemePalette();
        auditListContainer.removeAllViews();
        List<FirewallEngine.AuditEntry> items = FirewallEngine.getAuditHistory(ctx);
        if (items.isEmpty()) {
            auditListContainer.addView(host.makeLabel("No rule changes recorded yet.", 11.5f, theme.textMuted, false));
            return;
        }
        int max = Math.min(12, items.size());
        for (int i = 0; i < max; i++) {
            FirewallEngine.AuditEntry e = items.get(i);
            TextView tv = host.makeLabel(e.time + "  [" + e.source + "]  " + e.detail, 11f, theme.textSecondary, false);
            tv.setTypeface(Typeface.MONOSPACE);
            auditListContainer.addView(tv, mb(4));
        }
    }

    // ==================== DNS LEAK CHECK ====================

    public void runDnsLeakCheck() {
        host.notifyFastfade("Running DNS Leak Check", "Inspecting active VPN & resolvers...", FastfadeBannerView.TONE_ACCENT);
        new Thread(new Runnable() {
            @Override
            public void run() {
                final StringBuilder sb = new StringBuilder();
                boolean vpnActive = BlockStore.isVpnRunning();
                FirewallEngine.DnsProfile prof = FirewallEngine.getActiveProfile(ctx);
                String privDns = BlockStore.getActivePrivateDnsHost();
                String upstream = BlockStore.getVpnLastUpstream();
                String fallback = BlockStore.getDnsFallbackReason();

                boolean transportVpn = false;
                List<String> sysDns = new ArrayList<>();
                try {
                    ConnectivityManager cm = (ConnectivityManager) ctx.getSystemService(Context.CONNECTIVITY_SERVICE);
                    if (cm != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.M) {
                        Network[] nets = cm.getAllNetworks();
                        if (nets != null) {
                            for (Network n : nets) {
                                NetworkCapabilities nc = cm.getNetworkCapabilities(n);
                                if (nc != null && nc.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) {
                                    transportVpn = true;
                                }
                                LinkProperties lp = cm.getLinkProperties(n);
                                if (lp != null && lp.getDnsServers() != null) {
                                    for (InetAddress a : lp.getDnsServers()) {
                                        String h = a.getHostAddress();
                                        if (h != null && !sysDns.contains(h)) sysDns.add(h);
                                    }
                                }
                            }
                        }
                    }
                } catch (Throwable ignored) {}

                String status;
                if (!vpnActive || !transportVpn) {
                    status = "UNPROTECTED — Block Reach VPN tunnel is not active.";
                } else if (privDns != null && !privDns.isEmpty()) {
                    status = "LEAK RISK — Android Private DNS (" + privDns + ") bypasses local VPN DNS.";
                } else {
                    status = "PROTECTED — DNS routed through Sentinel TUN (" + upstream + ").";
                }

                sb.append(status).append("\n\n");
                sb.append("Active Profile: ").append(prof != null ? prof.name : "Normal").append("\n");
                sb.append("Configured Primary / Backup: ").append(prof != null ? (prof.primaryDns + " / " + prof.backupDns) : "system / 1.1.1.1").append("\n");
                sb.append("Observed Last Upstream: ").append(upstream).append("\n");
                if (!fallback.isEmpty()) sb.append("Fallback Reason: ").append(fallback).append("\n");
                sb.append("Active Interfaces DNS: ").append(sysDns.isEmpty() ? "None observed" : TextUtils.join(", ", sysDns)).append("\n\n");
                sb.append("Method & Limits: Checks Android ConnectivityManager VPN transport, LinkProperties DNS servers, and Private DNS status. Apps using hardcoded DoH/DoT or QUIC inside their own network stack may bypass local DNS.");

                final String report = sb.toString();
                mainHandler.post(new Runnable() {
                    @Override
                    public void run() {
                        new AlertDialog.Builder(ctx)
                                .setTitle("DNS Leak Check Result")
                                .setMessage(report)
                                .setPositiveButton("Copy", new DialogInterface.OnClickListener() {
                                    @Override
                                    public void onClick(DialogInterface d, int w) {
                                        host.copyToClipboard("Sentinel DNS Leak Check", report);
                                    }
                                })
                                .setNegativeButton("Close", null)
                                .show();
                    }
                });
            }
        }, "SentinelDnsLeakCheck").start();
    }

    // ==================== FULL SEARCHABLE LIVE DNS QUERY LOG OVERLAY ====================

    public void openLiveQueryLogOverlay() {
        final ThemePalette theme = host.getThemePalette();
        LinearLayout container = new LinearLayout(ctx);
        container.setOrientation(LinearLayout.VERTICAL);
        container.setBackgroundColor(theme.bg);

        final List<String> allEvents = BlockStore.getRecentEvents();
        container.addView(host.makeOverlayHeaderView(
                "Live DNS Query Log",
                allEvents.size() + " observed queries · App attribution: System DNS (unattributed)"));

        LinearLayout ctrl = new LinearLayout(ctx);
        ctrl.setOrientation(LinearLayout.VERTICAL);
        ctrl.setPadding(dp(14), dp(8), dp(14), dp(8));

        final EditText search = host.makeInputField("Filter by domain, QTYPE, or upstream...");
        ctrl.addView(search, mb(8));

        final String[] activeFilter = {"ALL"};
        final LinearLayout listBox = new LinearLayout(ctx);
        listBox.setOrientation(LinearLayout.VERTICAL);
        listBox.setPadding(dp(14), dp(4), dp(14), dp(16));

        final Runnable rerender = new Runnable() {
            @Override
            public void run() {
                listBox.removeAllViews();
                String q = search.getText().toString().trim().toLowerCase(Locale.US);
                int count = 0;
                for (String ev : allEvents) {
                    boolean isBlock = ev.contains("  BLOCKED  ");
                    if ("BLOCKED".equals(activeFilter[0]) && !isBlock) continue;
                    if ("ALLOWED".equals(activeFilter[0]) && isBlock) continue;
                    if (!q.isEmpty() && !ev.toLowerCase(Locale.US).contains(q)) continue;
                    count++;
                    TextView tv = host.makeLabel(ev, 11f, isBlock ? theme.danger : theme.textPrimary, false);
                    tv.setTypeface(Typeface.MONOSPACE);
                    tv.setPadding(dp(10), dp(7), dp(10), dp(7));
                    tv.setBackground(ThemePalette.cardDrawable(ctx, theme.surface, theme.borderSubtle, 8));
                    listBox.addView(tv, mb(5));
                }
                if (count == 0) {
                    listBox.addView(host.makeLabel("No matching DNS queries.", 12f, theme.textMuted, false));
                }
            }
        };

        LinearLayout chipRow = new LinearLayout(ctx);
        chipRow.setOrientation(LinearLayout.HORIZONTAL);
        String[] filters = {"ALL", "BLOCKED", "ALLOWED"};
        for (final String f : filters) {
            TextView c = host.makePill(f, theme.surfaceElevated, theme.textPrimary);
            c.setPadding(dp(10), dp(5), dp(10), dp(5));
            c.setOnClickListener(new View.OnClickListener() {
                @Override
                public void onClick(View v) {
                    activeFilter[0] = f;
                    rerender.run();
                }
            });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                    ViewGroup.LayoutParams.WRAP_CONTENT, ViewGroup.LayoutParams.WRAP_CONTENT);
            lp.rightMargin = dp(6);
            chipRow.addView(c, lp);
        }

        TextView clearBtn = host.makePill("Clear", theme.dangerSoft, theme.danger);
        clearBtn.setPadding(dp(10), dp(5), dp(10), dp(5));
        clearBtn.setOnClickListener(new View.OnClickListener() {
            @Override
            public void onClick(View v) {
                BlockStore.clearRecentEvents(ctx);
                host.closeOverlay();
                host.notifyFastfade("Query Log Cleared", "", FastfadeBannerView.TONE_ACCENT);
            }
        });
        chipRow.addView(clearBtn);
        ctrl.addView(chipRow);
        container.addView(ctrl);

        search.addTextChangedListener(new TextWatcher() {
            @Override public void beforeTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void onTextChanged(CharSequence s, int a, int b, int c) {}
            @Override public void afterTextChanged(Editable s) { rerender.run(); }
        });

        ScrollView sv = new ScrollView(ctx);
        sv.addView(listBox);
        container.addView(sv, new LinearLayout.LayoutParams(ViewGroup.LayoutParams.MATCH_PARENT, 0, 1f));
        rerender.run();
        host.showOverlay(container);
    }
}
