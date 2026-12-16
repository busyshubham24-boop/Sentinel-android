package sentinel.org;

import android.content.Context;
import android.os.Process;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.ArrayList;
import java.util.Calendar;
import java.util.Collections;
import java.util.Date;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Multi-process-safe local Firewall & Advanced DNS Policy Engine (NextDNS-free, 100% on-device).
 *
 * Manages:
 *  - Custom DNS Profiles (Normal, Privacy, Gaming, School, Offline + custom profiles)
 *  - Wildcard Allow/Block rules with precedence & dry-run Rule Tester
 *  - Per-App Firewall rules (Allow, Block All, Wi-Fi Only, Mobile Only, Bg Restricted)
 *  - Temporary Permissions with automatic expiration & countdown
 *  - Emergency Network Kill Switch
 *  - Smart Automation (Scheduled Profiles, Wi-Fi SSID triggers, Battery Saver mode)
 *  - Rule History & Audit Log + Readable JSON Backup / Restore
 */
public final class FirewallEngine {

    public static final String POLICY_ALLOW = "ALLOW";
    public static final String POLICY_BLOCK_ALL = "BLOCK_ALL";
    public static final String POLICY_WIFI_ONLY = "WIFI_ONLY";
    public static final String POLICY_MOBILE_ONLY = "MOBILE_ONLY";
    public static final String POLICY_BG_RESTRICTED = "BG_RESTRICTED";

    private static final String STATE_FILE = "sentinel_firewall_v3.json";
    private static final String HISTORY_FILE = "sentinel_rule_history.json";
    private static final Object LOCK = new Object();

    public static final class DnsProfile {
        public String id;
        public String name;
        public String description;
        public String primaryDns;   // "system", "1.1.1.1", "8.8.8.8", "9.9.9.9", or custom IP
        public String backupDns;    // fallback IP when primary fails
        public boolean dohEnabled;
        public boolean blockAds;
        public boolean blockMalware;
        public boolean blockGithubDb;
        public boolean blockSocial;

        public DnsProfile(String id, String name, String desc, String primaryDns, String backupDns,
                          boolean doh, boolean ads, boolean mal, boolean gh, boolean social) {
            this.id = id;
            this.name = name;
            this.description = desc;
            this.primaryDns = primaryDns;
            this.backupDns = backupDns;
            this.dohEnabled = doh;
            this.blockAds = ads;
            this.blockMalware = mal;
            this.blockGithubDb = gh;
            this.blockSocial = social;
        }
    }

    public static final class WildcardRule {
        public final String pattern;   // e.g. "*.doubleclick.net" or "ads.example.com"
        public final boolean allow;    // true = ALLOWLIST, false = BLOCKLIST
        public final String note;
        public final boolean enabled;

        public WildcardRule(String pattern, boolean allow, String note, boolean enabled) {
            this.pattern = pattern;
            this.allow = allow;
            this.note = note == null ? "" : note;
            this.enabled = enabled;
        }
    }

    public static final class RuleEvalResult {
        public final boolean blocked;
        public final String decision; // "ALLOWED" or "BLOCKED"
        public final String reason;
        public final String matchedRule;
        public final boolean hasConflict;

        RuleEvalResult(boolean blocked, String reason, String matchedRule, boolean hasConflict) {
            this.blocked = blocked;
            this.decision = blocked ? "BLOCKED" : "ALLOWED";
            this.reason = reason;
            this.matchedRule = matchedRule == null ? "" : matchedRule;
            this.hasConflict = hasConflict;
        }
    }

    public static final class AuditEntry {
        public final String time;
        public final String source; // "Manual" or "Auto"
        public final String detail;

        public AuditEntry(String time, String source, String detail) {
            this.time = time;
            this.source = source;
            this.detail = detail;
        }
    }

    // In-memory state synced atomically to STATE_FILE
    private static volatile boolean loaded = false;
    private static volatile String activeProfileId = "normal";
    private static volatile String activeProfileReason = "Manual";
    private static volatile boolean emergencyKillSwitch = false;
    private static volatile boolean batterySaverMode = false;
    private static volatile boolean scheduleEnabled = false;
    private static volatile String scheduleProfileId = "school";
    private static volatile int scheduleStartHour = 8;
    private static volatile int scheduleEndHour = 15;
    private static volatile boolean wifiTriggerEnabled = false;
    private static volatile String wifiTriggerSsid = "";
    private static volatile String wifiTriggerProfileId = "privacy";
    private static volatile String wifiDefaultProfileId = "normal";

    private static final List<DnsProfile> profiles = new ArrayList<>();
    private static final List<WildcardRule> wildcardRules = new ArrayList<>();
    private static final Map<String, String> appPolicies = new LinkedHashMap<>();
    private static final Map<String, Long> tempAppAllows = new LinkedHashMap<>();    // pkg -> expiresAtMs
    private static final Map<String, Long> tempDomainAllows = new LinkedHashMap<>(); // domain -> expiresAtMs

    private static void initDefaultProfilesLocked() {
        profiles.clear();
        profiles.add(new DnsProfile("normal", "Normal", "Balanced ad & malware DNS protection",
                "system", "1.1.1.1", false, true, true, false, false));
        profiles.add(new DnsProfile("privacy", "Privacy", "Encrypted DoH + full tracker & GitHub DB",
                "1.1.1.1", "9.9.9.9", true, true, true, true, false));
        profiles.add(new DnsProfile("gaming", "Gaming", "Low-latency UDP DNS (1.1.1.1 -> 8.8.8.8)",
                "1.1.1.1", "8.8.8.8", false, false, true, false, false));
        profiles.add(new DnsProfile("school", "School", "Strict focus: blocks ads, trackers & social",
                "9.9.9.9", "1.1.1.1", true, true, true, true, true));
        profiles.add(new DnsProfile("offline", "Strict Offline", "Maximum restriction & local sinkhole",
                "1.1.1.1", "9.9.9.9", true, true, true, true, true));
    }

    public static void ensureLoaded(Context ctx) {
        if (loaded || ctx == null) return;
        reloadFromDisk(ctx);
    }

    public static void reloadFromDisk(Context ctx) {
        if (ctx == null) return;
        synchronized (LOCK) {
            initDefaultProfilesLocked();
            wildcardRules.clear();
            appPolicies.clear();
            tempAppAllows.clear();
            tempDomainAllows.clear();

            File f = new File(ctx.getApplicationContext().getFilesDir(), STATE_FILE);
            if (!f.exists() || f.length() == 0) {
                loaded = true;
                persistLocked(ctx);
                return;
            }
            try {
                String raw = readText(f);
                JSONObject root = new JSONObject(raw);
                activeProfileId = root.optString("active_profile", "normal");
                activeProfileReason = root.optString("active_reason", "Manual");
                emergencyKillSwitch = root.optBoolean("kill_switch", false);
                batterySaverMode = root.optBoolean("battery_saver", false);
                scheduleEnabled = root.optBoolean("schedule_enabled", false);
                scheduleProfileId = root.optString("schedule_profile", "school");
                scheduleStartHour = root.optInt("schedule_start_h", 8);
                scheduleEndHour = root.optInt("schedule_end_h", 15);
                wifiTriggerEnabled = root.optBoolean("wifi_trigger_enabled", false);
                wifiTriggerSsid = root.optString("wifi_trigger_ssid", "");
                wifiTriggerProfileId = root.optString("wifi_trigger_profile", "privacy");
                wifiDefaultProfileId = root.optString("wifi_default_profile", "normal");

                JSONArray pArr = root.optJSONArray("profiles");
                if (pArr != null && pArr.length() > 0) {
                    profiles.clear();
                    for (int i = 0; i < pArr.length(); i++) {
                        JSONObject o = pArr.optJSONObject(i);
                        if (o == null) continue;
                        profiles.add(new DnsProfile(
                                o.optString("id", "custom_" + i),
                                o.optString("name", "Profile"),
                                o.optString("desc", ""),
                                o.optString("primary_dns", "1.1.1.1"),
                                o.optString("backup_dns", "9.9.9.9"),
                                o.optBoolean("doh", false),
                                o.optBoolean("ads", true),
                                o.optBoolean("malware", true),
                                o.optBoolean("github_db", false),
                                o.optBoolean("social", false)
                        ));
                    }
                }

                JSONArray wArr = root.optJSONArray("wildcards");
                if (wArr != null) {
                    for (int i = 0; i < wArr.length(); i++) {
                        JSONObject o = wArr.optJSONObject(i);
                        if (o == null) continue;
                        String pat = o.optString("pattern", "").trim().toLowerCase(Locale.US);
                        if (!pat.isEmpty()) {
                            wildcardRules.add(new WildcardRule(
                                    pat, o.optBoolean("allow", false),
                                    o.optString("note", ""), o.optBoolean("enabled", true)));
                        }
                    }
                }

                JSONObject aObj = root.optJSONObject("app_policies");
                if (aObj != null) {
                    JSONArray keys = aObj.names();
                    if (keys != null) {
                        for (int i = 0; i < keys.length(); i++) {
                            String pkg = keys.optString(i, "");
                            String pol = aObj.optString(pkg, POLICY_ALLOW);
                            if (!pkg.isEmpty() && !POLICY_ALLOW.equals(pol)) {
                                appPolicies.put(pkg, pol);
                            }
                        }
                    }
                }

                long now = System.currentTimeMillis();
                JSONObject taObj = root.optJSONObject("temp_app_allows");
                if (taObj != null) {
                    JSONArray keys = taObj.names();
                    if (keys != null) {
                        for (int i = 0; i < keys.length(); i++) {
                            String pkg = keys.optString(i, "");
                            long exp = taObj.optLong(pkg, 0L);
                            if (!pkg.isEmpty() && exp > now) tempAppAllows.put(pkg, exp);
                        }
                    }
                }

                JSONObject tdObj = root.optJSONObject("temp_domain_allows");
                if (tdObj != null) {
                    JSONArray keys = tdObj.names();
                    if (keys != null) {
                        for (int i = 0; i < keys.length(); i++) {
                            String dom = keys.optString(i, "");
                            long exp = tdObj.optLong(dom, 0L);
                            if (!dom.isEmpty() && exp > now) tempDomainAllows.put(dom, exp);
                        }
                    }
                }
            } catch (Throwable ignored) {}
            loaded = true;
        }
    }

    private static void persistLocked(Context ctx) {
        if (ctx == null) return;
        try {
            String json = serializeStateLocked().toString(2);
            writeAtomic(new File(ctx.getApplicationContext().getFilesDir(), STATE_FILE), json);
        } catch (Throwable ignored) {}
    }

    private static JSONObject serializeStateLocked() throws Exception {
        JSONObject root = new JSONObject();
        root.put("schema_version", 3);
        root.put("active_profile", activeProfileId);
        root.put("active_reason", activeProfileReason);
        root.put("kill_switch", emergencyKillSwitch);
        root.put("battery_saver", batterySaverMode);
        root.put("schedule_enabled", scheduleEnabled);
        root.put("schedule_profile", scheduleProfileId);
        root.put("schedule_start_h", scheduleStartHour);
        root.put("schedule_end_h", scheduleEndHour);
        root.put("wifi_trigger_enabled", wifiTriggerEnabled);
        root.put("wifi_trigger_ssid", wifiTriggerSsid);
        root.put("wifi_trigger_profile", wifiTriggerProfileId);
        root.put("wifi_default_profile", wifiDefaultProfileId);

        JSONArray pArr = new JSONArray();
        for (DnsProfile p : profiles) {
            JSONObject o = new JSONObject();
            o.put("id", p.id);
            o.put("name", p.name);
            o.put("desc", p.description);
            o.put("primary_dns", p.primaryDns);
            o.put("backup_dns", p.backupDns);
            o.put("doh", p.dohEnabled);
            o.put("ads", p.blockAds);
            o.put("malware", p.blockMalware);
            o.put("github_db", p.blockGithubDb);
            o.put("social", p.blockSocial);
            pArr.put(o);
        }
        root.put("profiles", pArr);

        JSONArray wArr = new JSONArray();
        for (WildcardRule r : wildcardRules) {
            JSONObject o = new JSONObject();
            o.put("pattern", r.pattern);
            o.put("allow", r.allow);
            o.put("note", r.note);
            o.put("enabled", r.enabled);
            wArr.put(o);
        }
        root.put("wildcards", wArr);

        JSONObject aObj = new JSONObject();
        for (Map.Entry<String, String> e : appPolicies.entrySet()) {
            aObj.put(e.getKey(), e.getValue());
        }
        root.put("app_policies", aObj);

        long now = System.currentTimeMillis();
        JSONObject taObj = new JSONObject();
        for (Map.Entry<String, Long> e : tempAppAllows.entrySet()) {
            if (e.getValue() > now) taObj.put(e.getKey(), e.getValue());
        }
        root.put("temp_app_allows", taObj);

        JSONObject tdObj = new JSONObject();
        for (Map.Entry<String, Long> e : tempDomainAllows.entrySet()) {
            if (e.getValue() > now) tdObj.put(e.getKey(), e.getValue());
        }
        root.put("temp_domain_allows", tdObj);
        return root;
    }

    // ==================== PROFILES ====================

    public static List<DnsProfile> getProfiles(Context ctx) {
        ensureLoaded(ctx);
        synchronized (LOCK) {
            return new ArrayList<>(profiles);
        }
    }

    public static DnsProfile getActiveProfile(Context ctx) {
        ensureLoaded(ctx);
        synchronized (LOCK) {
            for (DnsProfile p : profiles) {
                if (p.id.equals(activeProfileId)) return p;
            }
            return profiles.isEmpty() ? new DnsProfile("normal", "Normal", "", "system", "1.1.1.1", false, true, true, false, false) : profiles.get(0);
        }
    }

    public static String getActiveProfileReason(Context ctx) {
        ensureLoaded(ctx);
        return activeProfileReason;
    }

    public static void activateProfile(Context ctx, String profileId, String reason) {
        if (ctx == null || profileId == null) return;
        ensureLoaded(ctx);
        DnsProfile target = null;
        synchronized (LOCK) {
            for (DnsProfile p : profiles) {
                if (p.id.equals(profileId)) {
                    target = p;
                    break;
                }
            }
            if (target == null) return;
            activeProfileId = target.id;
            activeProfileReason = (reason == null || reason.isEmpty()) ? "Manual" : reason;
            persistLocked(ctx);
        }
        // Apply profile flags directly to BlockStore so :vpn & UI stay unified
        BlockStore.setHideIpEnabled(ctx, target.dohEnabled);
        BlockStore.setAdsPresetEnabled(ctx, target.blockAds);
        BlockStore.setMalwarePresetEnabled(ctx, target.blockMalware);
        BlockStore.setBlockGithubInVpn(ctx, target.blockGithubDb);
        recordAudit(ctx, activeProfileReason, "Profile -> " + target.name + " (DNS " + target.primaryDns + " / fallback " + target.backupDns + ")");
    }

    // ==================== WILDCARD & RULE EVALUATION ====================

    public static List<WildcardRule> getWildcardRules(Context ctx) {
        ensureLoaded(ctx);
        synchronized (LOCK) {
            return new ArrayList<>(wildcardRules);
        }
    }

    public static boolean addWildcardRule(Context ctx, String rawPattern, boolean allow, String note) {
        if (ctx == null || rawPattern == null) return false;
        String pat = normalizeWildcardPattern(rawPattern);
        if (pat.isEmpty()) return false;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            for (int i = 0; i < wildcardRules.size(); i++) {
                if (wildcardRules.get(i).pattern.equals(pat)) {
                    wildcardRules.set(i, new WildcardRule(pat, allow, note, true));
                    persistLocked(ctx);
                    recordAudit(ctx, "Manual", (allow ? "Allow rule updated: " : "Block rule updated: ") + pat);
                    return true;
                }
            }
            wildcardRules.add(0, new WildcardRule(pat, allow, note, true));
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", (allow ? "Added Allow rule: " : "Added Block rule: ") + pat);
        return true;
    }

    public static void toggleWildcardRule(Context ctx, String pattern) {
        if (ctx == null || pattern == null) return;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            for (int i = 0; i < wildcardRules.size(); i++) {
                WildcardRule r = wildcardRules.get(i);
                if (r.pattern.equals(pattern)) {
                    wildcardRules.set(i, new WildcardRule(r.pattern, r.allow, r.note, !r.enabled));
                    persistLocked(ctx);
                    recordAudit(ctx, "Manual", (!r.enabled ? "Enabled rule: " : "Paused rule: ") + r.pattern);
                    return;
                }
            }
        }
    }

    public static void removeWildcardRule(Context ctx, String pattern) {
        if (ctx == null || pattern == null) return;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            for (int i = 0; i < wildcardRules.size(); i++) {
                if (wildcardRules.get(i).pattern.equals(pattern)) {
                    wildcardRules.remove(i);
                    persistLocked(ctx);
                    recordAudit(ctx, "Manual", "Removed rule: " + pattern);
                    return;
                }
            }
        }
    }

    public static String normalizeWildcardPattern(String raw) {
        if (raw == null) return "";
        String s = raw.trim().toLowerCase(Locale.US);
        s = s.replaceFirst("^https?://", "");
        int slash = s.indexOf('/');
        if (slash >= 0) s = s.substring(0, slash);
        if (s.contains(" ") || s.length() < 3) return "";
        if (!s.contains(".") && !s.contains("*")) return "";
        return s;
    }

    public static boolean wildcardMatches(String pattern, String domain) {
        if (pattern == null || domain == null || pattern.isEmpty() || domain.isEmpty()) return false;
        if (pattern.startsWith("*.") && !pattern.substring(2).contains("*")) {
            String base = pattern.substring(2);
            return domain.equals(base) || domain.endsWith("." + base);
        }
        if (!pattern.contains("*")) {
            return domain.equals(pattern) || domain.endsWith("." + pattern);
        }
        // Simple linear glob matcher (* matches 0+ chars)
        int p = 0, d = 0, starIdx = -1, matchIdx = 0;
        while (d < domain.length()) {
            if (p < pattern.length() && pattern.charAt(p) == domain.charAt(d)) {
                p++;
                d++;
            } else if (p < pattern.length() && pattern.charAt(p) == '*') {
                starIdx = p;
                matchIdx = d;
                p++;
            } else if (starIdx != -1) {
                p = starIdx + 1;
                matchIdx++;
                d = matchIdx;
            } else {
                return false;
            }
        }
        while (p < pattern.length() && pattern.charAt(p) == '*') p++;
        return p == pattern.length();
    }

    /**
     * Evaluates a domain against all active rules with deterministic precedence:
     * 1. Emergency Kill Switch -> BLOCKED
     * 2. Temporary Domain Allow -> ALLOWED
     * 3. Explicit Wildcard/Custom Allow -> ALLOWED (overrides blocklists)
     * 4. Explicit Wildcard/Custom Block -> BLOCKED
     * 5. Active Profile Social Block (e.g. School/Offline) -> BLOCKED
     * 6. BlockStore custom/preset/GitHub ThreatFeed -> BLOCKED
     */
    public static RuleEvalResult evaluateDomain(Context ctx, String rawDomain) {
        ensureLoaded(ctx);
        String q = BlockStore.normalizeDomain(rawDomain);
        if (q.isEmpty()) return new RuleEvalResult(false, "Invalid domain", "", false);

        if (emergencyKillSwitch) {
            return new RuleEvalResult(true, "Emergency Kill Switch", "KILL_SWITCH", false);
        }

        long now = System.currentTimeMillis();
        boolean matchedAllow = false;
        String allowRuleStr = "";
        boolean matchedBlock = false;
        String blockRuleStr = "";

        synchronized (LOCK) {
            Long tempExp = tempDomainAllows.get(q);
            if (tempExp != null && tempExp > now) {
                return new RuleEvalResult(false, "Temporary Allow active", q, false);
            }
            for (WildcardRule r : wildcardRules) {
                if (!r.enabled) continue;
                if (wildcardMatches(r.pattern, q)) {
                    if (r.allow && !matchedAllow) {
                        matchedAllow = true;
                        allowRuleStr = r.pattern;
                    } else if (!r.allow && !matchedBlock) {
                        matchedBlock = true;
                        blockRuleStr = r.pattern;
                    }
                }
            }
        }

        if (matchedAllow) {
            return new RuleEvalResult(false, "Allowlist rule (precedence over block)", allowRuleStr, matchedBlock);
        }
        if (matchedBlock) {
            return new RuleEvalResult(true, "Custom wildcard block", blockRuleStr, false);
        }

        DnsProfile active = getActiveProfile(ctx);
        if (active != null && active.blockSocial) {
            DomainIntelEngine.IntelResult intel = DomainIntelEngine.classify(ctx, q);
            if ("Social Media".equals(intel.category)) {
                return new RuleEvalResult(true, active.name + " profile (Social)", active.name, false);
            }
        }

        if (ctx != null && BlockStore.isDomainBlocked(ctx, q)) {
            return new RuleEvalResult(true, "Active blocklist / threat DB", "Blocklist", false);
        }
        return new RuleEvalResult(false, "Allowed", "", false);
    }

    public static void grantTempDomainAllow(Context ctx, String domain, int minutes) {
        if (ctx == null) return;
        String d = BlockStore.normalizeDomain(domain);
        if (d.isEmpty()) return;
        ensureLoaded(ctx);
        long exp = System.currentTimeMillis() + (minutes * 60_000L);
        synchronized (LOCK) {
            tempDomainAllows.put(d, exp);
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", "Temp Allow " + minutes + "m: " + d);
    }

    // ==================== PER-APP FIREWALL & TEMP PERMISSIONS ====================

    public static String getAppPolicy(Context ctx, String pkg) {
        ensureLoaded(ctx);
        if (pkg == null) return POLICY_ALLOW;
        synchronized (LOCK) {
            String p = appPolicies.get(pkg);
            return p == null ? POLICY_ALLOW : p;
        }
    }

    public static void setAppPolicy(Context ctx, String pkg, String policy) {
        if (ctx == null || pkg == null || pkg.isEmpty()) return;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            if (POLICY_ALLOW.equals(policy)) {
                appPolicies.remove(pkg);
            } else {
                appPolicies.put(pkg, policy);
            }
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", "App " + pkg + " -> " + policy);
    }

    public static void grantTempAppAllow(Context ctx, String pkg, int minutes) {
        if (ctx == null || pkg == null || pkg.isEmpty()) return;
        ensureLoaded(ctx);
        long exp = System.currentTimeMillis() + (minutes * 60_000L);
        synchronized (LOCK) {
            tempAppAllows.put(pkg, exp);
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", "Temp Allow " + minutes + "m for app: " + pkg);
    }

    public static long getTempAppRemainingMs(Context ctx, String pkg) {
        ensureLoaded(ctx);
        synchronized (LOCK) {
            Long exp = tempAppAllows.get(pkg);
            if (exp == null) return 0L;
            long rem = exp - System.currentTimeMillis();
            if (rem <= 0L) {
                tempAppAllows.remove(pkg);
                return 0L;
            }
            return rem;
        }
    }

    public static int getRestrictedAppCount(Context ctx) {
        ensureLoaded(ctx);
        synchronized (LOCK) {
            return appPolicies.size();
        }
    }

    /**
     * Computes packages that should be routed into the local sinkhole / blocked for the current network type.
     */
    public static Set<String> getCurrentlyBlockedPackages(Context ctx, boolean onWifi, boolean onCellular) {
        ensureLoaded(ctx);
        long now = System.currentTimeMillis();
        Set<String> out = new LinkedHashSet<>();
        synchronized (LOCK) {
            for (Map.Entry<String, String> e : appPolicies.entrySet()) {
                String pkg = e.getKey();
                String pol = e.getValue();
                Long tempExp = tempAppAllows.get(pkg);
                if (tempExp != null && tempExp > now) continue;
                if (POLICY_BLOCK_ALL.equals(pol)) {
                    out.add(pkg);
                } else if (POLICY_WIFI_ONLY.equals(pol) && onCellular && !onWifi) {
                    out.add(pkg);
                } else if (POLICY_MOBILE_ONLY.equals(pol) && onWifi && !onCellular) {
                    out.add(pkg);
                } else if (POLICY_BG_RESTRICTED.equals(pol)) {
                    out.add(pkg);
                }
            }
        }
        return out;
    }

    // ==================== KILL SWITCH & AUTOMATION ====================

    public static boolean isEmergencyKillSwitch(Context ctx) {
        ensureLoaded(ctx);
        return emergencyKillSwitch;
    }

    public static void setEmergencyKillSwitch(Context ctx, boolean active) {
        if (ctx == null) return;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            emergencyKillSwitch = active;
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", active ? "Emergency Kill Switch ACTIVATED" : "Emergency Kill Switch released");
    }

    public static boolean isBatterySaverMode(Context ctx) {
        ensureLoaded(ctx);
        return batterySaverMode;
    }

    public static void setBatterySaverMode(Context ctx, boolean enabled) {
        if (ctx == null) return;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            batterySaverMode = enabled;
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", enabled ? "Battery Saver mode enabled" : "Battery Saver mode disabled");
    }

    public static boolean isScheduleEnabled(Context ctx) { ensureLoaded(ctx); return scheduleEnabled; }
    public static String getScheduleProfileId(Context ctx) { ensureLoaded(ctx); return scheduleProfileId; }
    public static int getScheduleStartHour(Context ctx) { ensureLoaded(ctx); return scheduleStartHour; }
    public static int getScheduleEndHour(Context ctx) { ensureLoaded(ctx); return scheduleEndHour; }

    public static void setScheduleConfig(Context ctx, boolean enabled, String profileId, int startH, int endH) {
        if (ctx == null) return;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            scheduleEnabled = enabled;
            if (profileId != null && !profileId.isEmpty()) scheduleProfileId = profileId;
            scheduleStartHour = Math.max(0, Math.min(23, startH));
            scheduleEndHour = Math.max(0, Math.min(23, endH));
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", enabled
                ? ("Schedule ON: " + scheduleProfileId + " (" + scheduleStartHour + ":00-" + scheduleEndHour + ":00)")
                : "Schedule disabled");
    }

    public static boolean isWifiTriggerEnabled(Context ctx) { ensureLoaded(ctx); return wifiTriggerEnabled; }
    public static String getWifiTriggerSsid(Context ctx) { ensureLoaded(ctx); return wifiTriggerSsid; }
    public static String getWifiTriggerProfileId(Context ctx) { ensureLoaded(ctx); return wifiTriggerProfileId; }

    public static void setWifiTriggerConfig(Context ctx, boolean enabled, String ssid, String profileId) {
        if (ctx == null) return;
        ensureLoaded(ctx);
        synchronized (LOCK) {
            wifiTriggerEnabled = enabled;
            wifiTriggerSsid = ssid == null ? "" : ssid.trim();
            if (profileId != null && !profileId.isEmpty()) wifiTriggerProfileId = profileId;
            persistLocked(ctx);
        }
        recordAudit(ctx, "Manual", enabled
                ? ("Wi-Fi Trigger ON: '" + wifiTriggerSsid + "' -> " + wifiTriggerProfileId)
                : "Wi-Fi Trigger disabled");
    }

    /**
     * Evaluates the configured Wi-Fi SSID trigger and switches the active DNS profile if matched (fixes SEN-003).
     */
    public static boolean applyWifiTriggerIfMatched(Context ctx, String currentSsid) {
        if (ctx == null || currentSsid == null) return false;
        ensureLoaded(ctx);
        if (!wifiTriggerEnabled) return false;
        String target;
        String profId;
        String currentProf;
        synchronized (LOCK) {
            target = wifiTriggerSsid == null ? "" : wifiTriggerSsid.trim();
            profId = wifiTriggerProfileId;
            currentProf = activeProfileId;
        }
        if (target.isEmpty() || profId == null || profId.isEmpty()) return false;
        String cleanSsid = currentSsid.trim();
        if (cleanSsid.length() >= 2 && cleanSsid.startsWith("\"") && cleanSsid.endsWith("\"")) {
            cleanSsid = cleanSsid.substring(1, cleanSsid.length() - 1);
        }
        if (cleanSsid.equalsIgnoreCase(target) && !profId.equals(currentProf)) {
            activateProfile(ctx, profId, "Wi-Fi (" + cleanSsid + ")");
            return true;
        }
        return false;
    }

    /**
     * Evaluates time schedule and switches profile automatically if inside scheduled window.
     */
    public static boolean applyScheduleIfDue(Context ctx) {
        if (ctx == null) return false;
        ensureLoaded(ctx);
        if (!scheduleEnabled) return false;
        int hour = Calendar.getInstance().get(Calendar.HOUR_OF_DAY);
        boolean inWindow = (scheduleStartHour <= scheduleEndHour)
                ? (hour >= scheduleStartHour && hour < scheduleEndHour)
                : (hour >= scheduleStartHour || hour < scheduleEndHour);
        if (inWindow && !scheduleProfileId.equals(activeProfileId)) {
            activateProfile(ctx, scheduleProfileId, "Schedule (" + scheduleStartHour + ":00-" + scheduleEndHour + ":00)");
            return true;
        }
        return false;
    }

    // ==================== RULE HISTORY & AUDIT LOG ====================

    public static void recordAudit(Context ctx, String source, String detail) {
        if (ctx == null || detail == null) return;
        synchronized (LOCK) {
            try {
                File f = new File(ctx.getApplicationContext().getFilesDir(), HISTORY_FILE);
                JSONArray arr = f.exists() ? new JSONArray(readText(f)) : new JSONArray();
                JSONObject entry = new JSONObject();
                entry.put("t", new SimpleDateFormat("MM-dd HH:mm", Locale.US).format(new Date()));
                entry.put("s", source == null ? "Manual" : source);
                entry.put("d", detail);

                JSONArray next = new JSONArray();
                next.put(entry);
                for (int i = 0; i < Math.min(59, arr.length()); i++) {
                    next.put(arr.get(i));
                }
                writeAtomic(f, next.toString());
            } catch (Throwable ignored) {}
        }
    }

    public static List<AuditEntry> getAuditHistory(Context ctx) {
        List<AuditEntry> out = new ArrayList<>();
        if (ctx == null) return out;
        synchronized (LOCK) {
            try {
                File f = new File(ctx.getApplicationContext().getFilesDir(), HISTORY_FILE);
                if (!f.exists()) return out;
                JSONArray arr = new JSONArray(readText(f));
                for (int i = 0; i < arr.length(); i++) {
                    JSONObject o = arr.optJSONObject(i);
                    if (o != null) {
                        out.add(new AuditEntry(o.optString("t", ""), o.optString("s", ""), o.optString("d", "")));
                    }
                }
            } catch (Throwable ignored) {}
        }
        return out;
    }

    public static void clearAuditHistory(Context ctx) {
        if (ctx == null) return;
        synchronized (LOCK) {
            File f = new File(ctx.getApplicationContext().getFilesDir(), HISTORY_FILE);
            if (f.exists()) try { f.delete(); } catch (Throwable ignored) {}
        }
    }

    // ==================== BACKUP & RESTORE (READABLE JSON) ====================

    public static String exportBackupJson(Context ctx) {
        ensureLoaded(ctx);
        synchronized (LOCK) {
            try {
                JSONObject root = serializeStateLocked();
                JSONArray customDom = new JSONArray();
                for (String d : BlockStore.getCustomDomains(ctx)) customDom.put(d);
                root.put("custom_blocked_domains", customDom);
                return root.toString(2);
            } catch (Throwable e) {
                return "{}";
            }
        }
    }

    public static String importBackupJson(Context ctx, String rawJson) {
        if (ctx == null || rawJson == null || rawJson.trim().isEmpty()) {
            return "Backup JSON is empty.";
        }
        try {
            JSONObject root = new JSONObject(rawJson.trim());
            int ver = root.optInt("schema_version", 0);
            if (ver <= 0 || !root.has("profiles")) {
                return "Invalid Sentinel backup format (missing schema_version or profiles).";
            }
            synchronized (LOCK) {
                writeAtomic(new File(ctx.getApplicationContext().getFilesDir(), STATE_FILE), root.toString(2));
                loaded = false;
            }
            reloadFromDisk(ctx);
            JSONArray customDom = root.optJSONArray("custom_blocked_domains");
            if (customDom != null) {
                for (int i = 0; i < customDom.length(); i++) {
                    String d = customDom.optString(i, "");
                    if (!d.isEmpty()) BlockStore.addDomain(ctx, d);
                }
            }
            recordAudit(ctx, "Manual", "Restored configuration from JSON backup");
            return "OK";
        } catch (Throwable e) {
            return "Failed to parse JSON: " + e.getMessage();
        }
    }

    private static String readText(File f) {
        StringBuilder sb = new StringBuilder();
        try (BufferedReader br = new BufferedReader(new InputStreamReader(new FileInputStream(f), StandardCharsets.UTF_8))) {
            String line;
            while ((line = br.readLine()) != null) sb.append(line).append('\n');
        } catch (Throwable ignored) {}
        return sb.toString();
    }

    private static void writeAtomic(File target, String content) {
        File tmp = new File(target.getParentFile(), target.getName() + ".tmp." + Process.myPid());
        try (FileOutputStream fos = new FileOutputStream(tmp)) {
            fos.write(content.getBytes(StandardCharsets.UTF_8));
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
}
