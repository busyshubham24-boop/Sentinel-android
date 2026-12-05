package sentinel.org;

import android.content.Context;
import java.util.Locale;

/**
 * Offline Local Domain Intelligence, Categorization, Reputation & False-Positive Protection.
 * All classifications run 100% on-device with zero external API calls.
 */
public final class DomainIntelEngine {

    public static final class IntelResult {
        public final String domain;
        public final String category;
        public final String reputation; // "Safe", "Tracker", "Ad Network", "Suspicious", "Malicious", "System Critical", "Neutral"
        public final String explanation;
        public final boolean falsePositiveRisk;
        public final String falsePositiveWarning;

        IntelResult(String domain, String category, String reputation, String explanation,
                    boolean falsePositiveRisk, String falsePositiveWarning) {
            this.domain = domain;
            this.category = category;
            this.reputation = reputation;
            this.explanation = explanation;
            this.falsePositiveRisk = falsePositiveRisk;
            this.falsePositiveWarning = falsePositiveWarning;
        }
    }

    private static final String[] AD_DOMAINS = {
            "doubleclick.net", "googlesyndication.com", "googleadservices.com", "adservice.google.com",
            "ads.facebook.com", "adnxs.com", "taboola.com", "outbrain.com", "pubmatic.com",
            "rubiconproject.com", "criteo.com", "openx.net", "adsrvr.org", "applovin.com",
            "unityads.unity3d.com", "vungle.com", "ironsrc.com", "mopub.com", "amazon-adsystem.com"
    };

    private static final String[] TRACKER_DOMAINS = {
            "scorecardresearch.com", "analytics.tiktok.com", "graph.facebook.com", "pixel.facebook.com",
            "app-measurement.com", "firebase-settings.crashlytics.com", "mixpanel.com", "amplitude.com",
            "segment.io", "appsflyer.com", "adjust.com", "branch.io", "kochava.com", "hotjar.com",
            "clarity.ms", "telemetry.mozilla.org", "metrics.icloud.com", "data.mistat.xiaomi.com",
            "adlog.vivo.com.cn", "stsdk.vivo.com.cn"
    };

    private static final String[] SOCIAL_DOMAINS = {
            "instagram.com", "facebook.com", "tiktok.com", "snapchat.com", "twitter.com", "x.com", "reddit.com"
    };

    private static final String[] GAMING_DOMAINS = {
            "steampowered.com", "epicgames.com", "riotgames.com", "battle.net", "xboxlive.com",
            "playstation.net", "roblox.com", "supercell.com", "garena.com"
    };

    private static final String[] CRITICAL_DOMAINS = {
            "googleapis.com", "gstatic.com", "android.com", "google.com", "accounts.google.com",
            "play.google.com", "cloudflare.com", "cloudflare-dns.com", "dns.google",
            "whatsapp.net", "whatsapp.com", "apple.com", "icloud.com", "microsoft.com",
            "live.com", "github.com", "githubusercontent.com", "ntp.org", "pool.ntp.org"
    };

    public static IntelResult classify(Context ctx, String rawDomain) {
        String d = BlockStore.normalizeDomain(rawDomain);
        if (d.isEmpty()) {
            return new IntelResult(rawDomain == null ? "" : rawDomain,
                    "Invalid", "Neutral", "Not a valid domain name.", false, "");
        }

        String fpWarn = getFalsePositiveWarning(d);
        boolean fpRisk = !fpWarn.isEmpty();

        if (ctx != null && ThreatFeedManager.isMalwareDomain(ctx, d)) {
            return new IntelResult(d, "Malware / Phishing", "Malicious",
                    "Matched local URLhaus / Phishing.Database threat feed. Guidance only — verify if unexpected.",
                    fpRisk, fpWarn);
        }
        for (String testMal : BlockStore.MALWARE_TEST_PRESET) {
            if (matchesSuffix(d, testMal)) {
                return new IntelResult(d, "Malware Test", "Malicious",
                        "Matched built-in malware/phishing verification dataset.",
                        fpRisk, fpWarn);
            }
        }
        for (String ad : AD_DOMAINS) {
            if (matchesSuffix(d, ad)) {
                return new IntelResult(d, "Advertising", "Ad Network",
                        "Matched built-in advertising network dataset (" + ad + ").",
                        fpRisk, fpWarn);
            }
        }
        for (String tr : TRACKER_DOMAINS) {
            if (matchesSuffix(d, tr)) {
                return new IntelResult(d, "Tracking & Telemetry", "Tracker",
                        "Matched built-in analytics/telemetry dataset (" + tr + ").",
                        fpRisk, fpWarn);
            }
        }
        if (ctx != null && ThreatFeedManager.isThreatDomain(ctx, d)) {
            return new IntelResult(d, "Ad / Tracker Feed", "Tracker",
                    "Matched unified GitHub hosts blocklist. Guidance only — allowlist if an app depends on it.",
                    fpRisk, fpWarn);
        }
        if (d.contains("adserver") || d.contains("ads.") || d.startsWith("ad.") || d.contains("doubleclick")) {
            return new IntelResult(d, "Advertising (Heuristic)", "Ad Network",
                    "Domain label matches common ad-serving naming patterns.",
                    fpRisk, fpWarn);
        }
        if (d.contains("telemetry") || d.contains("analytics") || d.contains("tracker") || d.contains("metrics") || d.contains("beacon")) {
            return new IntelResult(d, "Telemetry (Heuristic)", "Tracker",
                    "Domain label indicates analytics or telemetry collection.",
                    fpRisk, fpWarn);
        }
        for (String soc : SOCIAL_DOMAINS) {
            if (matchesSuffix(d, soc)) {
                return new IntelResult(d, "Social Media", "Neutral",
                        "Recognized social media platform (" + soc + ").",
                        fpRisk, fpWarn);
            }
        }
        for (String gm : GAMING_DOMAINS) {
            if (matchesSuffix(d, gm)) {
                return new IntelResult(d, "Gaming", "Safe",
                        "Recognized gaming service (" + gm + ").",
                        fpRisk, fpWarn);
            }
        }
        if (fpRisk) {
            return new IntelResult(d, "Core Infrastructure", "System Critical",
                    "Essential platform, connectivity, or authentication service.",
                    true, fpWarn);
        }
        return new IntelResult(d, "General Web", "Neutral",
                "No local ad, tracker, or malware signals found. Reputation is guidance, not a safety guarantee.",
                false, "");
    }

    public static String getFalsePositiveWarning(String normalizedDomain) {
        if (normalizedDomain == null || normalizedDomain.isEmpty()) return "";
        String d = normalizedDomain.toLowerCase(Locale.US);
        if (d.equals("*") || d.equals("*.*") || d.startsWith("*.com") || d.startsWith("*.net") || d.startsWith("*.org")) {
            return "Overly broad wildcard! This pattern would block a massive portion of the internet.";
        }
        for (String crit : CRITICAL_DOMAINS) {
            if (d.equals(crit) || d.equals("*." + crit)) {
                return "Core service domain (" + crit + "). Blocking it may break Android sign-in, push notifications, or app updates.";
            }
        }
        if (d.contains("auth.") || d.contains("login.") || d.contains("oauth") || d.contains("captcha")) {
            return "Looks like an authentication or login endpoint. Blocking it may prevent signing into apps.";
        }
        return "";
    }

    public static String shortCategoryTag(Context ctx, String domain) {
        IntelResult r = classify(ctx, domain);
        if ("Malware / Phishing".equals(r.category) || "Malware Test".equals(r.category)) return "MALWARE";
        if (r.category.startsWith("Advertising")) return "AD";
        if (r.category.startsWith("Tracking") || r.category.startsWith("Telemetry") || r.category.startsWith("Ad / Tracker")) return "TRACKER";
        if ("Social Media".equals(r.category)) return "SOCIAL";
        if ("Core Infrastructure".equals(r.category)) return "CORE";
        return "DNS";
    }

    private static boolean matchesSuffix(String host, String suffix) {
        return host.equals(suffix) || host.endsWith("." + suffix);
    }
}
