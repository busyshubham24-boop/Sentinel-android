package sentinel.org;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.net.URLEncoder;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLSession;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * One-tap defensive full security scan engine.
 * Performs TLS/certificate inspection, OWASP security header checks, DNS & port exposure checks,
 * URL phishing heuristics, and public threat-feed reputation lookup (URLhaus).
 */
public final class SecurityScanEngine {

    public enum Severity { PASS, INFO, WARN, HIGH }

    public static final class Finding {
        public final Severity severity;
        public final String category;
        public final String title;
        public final String detail;
        public final String tip;

        public Finding(Severity severity, String category, String title, String detail, String tip) {
            this.severity = severity;
            this.category = category;
            this.title = title;
            this.detail = detail;
            this.tip = tip;
        }
    }

    public static final class ScanResult {
        public final String targetHost;
        public final String targetUrl;
        public final int score;
        public final String grade;
        public final String summary;
        public final List<Finding> findings;
        public final long durationMs;

        public ScanResult(String targetHost, String targetUrl, int score, String grade,
                          String summary, List<Finding> findings, long durationMs) {
            this.targetHost = targetHost;
            this.targetUrl = targetUrl;
            this.score = score;
            this.grade = grade;
            this.summary = summary;
            this.findings = findings;
            this.durationMs = durationMs;
        }

        public String toShareableReport() {
            StringBuilder sb = new StringBuilder();
            sb.append("Sentinel Security Scan Report\n");
            sb.append("Target: ").append(targetUrl).append("\n");
            sb.append("Score: ").append(score).append("/100 (").append(grade).append(")\n");
            sb.append("Summary: ").append(summary).append("\n\n");
            for (Finding f : findings) {
                sb.append("[").append(f.severity.name()).append("] ")
                  .append(f.category).append(" - ").append(f.title).append("\n");
                sb.append("  ").append(f.detail).append("\n");
                if (f.tip != null && !f.tip.isEmpty()) {
                    sb.append("  Fix: ").append(f.tip).append("\n");
                }
            }
            return sb.toString();
        }
    }

    public interface ProgressCallback {
        void onStep(int percent, String statusText);
    }

    public static String extractHost(String raw) {
        if (raw == null) return "";
        String s = raw.trim();
        if (s.isEmpty()) return "";
        if (!s.contains("://")) s = "https://" + s;
        try {
            URL u = new URL(s);
            String host = u.getHost();
            return host == null ? "" : host.toLowerCase(Locale.US);
        } catch (Exception e) {
            String clean = raw.trim().toLowerCase(Locale.US);
            clean = clean.replaceFirst("^https?://", "");
            int slash = clean.indexOf('/');
            if (slash >= 0) clean = clean.substring(0, slash);
            int colon = clean.indexOf(':');
            if (colon >= 0) clean = clean.substring(0, colon);
            return clean;
        }
    }

    public static String normalizeUrl(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty()) return "";
        if (!s.startsWith("http://") && !s.startsWith("https://")) {
            s = "https://" + s;
        }
        return s;
    }

    public static ScanResult runFullScan(String rawInput, ProgressCallback cb) {
        long start = System.currentTimeMillis();
        String urlStr = normalizeUrl(rawInput);
        String host = extractHost(urlStr);
        List<Finding> findings = new ArrayList<>();
        int score = 100;

        if (host.isEmpty()) {
            findings.add(new Finding(Severity.HIGH, "Input", "Invalid target URL or domain",
                    "Please enter a valid domain name like example.com or https://example.com.", ""));
            return new ScanResult("", rawInput, 0, "INVALID", "Could not parse target.", findings, 0);
        }

        // 1. URL & Phishing Heuristics
        notifyStep(cb, 12, "Checking URL structure & phishing patterns...");
        score -= checkUrlHeuristics(urlStr, host, findings);

        // 2. DNS Resolution
        notifyStep(cb, 26, "Resolving DNS records for " + host + "...");
        List<String> resolvedIps = new ArrayList<>();
        try {
            InetAddress[] addrs = InetAddress.getAllByName(host);
            for (InetAddress a : addrs) {
                resolvedIps.add(a.getHostAddress());
            }
            findings.add(new Finding(Severity.PASS, "DNS", "Domain resolves cleanly",
                    "Resolved " + resolvedIps.size() + " IP address(es): " + join(resolvedIps, ", "),
                    ""));
        } catch (Exception e) {
            score -= 20;
            findings.add(new Finding(Severity.HIGH, "DNS", "DNS resolution failed",
                    "Could not resolve " + host + " (" + safeMsg(e) + ").",
                    "Check spelling or verify the domain is online."));
        }

        // 3. TLS & Certificate Inspection
        notifyStep(cb, 45, "Inspecting SSL/TLS encryption & certificate...");
        score -= checkTls(host, findings);

        // 4. HTTPS Redirect & OWASP Security Headers
        notifyStep(cb, 65, "Auditing OWASP security headers & HTTPS enforcement...");
        score -= checkHttpAndHeaders(host, urlStr, findings);

        // 5. Common Port Exposure Check
        notifyStep(cb, 82, "Checking common network port exposure...");
        if (!resolvedIps.isEmpty()) {
            score -= checkCommonPorts(host, findings);
        }

        // 6. Public Threat Intelligence Lookup (URLhaus)
        notifyStep(cb, 94, "Checking public malware & threat intelligence feeds...");
        score -= checkUrlhausReputation(host, findings);

        score = Math.max(0, Math.min(100, score));
        String grade;
        String summary;
        if (score >= 85) {
            grade = "STRONG";
            summary = "Good overall security posture with strong transport and header hygiene.";
        } else if (score >= 65) {
            grade = "MODERATE";
            summary = "Generally safe, but missing a few recommended hardening headers or settings.";
        } else if (score >= 40) {
            grade = "CAUTION";
            summary = "Multiple security gaps detected. Review warnings before entering sensitive data.";
        } else {
            grade = "HIGH RISK";
            summary = "Significant security issues or threat indicators detected for this target.";
        }

        notifyStep(cb, 100, "Scan complete.");
        return new ScanResult(host, urlStr, score, grade, summary, findings, System.currentTimeMillis() - start);
    }

    private static int checkUrlHeuristics(String urlStr, String host, List<Finding> out) {
        int penalty = 0;
        if (host.startsWith("xn--") || host.contains(".xn--")) {
            penalty += 15;
            out.add(new Finding(Severity.WARN, "Phishing", "Punycode / IDN domain detected",
                    "This domain uses internationalized punycode encoding, which can be used in lookalike attacks.",
                    "Double-check the exact domain spelling before signing in."));
        }
        if (host.matches("^\\d{1,3}(\\.\\d{1,3}){3}$")) {
            penalty += 15;
            out.add(new Finding(Severity.WARN, "Phishing", "Direct IP address used instead of domain",
                    "Legitimate public websites rarely serve pages directly from raw IPv4 addresses.",
                    "Verify the owner of this IP before trusting downloads or login prompts."));
        }
        String[] parts = host.split("\\.");
        if (parts.length >= 5) {
            penalty += 8;
            out.add(new Finding(Severity.WARN, "Phishing", "Deep subdomain nesting (" + parts.length + " labels)",
                    "Excessive subdomains are sometimes used to disguise the real root domain.",
                    "Confirm the rightmost two domain labels belong to the organization you expect."));
        }
        boolean hasUserInfoAt = false;
        try {
            java.net.URI parsed = new java.net.URI(urlStr);
            hasUserInfoAt = parsed.getRawUserInfo() != null && !parsed.getRawUserInfo().isEmpty();
        } catch (Throwable ignored) {
            int schemeIdx = urlStr.indexOf("://");
            int authStart = schemeIdx >= 0 ? schemeIdx + 3 : 0;
            int pathStart = urlStr.indexOf('/', authStart);
            int queryStart = urlStr.indexOf('?', authStart);
            int authEnd = urlStr.length();
            if (pathStart >= 0 && pathStart < authEnd) authEnd = pathStart;
            if (queryStart >= 0 && queryStart < authEnd) authEnd = queryStart;
            hasUserInfoAt = urlStr.substring(authStart, authEnd).contains("@");
        }
        if (hasUserInfoAt) {
            penalty += 20;
            out.add(new Finding(Severity.HIGH, "Phishing", "URL contains '@' credential/spoofing syntax",
                    "Browsers ignore text before '@' in URLs, a classic technique for hiding the real destination.",
                    "Do not open or trust links containing '@' before the host."));
        }
        if (penalty == 0) {
            out.add(new Finding(Severity.PASS, "URL Hygiene", "No suspicious URL obfuscation patterns",
                    "Domain structure looks clean with no punycode, raw-IP, or '@' redirect tricks.", ""));
        }
        return penalty;
    }

    private static int checkTls(String host, List<Finding> out) {
        int penalty = 0;
        SSLSocket socket = null;
        try {
            SSLSocketFactory factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
            socket = (SSLSocket) factory.createSocket();
            socket.connect(new InetSocketAddress(host, 443), 5000);
            socket.setSoTimeout(5000);
            javax.net.ssl.SSLParameters sslParams = socket.getSSLParameters();
            sslParams.setEndpointIdentificationAlgorithm("HTTPS");
            socket.setSSLParameters(sslParams);
            socket.startHandshake();

            SSLSession session = socket.getSession();
            String proto = session.getProtocol();
            String cipher = session.getCipherSuite();
            if ("TLSv1.3".equalsIgnoreCase(proto) || "TLSv1.2".equalsIgnoreCase(proto)) {
                out.add(new Finding(Severity.PASS, "TLS", "Modern encryption active (" + proto + ")",
                        "Negotiated " + proto + " with cipher " + cipher + ".", ""));
            } else {
                penalty += 18;
                out.add(new Finding(Severity.HIGH, "TLS", "Outdated TLS protocol (" + proto + ")",
                        "Older TLS versions have known cryptographic weaknesses.",
                        "Upgrade the server to enforce TLS 1.2 or TLS 1.3."));
            }

            Certificate[] certs = session.getPeerCertificates();
            if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate) {
                X509Certificate x509 = (X509Certificate) certs[0];
                Date now = new Date();
                Date exp = x509.getNotAfter();
                long daysLeft = TimeUnit.MILLISECONDS.toDays(exp.getTime() - now.getTime());
                String issuer = x509.getIssuerX500Principal() != null ? x509.getIssuerX500Principal().getName() : "Unknown";
                if (issuer.length() > 75) issuer = issuer.substring(0, 75) + "...";

                if (daysLeft < 0) {
                    penalty += 30;
                    out.add(new Finding(Severity.HIGH, "Certificate", "SSL certificate is EXPIRED",
                            "Expired " + Math.abs(daysLeft) + " days ago. Issuer: " + issuer,
                            "Renew the TLS certificate immediately."));
                } else if (daysLeft < 14) {
                    penalty += 10;
                    out.add(new Finding(Severity.WARN, "Certificate", "Certificate expiring soon (" + daysLeft + " days)",
                            "Issuer: " + issuer,
                            "Schedule certificate renewal before expiration."));
                } else {
                    out.add(new Finding(Severity.PASS, "Certificate", "Valid SSL certificate (" + daysLeft + " days left)",
                            "Trusted chain verified. Issuer: " + issuer, ""));
                }
            }
        } catch (Exception e) {
            penalty += 25;
            out.add(new Finding(Severity.HIGH, "TLS", "HTTPS / TLS handshake failed",
                    "Could not establish a trusted TLS connection on port 443: " + safeMsg(e),
                    "Ensure valid HTTPS is enabled with a trusted CA certificate."));
        } finally {
            try { if (socket != null) socket.close(); } catch (Exception ignored) {}
        }
        return penalty;
    }

    private static int checkHttpAndHeaders(String host, String httpsUrl, List<Finding> out) {
        int penalty = 0;
        // Check HTTP -> HTTPS redirect
        HttpURLConnection httpConn = null;
        try {
            URL u = new URL("http://" + host + "/");
            httpConn = (HttpURLConnection) u.openConnection();
            httpConn.setInstanceFollowRedirects(false);
            httpConn.setConnectTimeout(4000);
            httpConn.setReadTimeout(4000);
            httpConn.setRequestMethod("GET");
            httpConn.setRequestProperty("User-Agent", "SentinelSecurityScanner/1.0");
            int code = httpConn.getResponseCode();
            String loc = httpConn.getHeaderField("Location");
            if ((code == 301 || code == 302 || code == 307 || code == 308) && loc != null && loc.toLowerCase(Locale.US).startsWith("https://")) {
                out.add(new Finding(Severity.PASS, "HTTPS", "Automatic HTTP to HTTPS redirect",
                        "Plain HTTP (" + code + ") redirects securely to " + loc, ""));
            } else if (code >= 200 && code < 300) {
                penalty += 10;
                out.add(new Finding(Severity.WARN, "HTTPS", "Plain HTTP served without HTTPS redirect",
                        "HTTP port 80 returned status " + code + " directly without redirecting to HTTPS.",
                        "Configure a 301 redirect from HTTP to HTTPS."));
            }
        } catch (Exception ignored) {
            // Port 80 closed is actually fine / safe
        } finally {
            if (httpConn != null) httpConn.disconnect();
        }

        // Check OWASP Headers on HTTPS
        HttpsURLConnection conn = null;
        try {
            URL u = new URL(httpsUrl);
            conn = (HttpsURLConnection) u.openConnection();
            conn.setInstanceFollowRedirects(true);
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(5000);
            conn.setRequestMethod("GET");
            conn.setRequestProperty("User-Agent", "SentinelSecurityScanner/1.0");
            int code = conn.getResponseCode();
            Map<String, List<String>> headers = conn.getHeaderFields();

            String hsts = getHeader(headers, "Strict-Transport-Security");
            String csp = getHeader(headers, "Content-Security-Policy");
            String xfo = getHeader(headers, "X-Frame-Options");
            String xcto = getHeader(headers, "X-Content-Type-Options");
            String refPol = getHeader(headers, "Referrer-Policy");
            String server = getHeader(headers, "Server");

            if (hsts != null) {
                out.add(new Finding(Severity.PASS, "Headers", "HSTS enabled",
                        "Strict-Transport-Security: " + truncate(hsts, 70), ""));
            } else {
                penalty += 7;
                out.add(new Finding(Severity.WARN, "Headers", "Missing HSTS header",
                        "Without Strict-Transport-Security, browsers may attempt unencrypted HTTP first.",
                        "Add Strict-Transport-Security: max-age=31536000; includeSubDomains."));
            }

            if (csp != null) {
                out.add(new Finding(Severity.PASS, "Headers", "Content-Security-Policy present",
                        "Helps block XSS and unauthorized script injection.", ""));
            } else {
                penalty += 7;
                out.add(new Finding(Severity.WARN, "Headers", "Missing Content-Security-Policy (CSP)",
                        "No CSP header found on HTTP " + code + " response.",
                        "Define a Content-Security-Policy header restricting script and frame origins."));
            }

            if (xfo != null || (csp != null && csp.toLowerCase(Locale.US).contains("frame-ancestors"))) {
                out.add(new Finding(Severity.PASS, "Headers", "Clickjacking protection active",
                        xfo != null ? "X-Frame-Options: " + xfo : "Protected via CSP frame-ancestors.", ""));
            } else {
                penalty += 5;
                out.add(new Finding(Severity.WARN, "Headers", "Missing Clickjacking header",
                        "Neither X-Frame-Options nor CSP frame-ancestors was found.",
                        "Set X-Frame-Options: DENY or SAMEORIGIN."));
            }

            if (xcto != null && xcto.toLowerCase(Locale.US).contains("nosniff")) {
                out.add(new Finding(Severity.PASS, "Headers", "MIME-sniffing protection active",
                        "X-Content-Type-Options: nosniff is set.", ""));
            } else {
                penalty += 4;
                out.add(new Finding(Severity.INFO, "Headers", "Missing X-Content-Type-Options",
                        "Adding 'nosniff' prevents browsers from misinterpreting file types.",
                        "Add X-Content-Type-Options: nosniff."));
            }

            if (refPol == null) {
                penalty += 2;
                out.add(new Finding(Severity.INFO, "Privacy", "No Referrer-Policy header",
                        "Browser default referrer behavior applies when navigating away.",
                        "Set Referrer-Policy: strict-origin-when-cross-origin."));
            }

            if (server != null && !server.isEmpty()) {
                out.add(new Finding(Severity.INFO, "Fingerprint", "Server header disclosed",
                        "Server reported: " + truncate(server, 60),
                        "Optionally minimize version numbers in Server banners."));
            }
        } catch (Exception e) {
            penalty += 10;
            out.add(new Finding(Severity.WARN, "HTTP", "Could not fetch HTTPS headers",
                    "Request failed: " + safeMsg(e),
                    "Verify the website is reachable over HTTPS."));
        } finally {
            if (conn != null) conn.disconnect();
        }
        return penalty;
    }

    private static int checkCommonPorts(String host, List<Finding> out) {
        int penalty = 0;
        int[] ports = {21, 22, 23, 80, 443, 3306, 8080};
        String[] names = {"FTP", "SSH", "Telnet", "HTTP", "HTTPS", "MySQL", "HTTP-Alt"};
        List<String> openList = new ArrayList<>();
        List<String> riskyOpen = new ArrayList<>();

        for (int i = 0; i < ports.length; i++) {
            Socket s = new Socket();
            try {
                s.connect(new InetSocketAddress(host, ports[i]), 900);
                openList.add(ports[i] + " (" + names[i] + ")");
                if (ports[i] == 21 || ports[i] == 23 || ports[i] == 3306) {
                    riskyOpen.add(ports[i] + "/" + names[i]);
                }
            } catch (Exception ignored) {
            } finally {
                try { s.close(); } catch (Exception ignored) {}
            }
        }

        if (!riskyOpen.isEmpty()) {
            penalty += 18;
            out.add(new Finding(Severity.HIGH, "Network", "Sensitive service ports exposed",
                    "Publicly reachable sensitive ports: " + join(riskyOpen, ", "),
                    "Restrict FTP, Telnet, and database ports behind a firewall or VPN."));
        } else if (!openList.isEmpty()) {
            out.add(new Finding(Severity.PASS, "Network", "Clean public port profile",
                    "Reachable standard ports: " + join(openList, ", "), ""));
        } else {
            out.add(new Finding(Severity.INFO, "Network", "No common TCP ports responded",
                    "Host may be firewalled or filtering direct TCP probes.", ""));
        }
        return penalty;
    }

    private static int checkUrlhausReputation(String host, List<Finding> out) {
        HttpURLConnection conn = null;
        try {
            URL u = new URL("https://urlhaus-api.abuse.ch/v1/host/");
            conn = (HttpURLConnection) u.openConnection();
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(4500);
            conn.setReadTimeout(4500);
            conn.setDoOutput(true);
            conn.setRequestProperty("Content-Type", "application/x-www-form-urlencoded");
            conn.setRequestProperty("User-Agent", "SentinelSecurityScanner/1.0");
            byte[] body = ("host=" + URLEncoder.encode(host, "UTF-8")).getBytes("UTF-8");
            try (OutputStream os = conn.getOutputStream()) {
                os.write(body);
            }
            int code = conn.getResponseCode();
            if (code == 200) {
                StringBuilder sb = new StringBuilder();
                try (BufferedReader br = new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                    String line;
                    while ((line = br.readLine()) != null) sb.append(line);
                }
                String json = sb.toString();
                if (json.contains("\"query_status\":\"ok\"") || json.contains("\"query_status\": \"ok\"")) {
                    out.add(new Finding(Severity.HIGH, "Threat Intel", "Flagged in URLhaus Malware Database",
                            "abuse.ch URLhaus has malware distribution records associated with " + host + ".",
                            "Avoid visiting or downloading files from this host. Consider adding it to Block Reach."));
                    return 35;
                } else {
                    out.add(new Finding(Severity.PASS, "Threat Intel", "Clean in URLhaus Malware Feed",
                            "No active malware distribution records found for " + host + " on abuse.ch URLhaus.", ""));
                    return 0;
                }
            }
        } catch (Exception ignored) {
            out.add(new Finding(Severity.INFO, "Threat Intel", "Live threat feed skipped",
                    "Could not reach URLhaus API (offline or rate-limited). Use Web Shield for VirusTotal & Safe Browsing.", ""));
        } finally {
            if (conn != null) conn.disconnect();
        }
        return 0;
    }

    private static String getHeader(Map<String, List<String>> headers, String key) {
        if (headers == null) return null;
        for (Map.Entry<String, List<String>> e : headers.entrySet()) {
            if (e.getKey() != null && e.getKey().equalsIgnoreCase(key) && e.getValue() != null && !e.getValue().isEmpty()) {
                return e.getValue().get(0);
            }
        }
        return null;
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max) + "...";
    }

    private static String safeMsg(Exception e) {
        String m = e.getMessage();
        return (m == null || m.trim().isEmpty()) ? e.getClass().getSimpleName() : m;
    }

    private static String join(List<String> items, String sep) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < items.size(); i++) {
            if (i > 0) sb.append(sep);
            sb.append(items.get(i));
        }
        return sb.toString();
    }

    private static void notifyStep(ProgressCallback cb, int pct, String msg) {
        if (cb != null) cb.onStep(pct, msg);
    }
}
