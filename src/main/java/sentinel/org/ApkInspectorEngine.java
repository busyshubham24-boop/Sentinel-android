package sentinel.org;

import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.Enumeration;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;

/**
 * Complete APK Decompiler & Static Inspector.
 * Hardened with strict per-DEX and total memory budgets so inspecting large multi-DEX APKs
 * never triggers an OutOfMemoryError or OS LMK kill.
 */
public final class ApkInspectorEngine {

    private static final int MAX_SINGLE_DEX_BYTES = 14 * 1024 * 1024;
    private static final int MAX_TOTAL_DEX_BYTES = 32 * 1024 * 1024;

    public static final class ApkReport {
        public final String fileName;
        public final String filePath;
        public final long fileSizeBytes;
        public final AxmlDecoder.ManifestData manifest;
        public final List<DexDecompiler.DexFileSummary> dexFiles = new ArrayList<>();
        public final List<DexDecompiler.DecompiledClass> allClasses = new ArrayList<>();
        public final List<String> interestingStrings = new ArrayList<>();
        public final List<String> archiveEntries = new ArrayList<>();
        public final List<String> nativeLibs = new ArrayList<>();
        public final List<String> securityNotes = new ArrayList<>();

        public ApkReport(String fileName, String filePath, long fileSizeBytes, AxmlDecoder.ManifestData manifest) {
            this.fileName = fileName;
            this.filePath = filePath;
            this.fileSizeBytes = fileSizeBytes;
            this.manifest = manifest;
        }
    }

    public static ApkReport decompileApk(File apkFile) throws Exception {
        ZipFile zf = new ZipFile(apkFile);
        try {
            AxmlDecoder.ManifestData manifest = new AxmlDecoder.ManifestData();
            ZipEntry manifestEntry = zf.getEntry("AndroidManifest.xml");
            if (manifestEntry != null) {
                byte[] axmlBytes = readEntry(zf, manifestEntry, 4 * 1024 * 1024);
                manifest = AxmlDecoder.decode(axmlBytes);
            }

            ApkReport report = new ApkReport(apkFile.getName(), apkFile.getAbsolutePath(), apkFile.length(), manifest);
            Set<String> urlAndSecretStrings = new LinkedHashSet<>();

            Enumeration<? extends ZipEntry> entries = zf.entries();
            List<ZipEntry> dexEntries = new ArrayList<>();
            while (entries.hasMoreElements()) {
                ZipEntry e = entries.nextElement();
                String name = e.getName();
                if (report.archiveEntries.size() < 2000) {
                    report.archiveEntries.add(name + "  (" + formatSize(e.getSize()) + ")");
                }
                if (name.endsWith(".dex") && !name.contains("/")) {
                    dexEntries.add(e);
                } else if (name.startsWith("lib/") && name.endsWith(".so")) {
                    report.nativeLibs.add(name + " (" + formatSize(e.getSize()) + ")");
                }
            }

            Collections.sort(dexEntries, new Comparator<ZipEntry>() {
                @Override
                public int compare(ZipEntry a, ZipEntry b) {
                    return a.getName().compareTo(b.getName());
                }
            });

            boolean foundWeakCrypto = false;
            boolean foundTrustAll = false;
            boolean foundCleartextUrl = false;
            int totalDexLoaded = 0;
            int skippedDexCount = 0;

            for (ZipEntry dexEntry : dexEntries) {
                long entrySize = dexEntry.getSize();
                if (totalDexLoaded >= MAX_TOTAL_DEX_BYTES || (entrySize > 0 && entrySize > MAX_SINGLE_DEX_BYTES)) {
                    skippedDexCount++;
                    continue;
                }
                try {
                    byte[] dexBytes = readEntry(zf, dexEntry, MAX_SINGLE_DEX_BYTES);
                    totalDexLoaded += dexBytes.length;
                    DexDecompiler.ParsedDex parsed = DexDecompiler.parse(dexEntry.getName(), dexBytes);
                    if (parsed != null) {
                        report.dexFiles.add(parsed.summary);
                        report.allClasses.addAll(parsed.classes);

                        for (String s : parsed.strings) {
                            if (s == null || s.length() < 6 || s.length() > 160) continue;
                            if (s.startsWith("http://") || s.startsWith("https://")) {
                                if (urlAndSecretStrings.size() < 250) urlAndSecretStrings.add(s);
                                if (s.startsWith("http://") && !s.contains("schemas.android.com")
                                        && !s.contains("www.w3.org") && !s.contains("localhost")
                                        && !s.contains("127.0.0.1")) {
                                    foundCleartextUrl = true;
                                }
                            } else if (s.contains("AES/ECB") || s.contains("DES/ECB") || s.contains("HmacMD5")) {
                                foundWeakCrypto = true;
                                if (urlAndSecretStrings.size() < 250) urlAndSecretStrings.add("[Weak Crypto] " + s);
                            } else if (s.contains("ALLOW_ALL_HOSTNAME_VERIFIER") || s.contains("TrustAllCerts")) {
                                foundTrustAll = true;
                                if (urlAndSecretStrings.size() < 250) urlAndSecretStrings.add("[TLS Bypass] " + s);
                            }
                        }
                    }
                } catch (OutOfMemoryError oom) {
                    skippedDexCount++;
                    break;
                } catch (Throwable ignored) {
                    skippedDexCount++;
                }
            }

            report.interestingStrings.addAll(urlAndSecretStrings);

            if (skippedDexCount > 0) {
                report.securityNotes.add("[INFO] Skipped " + skippedDexCount + " extra DEX file(s) to stay within safe mobile RAM limits.");
            }
            if (manifest.debuggable) {
                report.securityNotes.add("[HIGH] android:debuggable=true — Debuggable APK allows external memory inspection.");
            }
            if (manifest.cleartextTraffic) {
                report.securityNotes.add("[WARN] android:usesCleartextTraffic=true — Unencrypted HTTP traffic is permitted.");
            }
            if (foundTrustAll) {
                report.securityNotes.add("[HIGH] Custom TLS bypass string detected (TrustAllCerts / ALLOW_ALL_HOSTNAME_VERIFIER).");
            }
            if (foundWeakCrypto) {
                report.securityNotes.add("[WARN] Weak cryptographic mode reference found (AES/ECB, DES/ECB, or HmacMD5).");
            }
            if (foundCleartextUrl) {
                report.securityNotes.add("[INFO] Cleartext http:// endpoints found inside DEX string pool.");
            }
            if (report.securityNotes.isEmpty()) {
                report.securityNotes.add("[PASS] No obvious high-risk static manifest or crypto flags detected.");
            }

            return report;
        } finally {
            zf.close();
        }
    }

    private static byte[] readEntry(ZipFile zf, ZipEntry entry, int maxBytes) throws Exception {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        byte[] buf = new byte[16384];
        try (InputStream is = zf.getInputStream(entry)) {
            int total = 0;
            int n;
            while ((n = is.read(buf)) > 0 && total < maxBytes) {
                int take = Math.min(n, maxBytes - total);
                bos.write(buf, 0, take);
                total += take;
            }
        }
        return bos.toByteArray();
    }

    public static String formatSize(long bytes) {
        if (bytes < 0) return "?";
        if (bytes < 1024) return bytes + " B";
        if (bytes < 1024 * 1024) return String.format(Locale.US, "%.1f KB", bytes / 1024.0);
        return String.format(Locale.US, "%.2f MB", bytes / (1024.0 * 1024.0));
    }
}
