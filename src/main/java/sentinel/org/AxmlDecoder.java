package sentinel.org;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/**
 * Binary AndroidManifest.xml (AXML) decoder.
 * Decodes compiled AXML into readable XML text plus structured package, permission,
 * SDK, and component metadata.
 */
public final class AxmlDecoder {

    public static final class ManifestData {
        public String packageName = "";
        public String versionName = "";
        public String versionCode = "";
        public String minSdk = "";
        public String targetSdk = "";
        public boolean debuggable = false;
        public boolean cleartextTraffic = false;
        public final List<String> permissions = new ArrayList<>();
        public final List<String> components = new ArrayList<>();
        public String decodedXml = "";
    }

    private static final int CHUNK_STRING_POOL = 0x001C0001;
    private static final int CHUNK_RESOURCE_IDS = 0x00080180;
    private static final int CHUNK_START_TAG = 0x00100102;
    private static final int CHUNK_END_TAG = 0x00100103;

    public static ManifestData decode(byte[] axml) {
        ManifestData data = new ManifestData();
        if (axml == null || axml.length < 16) {
            data.decodedXml = "<!-- Unable to read AndroidManifest.xml -->";
            return data;
        }

        try {
            ByteBuffer bb = ByteBuffer.wrap(axml).order(ByteOrder.LITTLE_ENDIAN);
            int magic = bb.getInt(0);
            if ((magic & 0xFFFF) != 0x0003) {
                // Already plain XML text
                data.decodedXml = new String(axml, "UTF-8");
                return data;
            }

            List<String> strings = new ArrayList<>();
            StringBuilder xml = new StringBuilder();
            xml.append("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");

            int pos = 8;
            int indent = 0;
            while (pos + 8 <= axml.length) {
                int chunkType = bb.getInt(pos);
                int chunkSize = bb.getInt(pos + 4);
                if (chunkSize < 8 || chunkSize > axml.length - pos) break;

                if ((chunkType & 0xFFFF) == 0x0001) {
                    strings = parseStringPool(axml, pos, chunkSize);
                } else if (chunkType == CHUNK_START_TAG && pos + 36 <= axml.length) {
                    int nameIdx = bb.getInt(pos + 20);
                    int attrCount = bb.getShort(pos + 28) & 0xFFFF;
                    String tagName = getStr(strings, nameIdx);

                    appendIndent(xml, indent);
                    xml.append("<").append(escapeXml(tagName));

                    String compName = "";
                    String compExported = "";

                    int attrOff = pos + 36;
                    for (int i = 0; i < attrCount && attrOff + 20 <= pos + chunkSize; i++) {
                        int aNameIdx = bb.getInt(attrOff + 4);
                        int aRawValIdx = bb.getInt(attrOff + 8);
                        int aValType = (bb.getInt(attrOff + 12) >> 24) & 0xFF;
                        int aValData = bb.getInt(attrOff + 16);

                        String attrName = getStr(strings, aNameIdx);
                        String attrVal = formatAttrValue(strings, aRawValIdx, aValType, aValData);

                        xml.append("\n");
                        appendIndent(xml, indent + 1);
                        xml.append(escapeXml(attrName)).append("=\"").append(escapeXml(attrVal)).append("\"");

                        // Extract key structured metadata
                        if ("manifest".equals(tagName)) {
                            if ("package".equals(attrName)) data.packageName = attrVal;
                            else if ("versionName".equals(attrName)) data.versionName = attrVal;
                            else if ("versionCode".equals(attrName)) data.versionCode = attrVal;
                        } else if ("uses-sdk".equals(tagName)) {
                            if ("minSdkVersion".equals(attrName)) data.minSdk = attrVal;
                            else if ("targetSdkVersion".equals(attrName)) data.targetSdk = attrVal;
                        } else if ("uses-permission".equals(tagName) && "name".equals(attrName)) {
                            if (!attrVal.isEmpty()) data.permissions.add(attrVal);
                        } else if ("application".equals(tagName)) {
                            if ("debuggable".equals(attrName) && "true".equalsIgnoreCase(attrVal)) data.debuggable = true;
                            if ("usesCleartextTraffic".equals(attrName) && "true".equalsIgnoreCase(attrVal)) data.cleartextTraffic = true;
                        } else if ("activity".equals(tagName) || "service".equals(tagName)
                                || "receiver".equals(tagName) || "provider".equals(tagName)) {
                            if ("name".equals(attrName)) compName = attrVal;
                            if ("exported".equals(attrName)) compExported = attrVal;
                        }

                        attrOff += 20;
                    }
                    xml.append(">\n");
                    indent++;

                    if (!compName.isEmpty()) {
                        String expTag = compExported.isEmpty() ? "" : (" [exported=" + compExported + "]");
                        data.components.add(tagName + ": " + compName + expTag);
                    }
                } else if (chunkType == CHUNK_END_TAG && pos + 24 <= axml.length) {
                    indent = Math.max(0, indent - 1);
                    int nameIdx = bb.getInt(pos + 20);
                    String tagName = getStr(strings, nameIdx);
                    appendIndent(xml, indent);
                    xml.append("</").append(escapeXml(tagName)).append(">\n");
                }

                pos += chunkSize;
            }
            data.decodedXml = xml.toString();
        } catch (Throwable e) {
            data.decodedXml = "<!-- AXML parse note: " + e.getMessage() + " -->";
        }
        return data;
    }

    private static List<String> parseStringPool(byte[] buf, int base, int size) {
        List<String> out = new ArrayList<>();
        ByteBuffer bb = ByteBuffer.wrap(buf).order(ByteOrder.LITTLE_ENDIAN);
        int stringCount = Math.max(0, Math.min(bb.getInt(base + 8), 50000));
        int flags = bb.getInt(base + 16);
        int stringsStart = bb.getInt(base + 20);
        boolean isUtf8 = (flags & (1 << 8)) != 0;

        int offsetsBase = base + 28;
        int poolStart = base + stringsStart;

        for (int i = 0; i < stringCount; i++) {
            if (offsetsBase + i * 4 + 4 > base + size) break;
            int relOff = bb.getInt(offsetsBase + i * 4);
            int sOff = poolStart + relOff;
            if (sOff < 0 || sOff >= base + size) {
                out.add("");
                continue;
            }
            try {
                if (isUtf8) {
                    int p = sOff;
                    int charLen = buf[p++] & 0xFF;
                    if ((charLen & 0x80) != 0) p++;
                    int byteLen = buf[p++] & 0xFF;
                    if ((byteLen & 0x80) != 0) {
                        byteLen = ((byteLen & 0x7F) << 8) | (buf[p++] & 0xFF);
                    }
                    if (p >= 0 && p <= buf.length && byteLen >= 0 && byteLen <= buf.length - p) {
                        out.add(new String(buf, p, byteLen, "UTF-8"));
                    } else {
                        out.add("");
                    }
                } else {
                    int p = sOff;
                    int charLen = bb.getShort(p) & 0xFFFF;
                    p += 2;
                    if ((charLen & 0x8000) != 0) {
                        charLen = ((charLen & 0x7FFF) << 16) | (bb.getShort(p) & 0xFFFF);
                        p += 2;
                    }
                    int byteLen = charLen * 2;
                    if (p >= 0 && p <= buf.length && byteLen >= 0 && byteLen <= buf.length - p) {
                        out.add(new String(buf, p, byteLen, "UTF-16LE"));
                    } else {
                        out.add("");
                    }
                }
            } catch (Exception e) {
                out.add("");
            }
        }
        return out;
    }

    private static String escapeXml(String s) {
        if (s == null || s.isEmpty()) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '&': sb.append("&amp;"); break;
                case '<': sb.append("&lt;"); break;
                case '>': sb.append("&gt;"); break;
                case '"': sb.append("&quot;"); break;
                case '\'': sb.append("&apos;"); break;
                default: sb.append(c); break;
            }
        }
        return sb.toString();
    }

    private static String formatAttrValue(List<String> strings, int rawIdx, int type, int data) {
        if (rawIdx >= 0 && rawIdx < strings.size()) {
            return strings.get(rawIdx);
        }
        switch (type) {
            case 0x03: // STRING
                return getStr(strings, data);
            case 0x10: // INT_DEC
                return String.valueOf(data);
            case 0x11: // INT_HEX
                return "0x" + Integer.toHexString(data);
            case 0x12: // INT_BOOLEAN
                return data != 0 ? "true" : "false";
            case 0x01: // REFERENCE
                return "@0x" + Integer.toHexString(data);
            default:
                return "0x" + Integer.toHexString(data);
        }
    }

    private static String getStr(List<String> list, int idx) {
        return (idx >= 0 && idx < list.size()) ? list.get(idx) : "";
    }

    private static void appendIndent(StringBuilder sb, int level) {
        for (int i = 0; i < level; i++) sb.append("  ");
    }
}
