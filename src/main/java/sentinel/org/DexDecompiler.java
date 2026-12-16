package sentinel.org;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.util.ArrayList;
import java.util.List;

/**
 * Full binary Android DEX (classes*.dex) parser & Dalvik bytecode decompiler/disassembler.
 * Supports DEX 035-041: parses string/type/proto/field/method pools, class_data_item,
 * and disassembles Dalvik method bytecode with resolved string, field, type, and method names.
 */
public final class DexDecompiler {

    public static final class DexFileSummary {
        public final String fileName;
        public final String dexVersion;
        public final int sizeBytes;
        public final int stringCount;
        public final int typeCount;
        public final int methodCount;
        public final int classCount;

        public DexFileSummary(String fileName, String dexVersion, int sizeBytes,
                              int stringCount, int typeCount, int methodCount, int classCount) {
            this.fileName = fileName;
            this.dexVersion = dexVersion;
            this.sizeBytes = sizeBytes;
            this.stringCount = stringCount;
            this.typeCount = typeCount;
            this.methodCount = methodCount;
            this.classCount = classCount;
        }
    }

    public static final class DecompiledClass {
        public final String dexFileName;
        public final String className;
        public final String superClass;
        public final String accessFlags;
        public final int fieldCount;
        public final int methodCount;
        public final int classDataOff;
        // Lazy-decompiled source cache
        private String cachedSource;
        private final ParsedDex parentDex;

        DecompiledClass(ParsedDex parentDex, String dexFileName, String className, String superClass,
                        String accessFlags, int fieldCount, int methodCount, int classDataOff) {
            this.parentDex = parentDex;
            this.dexFileName = dexFileName;
            this.className = className;
            this.superClass = superClass;
            this.accessFlags = accessFlags;
            this.fieldCount = fieldCount;
            this.methodCount = methodCount;
            this.classDataOff = classDataOff;
        }

        public String getDecompiledSource() {
            if (cachedSource == null) {
                try {
                    cachedSource = parentDex.decompileClass(this);
                } catch (Throwable t) {
                    cachedSource = "// Unable to disassemble class: " + t.getClass().getSimpleName();
                }
            }
            return cachedSource;
        }
    }

    public static final class ParsedDex {
        public final DexFileSummary summary;
        public final byte[] data;
        public final String[] strings;
        public final String[] types;
        public final String[] protoRet;
        public final String[] protoParams;
        public final String[] fieldDefs;
        public final String[] methodClass;
        public final String[] methodName;
        public final int[] methodProtoIdx;
        public final List<DecompiledClass> classes = new ArrayList<>();

        ParsedDex(DexFileSummary summary, byte[] data, String[] strings, String[] types,
                  String[] protoRet, String[] protoParams, String[] fieldDefs,
                  String[] methodClass, String[] methodName, int[] methodProtoIdx) {
            this.summary = summary;
            this.data = data;
            this.strings = strings;
            this.types = types;
            this.protoRet = protoRet;
            this.protoParams = protoParams;
            this.fieldDefs = fieldDefs;
            this.methodClass = methodClass;
            this.methodName = methodName;
            this.methodProtoIdx = methodProtoIdx;
        }

        String decompileClass(DecompiledClass cls) {
            StringBuilder sb = new StringBuilder();
            String pkg = "";
            String simple = cls.className;
            int lastDot = cls.className.lastIndexOf('.');
            if (lastDot > 0) {
                pkg = cls.className.substring(0, lastDot);
                simple = cls.className.substring(lastDot + 1);
            }
            sb.append("// Decompiled by Sentinel DEX Engine\n");
            sb.append("// Source DEX: ").append(cls.dexFileName).append("\n\n");
            if (!pkg.isEmpty()) {
                sb.append("package ").append(pkg).append(";\n\n");
            }
            sb.append(cls.accessFlags).append("class ").append(simple);
            if (!cls.superClass.isEmpty() && !"java.lang.Object".equals(cls.superClass)) {
                sb.append(" extends ").append(cls.superClass);
            }
            sb.append(" {\n\n");

            if (cls.classDataOff <= 0 || cls.classDataOff >= data.length) {
                sb.append("    // Abstract / interface / empty class body\n}\n");
                return sb.toString();
            }

            int[] pos = {cls.classDataOff};
            int staticFields = readUleb128(data, pos);
            int instanceFields = readUleb128(data, pos);
            int directMethods = readUleb128(data, pos);
            int virtualMethods = readUleb128(data, pos);

            // Static & Instance Fields (bounded against remaining buffer to prevent EOF OOM DoS — fixes SEN-005)
            int maxFields = Math.max(0, Math.min(Math.max(0, staticFields) + Math.max(0, instanceFields), Math.max(0, data.length - pos[0])));
            int fieldIdx = 0;
            for (int i = 0; i < maxFields; i++) {
                if (pos[0] >= data.length) break;
                if (i == staticFields) fieldIdx = 0;
                fieldIdx += readUleb128(data, pos);
                int fAccess = readUleb128(data, pos);
                String fSig = (fieldIdx >= 0 && fieldIdx < fieldDefs.length) ? fieldDefs[fieldIdx] : ("field_" + fieldIdx);
                sb.append("    ").append(formatAccess(fAccess)).append(fSig).append(";\n");
            }
            if (maxFields > 0) sb.append("\n");

            // Direct & Virtual Methods with Dalvik Bytecode Disassembly (bounded against remaining buffer)
            int maxMethods = Math.max(0, Math.min(Math.max(0, directMethods) + Math.max(0, virtualMethods), Math.max(0, data.length - pos[0])));
            int methodIdx = 0;
            for (int i = 0; i < maxMethods; i++) {
                if (pos[0] >= data.length) break;
                if (i == directMethods) methodIdx = 0;
                methodIdx += readUleb128(data, pos);
                int mAccess = readUleb128(data, pos);
                int codeOff = readUleb128(data, pos);

                String mName = (methodIdx >= 0 && methodIdx < methodName.length) ? methodName[methodIdx] : ("method_" + methodIdx);
                int pIdx = (methodIdx >= 0 && methodIdx < methodProtoIdx.length) ? methodProtoIdx[methodIdx] : -1;
                String ret = (pIdx >= 0 && pIdx < protoRet.length) ? protoRet[pIdx] : "void";
                String params = (pIdx >= 0 && pIdx < protoParams.length) ? protoParams[pIdx] : "";

                sb.append("    ").append(formatAccess(mAccess)).append(ret).append(" ")
                  .append(mName).append("(").append(params).append(")");

                if (codeOff <= 0 || codeOff + 16 > data.length) {
                    sb.append("; // abstract or native\n\n");
                } else {
                    sb.append(" {\n");
                    disassembleCodeItem(codeOff, sb);
                    sb.append("    }\n\n");
                }
            }

            sb.append("}\n");
            return sb.toString();
        }

        private void disassembleCodeItem(int codeOff, StringBuilder sb) {
            ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
            int regs = bb.getShort(codeOff) & 0xFFFF;
            int ins = bb.getShort(codeOff + 2) & 0xFFFF;
            int insnsSize = bb.getInt(codeOff + 12);
            if (insnsSize <= 0) return;
            sb.append("        // registers=").append(regs).append(", params=").append(ins)
              .append(", codeUnits=").append(insnsSize).append("\n");

            int insnsStart = codeOff + 16;
            int availUnits = Math.max(0, (data.length - insnsStart) / 2);
            int safeInsnsSize = Math.min(insnsSize, availUnits);
            int maxUnits = Math.min(safeInsnsSize, 180); // keep UI snappy on huge methods
            int u = 0;
            while (u < maxUnits && insnsStart + (u + 1) * 2 <= data.length) {
                int word = bb.getShort(insnsStart + u * 2) & 0xFFFF;
                int op = word & 0xFF;
                int aa = (word >> 8) & 0xFF;
                int width = 1;
                String line = null;

                switch (op) {
                    case 0x00: // nop
                        line = "nop";
                        break;
                    case 0x01: // move vA, vB
                        line = "v" + (aa & 0xF) + " = v" + ((aa >> 4) & 0xF) + ";";
                        break;
                    case 0x0A: case 0x0B: case 0x0C: case 0x0D:
                        line = "v" + aa + " = <last_result>;";
                        break;
                    case 0x0E:
                        line = "return;";
                        break;
                    case 0x0F: case 0x10: case 0x11:
                        line = "return v" + aa + ";";
                        break;
                    case 0x12: // const/4 vA, #+B
                        int lit4 = (aa >> 4);
                        if (lit4 >= 8) lit4 -= 16;
                        line = "v" + (aa & 0xF) + " = " + lit4 + ";";
                        break;
                    case 0x13: // const/16 vAA, #+BBBB
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            short lit16 = bb.getShort(insnsStart + (u + 1) * 2);
                            line = "v" + aa + " = " + lit16 + ";";
                        }
                        break;
                    case 0x14: // const vAA, #+BBBBBBBB
                        width = 3;
                        if (u + 2 < safeInsnsSize) {
                            int lit32 = bb.getInt(insnsStart + (u + 1) * 2);
                            line = "v" + aa + " = " + lit32 + ";";
                        }
                        break;
                    case 0x1A: // const-string vAA, string@BBBB
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int sIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = "v" + aa + " = \"" + escapeStr(getSafe(strings, sIdx)) + "\";";
                        }
                        break;
                    case 0x1B: // const-string/jumbo
                        width = 3;
                        if (u + 2 < safeInsnsSize) {
                            int sIdx = bb.getInt(insnsStart + (u + 1) * 2);
                            line = "v" + aa + " = \"" + escapeStr(getSafe(strings, sIdx)) + "\";";
                        }
                        break;
                    case 0x1C: // const-class
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int tIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = "v" + aa + " = " + prettyType(getSafe(types, tIdx)) + ".class;";
                        }
                        break;
                    case 0x1F: // check-cast
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int tIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = "v" + aa + " = (" + prettyType(getSafe(types, tIdx)) + ") v" + aa + ";";
                        }
                        break;
                    case 0x22: // new-instance
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int tIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = "v" + aa + " = new " + prettyType(getSafe(types, tIdx)) + "();";
                        }
                        break;
                    case 0x27: // throw
                        line = "throw v" + aa + ";";
                        break;
                    case 0x28: // goto
                        line = "goto +" + (byte) aa + ";";
                        break;
                    case 0x29:
                        width = 2;
                        line = "goto;";
                        break;
                    case 0x32: case 0x33: case 0x34: case 0x35: case 0x36: case 0x37:
                        width = 2;
                        line = "if (v" + (aa & 0xF) + " ? v" + ((aa >> 4) & 0xF) + ") branch;";
                        break;
                    case 0x38: case 0x39: case 0x3A: case 0x3B: case 0x3C: case 0x3D:
                        width = 2;
                        line = "if (v" + aa + " " + (op == 0x38 ? "== 0" : "!= 0") + ") branch;";
                        break;
                    case 0x52: case 0x53: case 0x54: case 0x55: case 0x56: case 0x57: case 0x58: // iget*
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int fIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = "v" + (aa & 0xF) + " = v" + ((aa >> 4) & 0xF) + "." + getSafe(fieldDefs, fIdx) + ";";
                        }
                        break;
                    case 0x59: case 0x5A: case 0x5B: case 0x5C: case 0x5D: case 0x5E: case 0x5F: // iput*
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int fIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = "v" + ((aa >> 4) & 0xF) + "." + getSafe(fieldDefs, fIdx) + " = v" + (aa & 0xF) + ";";
                        }
                        break;
                    case 0x60: case 0x61: case 0x62: case 0x63: case 0x64: case 0x65: case 0x66: // sget*
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int fIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = "v" + aa + " = " + getSafe(fieldDefs, fIdx) + ";";
                        }
                        break;
                    case 0x67: case 0x68: case 0x69: case 0x6A: case 0x6B: case 0x6C: case 0x6D: // sput*
                        width = 2;
                        if (u + 1 < safeInsnsSize) {
                            int fIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            line = getSafe(fieldDefs, fIdx) + " = v" + aa + ";";
                        }
                        break;
                    case 0x6E: case 0x6F: case 0x70: case 0x71: case 0x72: // invoke-*
                    case 0x74: case 0x75: case 0x76: case 0x77: case 0x78: // invoke-*/range
                        width = 3;
                        if (u + 2 < safeInsnsSize) {
                            int mIdx = bb.getShort(insnsStart + (u + 1) * 2) & 0xFFFF;
                            String clsN = getSafe(methodClass, mIdx);
                            String metN = getSafe(methodName, mIdx);
                            String shortCls = clsN.contains(".") ? clsN.substring(clsN.lastIndexOf('.') + 1) : clsN;
                            line = shortCls + "." + metN + "(...);";
                        }
                        break;
                    default:
                        width = guessWidth(op);
                        break;
                }

                if (line != null) {
                    sb.append("        ").append(line).append("\n");
                }
                u += Math.max(1, width);
            }
            if (insnsSize > maxUnits) {
                sb.append("        // ... (").append(insnsSize - maxUnits).append(" more bytecode units)\n");
            }
        }
    }

    public static ParsedDex parse(String dexFileName, byte[] data) {
        try {
            return parseInternal(dexFileName, data);
        } catch (Throwable t) {
            return null;
        }
    }

    private static ParsedDex parseInternal(String dexFileName, byte[] data) {
        if (data == null || data.length < 112) return null;
        if (data[0] != 'd' || data[1] != 'e' || data[2] != 'x' || data[3] != '\n') return null;

        ByteBuffer bb = ByteBuffer.wrap(data).order(ByteOrder.LITTLE_ENDIAN);
        String ver = new String(data, 4, 3);

        int stringIdsSize = bb.getInt(56);
        int stringIdsOff = bb.getInt(60);
        int typeIdsSize = bb.getInt(64);
        int typeIdsOff = bb.getInt(68);
        int protoIdsSize = bb.getInt(72);
        int protoIdsOff = bb.getInt(76);
        int fieldIdsSize = bb.getInt(80);
        int fieldIdsOff = bb.getInt(84);
        int methodIdsSize = bb.getInt(88);
        int methodIdsOff = bb.getInt(92);
        int classDefsSize = bb.getInt(96);
        int classDefsOff = bb.getInt(100);

        if (stringIdsOff < 0 || typeIdsOff < 0 || protoIdsOff < 0 || fieldIdsOff < 0 || methodIdsOff < 0 || classDefsOff < 0) {
            return null;
        }
        // 1. Parse Strings
        String[] strings = new String[Math.max(0, Math.min(stringIdsSize, 150000))];
        for (int i = 0; i < strings.length; i++) {
            int offPos = stringIdsOff + i * 4;
            if (offPos + 4 > data.length) break;
            int sDataOff = bb.getInt(offPos);
            strings[i] = readMutf8(data, sDataOff);
        }

        // 2. Parse Types
        String[] types = new String[Math.max(0, Math.min(typeIdsSize, 120000))];
        for (int i = 0; i < types.length; i++) {
            int offPos = typeIdsOff + i * 4;
            if (offPos + 4 > data.length) break;
            int descIdx = bb.getInt(offPos);
            types[i] = getSafe(strings, descIdx);
        }

        // 3. Parse Protos
        String[] protoRet = new String[Math.max(0, Math.min(protoIdsSize, 120000))];
        String[] protoParams = new String[protoRet.length];
        for (int i = 0; i < protoRet.length; i++) {
            int pOff = protoIdsOff + i * 12;
            if (pOff + 12 > data.length) break;
            int retTypeIdx = bb.getInt(pOff + 4);
            int paramsOff = bb.getInt(pOff + 8);
            protoRet[i] = prettyType(getSafe(types, retTypeIdx));
            if (paramsOff > 0 && paramsOff + 4 <= data.length) {
                int pCount = bb.getInt(paramsOff);
                StringBuilder psb = new StringBuilder();
                for (int j = 0; j < pCount && paramsOff + 4 + (j + 1) * 2 <= data.length; j++) {
                    if (j > 0) psb.append(", ");
                    int ptIdx = bb.getShort(paramsOff + 4 + j * 2) & 0xFFFF;
                    psb.append(prettyType(getSafe(types, ptIdx))).append(" p").append(j);
                }
                protoParams[i] = psb.toString();
            } else {
                protoParams[i] = "";
            }
        }

        // 4. Parse Fields
        String[] fieldDefs = new String[Math.max(0, Math.min(fieldIdsSize, 150000))];
        for (int i = 0; i < fieldDefs.length; i++) {
            int fOff = fieldIdsOff + i * 8;
            if (fOff + 8 > data.length) break;
            int typeIdx = bb.getShort(fOff + 2) & 0xFFFF;
            int nameIdx = bb.getInt(fOff + 4);
            fieldDefs[i] = prettyType(getSafe(types, typeIdx)) + " " + getSafe(strings, nameIdx);
        }

        // 5. Parse Methods
        int mCount = Math.max(0, Math.min(methodIdsSize, 200000));
        String[] methodClass = new String[mCount];
        String[] methodName = new String[mCount];
        int[] methodProtoIdx = new int[mCount];
        for (int i = 0; i < mCount; i++) {
            int mOff = methodIdsOff + i * 8;
            if (mOff + 8 > data.length) break;
            int cIdx = bb.getShort(mOff) & 0xFFFF;
            int pIdx = bb.getShort(mOff + 2) & 0xFFFF;
            int nIdx = bb.getInt(mOff + 4);
            methodClass[i] = prettyType(getSafe(types, cIdx));
            methodName[i] = getSafe(strings, nIdx);
            methodProtoIdx[i] = pIdx;
        }

        DexFileSummary summary = new DexFileSummary(
                dexFileName, "DEX " + ver, data.length,
                stringIdsSize, typeIdsSize, methodIdsSize, classDefsSize
        );
        ParsedDex parsed = new ParsedDex(summary, data, strings, types, protoRet, protoParams,
                fieldDefs, methodClass, methodName, methodProtoIdx);

        // 6. Parse Class Defs
        int maxClasses = Math.min(classDefsSize, 40000);
        for (int i = 0; i < maxClasses; i++) {
            int cOff = classDefsOff + i * 32;
            if (cOff + 32 > data.length) break;
            int classIdx = bb.getInt(cOff);
            int access = bb.getInt(cOff + 4);
            int superIdx = bb.getInt(cOff + 8);
            int classDataOff = bb.getInt(cOff + 24);

            String clsName = prettyType(getSafe(types, classIdx));
            String superName = (superIdx >= 0 && superIdx < types.length) ? prettyType(types[superIdx]) : "";

            int fCnt = 0;
            int metCnt = 0;
            if (classDataOff > 0 && classDataOff < data.length) {
                int[] p = {classDataOff};
                int sf = readUleb128(data, p);
                int inf = readUleb128(data, p);
                int dm = readUleb128(data, p);
                int vm = readUleb128(data, p);
                fCnt = sf + inf;
                metCnt = dm + vm;
            }

            parsed.classes.add(new DecompiledClass(
                    parsed, dexFileName, clsName, superName, formatAccess(access),
                    fCnt, metCnt, classDataOff
            ));
        }

        return parsed;
    }

    private static String readMutf8(byte[] data, int off) {
        if (off < 0 || off >= data.length) return "";
        int[] pos = {off};
        readUleb128(data, pos); // UTF-16 length
        int start = pos[0];
        int end = start;
        while (end < data.length && data[end] != 0) end++;
        try {
            return new String(data, start, end - start, "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    private static int readUleb128(byte[] data, int[] pos) {
        int result = 0;
        int shift = 0;
        while (pos[0] < data.length) {
            int b = data[pos[0]++] & 0xFF;
            result |= (b & 0x7F) << shift;
            if ((b & 0x80) == 0) break;
            shift += 7;
            if (shift > 28) break;
        }
        return result;
    }

    public static String prettyType(String desc) {
        if (desc == null || desc.isEmpty()) return "void";
        int arr = 0;
        int i = 0;
        while (i < desc.length() && desc.charAt(i) == '[') {
            arr++;
            i++;
        }
        String base;
        if (i >= desc.length()) {
            base = "Object";
        } else {
            char c = desc.charAt(i);
            switch (c) {
                case 'V': base = "void"; break;
                case 'Z': base = "boolean"; break;
                case 'B': base = "byte"; break;
                case 'S': base = "short"; break;
                case 'C': base = "char"; break;
                case 'I': base = "int"; break;
                case 'J': base = "long"; break;
                case 'F': base = "float"; break;
                case 'D': base = "double"; break;
                case 'L':
                    int semi = desc.indexOf(';', i);
                    String raw = semi > i ? desc.substring(i + 1, semi) : desc.substring(i + 1);
                    base = raw.replace('/', '.');
                    break;
                default:
                    base = desc;
                    break;
            }
        }
        StringBuilder sb = new StringBuilder(base);
        for (int a = 0; a < arr; a++) sb.append("[]");
        return sb.toString();
    }

    private static String formatAccess(int flags) {
        StringBuilder sb = new StringBuilder();
        if ((flags & 0x0001) != 0) sb.append("public ");
        if ((flags & 0x0002) != 0) sb.append("private ");
        if ((flags & 0x0004) != 0) sb.append("protected ");
        if ((flags & 0x0008) != 0) sb.append("static ");
        if ((flags & 0x0010) != 0) sb.append("final ");
        if ((flags & 0x0400) != 0) sb.append("abstract ");
        return sb.toString();
    }

    private static String getSafe(String[] arr, int idx) {
        return (arr != null && idx >= 0 && idx < arr.length && arr[idx] != null) ? arr[idx] : "";
    }

    private static String escapeStr(String s) {
        if (s.length() > 110) s = s.substring(0, 110) + "...";
        return s.replace("\\", "\\\\").replace("\"", "\\\"").replace("\n", "\\n").replace("\r", "");
    }

    private static int guessWidth(int op) {
        if (op == 0x15 || op == 0x16 || op == 0x17 || op == 0x19 || op == 0x20 || op == 0x23
                || (op >= 0x2D && op <= 0x31) || (op >= 0x44 && op <= 0x51)
                || (op >= 0x90 && op <= 0xAF) || (op >= 0xD0 && op <= 0xE2)) return 2;
        if (op == 0x18) return 5;
        if (op == 0x24 || op == 0x25 || op == 0x26 || op == 0x2A || op == 0x2B || op == 0x2C) return 3;
        return 1;
    }
}
