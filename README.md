# Sentinel for Android — Rootless DNS Firewall, Security Scanner & APK Decompiler

**An open-source, privacy-first Android security toolkit combining a rootless local DNS firewall (`VpnService`), device malware & permission scanner, Safe Web website auditor, and an on-device multi-DEX APK reverse-engineering engine.**

[![Release](https://img.shields.io/github/v/release/busyshubham24-boop/Sentinel-android?style=flat-square&color=2563EB)](https://github.com/busyshubham24-boop/Sentinel-android/releases/latest)
[![Platform](https://img.shields.io/badge/Android-7.0%2B%20(API%2024%2B)-3DDC84?style=flat-square&logo=android&logoColor=white)](https://github.com/busyshubham24-boop/Sentinel-android/releases/latest)
[![Root](https://img.shields.io/badge/Root-Not%20Required-10B981?style=flat-square)](https://github.com/busyshubham24-boop/Sentinel-android)
[![Language](https://img.shields.io/badge/Language-Java%20%7C%20Android%20VpnService-F59E0B?style=flat-square)](https://github.com/busyshubham24-boop/Sentinel-android)
[![License](https://img.shields.io/badge/License-MIT-0EA5E9?style=flat-square)](LICENSE)

---

## Overview

**Sentinel** (`sentinel.org`) is a native, rootless Android security and network-management application built with privacy in mind. It pairs local on-device inspection engines with publicly available threat intelligence feeds (**URLhaus**, **Phishing.Database**, **StevenBlack Hosts**) so you can inspect, audit, and protect your Android device without root access.

**[View Releases & Downloads →](https://github.com/busyshubham24-boop/Sentinel-android/releases/latest)**

---

## Key Features

### 1. Rootless Local DNS Firewall (`VpnService`)
Implemented using Android's `VpnService` API in an isolated `:vpn` process with full **IPv4 and IPv6** DNS support — no root required:

- **Ad, Tracker & Malware Blocking**: Domain-based filtering powered by local blocklists and threat feeds.
- **Custom Rules & Wildcards**: Custom allow/block lists and wildcard domain rules.
- **Live DNS Monitoring**: Real-time DNS query logging, categorization, DNS leak checking, and primary/backup DNS configuration.
- **Emergency Network Kill Switch**: Instant one-tap network cutoff.

**Built-in DNS Profiles:**

| Profile | Purpose |
|---|---|
| **Normal** | Standard balanced filtering |
| **Privacy** | Strict tracker and telemetry blocking |
| **Gaming** | Low-overhead, gaming-oriented DNS configuration |
| **School** | Restricted browsing profile |
| **Strict Offline** | Restrictive local DNS behavior |

### 2. Per-App Network Controls & Automation
Control network access policies per installed Android app:

- **Policies**: `Allow`, `Block All`, `Wi-Fi Only`, `Mobile Only`, `Background Restricted`, plus temporary permissions with configurable expiration timers.
- **Automation**: Scheduled profile switching, Wi-Fi SSID-based profile switching, and Battery Saver mode.
- **Portability & Auditing**: Rule history, audit logs, DNS query history, and full **JSON configuration backup & restore**.

### 3. On-Device Security Scanner
Audits your Android device for risky configurations, sideloaded apps, and malware indicators:

- Installed application and sideloaded APK inspection
- Permission analysis and suspicious permission-combination detection
- Malware endpoint matching against local threat feeds
- Downloads directory scanning and device security configuration checks

### 4. Safe Web — Website Security Auditor
Combines local inspection engines with trusted external security tools:

- **Local Checks**: TLS protocol & certificate validity, HTTPS availability and redirects, HTTP security headers, DNS resolution, common open-port checks, and phishing/malware indicators.
- **Integrated Services**: VirusTotal, Google Safe Browsing, SSL Labs, URLScan.io, ScamAdviser, and the OWASP Cheat Sheet Series.

### 5. On-Device APK Inspector & Multi-DEX Decompiler
Inspect and reverse-engineer Android `.apk` packages directly on your phone:

- APK archive inspection & **Android binary XML (`AndroidManifest.xml`) decoding** (`AxmlDecoder`)
- Permission extraction and native library (`.so`) inventory
- **Multi-DEX parsing, disassembly & decompilation** (`DexDecompiler`, DEX versions `035`–`041`)
- Class and method inspection
- Automated detection of suspicious endpoints, cleartext HTTP URLs, and potential TLS verification bypass patterns

---

## Architecture

Sentinel is written in Java using native Android components. `BlockReachVpnService` runs in a dedicated `:vpn` process to isolate packet/DNS filtering from the UI.

| Component | Responsibility |
|---|---|
| `MainActivity` | Main application interface & navigation |
| `BlockReachVpnService` | Isolated `:vpn` process dual-stack IPv4/IPv6 DNS firewall |
| `FirewallEngine` | Network filtering rules, profiles, and per-app policies |
| `BlockStore` | Domain rules and DNS log persistence |
| `DomainIntelEngine` | Domain intelligence and query categorization |
| `ThreatFeedManager` | Threat intelligence feed synchronization |
| `VpnWatchdogReceiver` | VPN health monitoring and automatic recovery |
| `DeviceScannerEngine` | On-device app, permission, and security configuration scanner |
| `SecurityScanEngine` | Safe Web TLS, header, DNS, and phishing auditor |
| `ApkInspectorEngine` | APK archive, native lib, and endpoint inspection |
| `DexDecompiler` | Multi-DEX parser and decompiler (DEX `035`–`041`) |
| `AxmlDecoder` | Android binary XML manifest decoder |

---

## Threat Intelligence Sources

Sentinel maintains local domain intelligence synced from open public threat feeds (requires an internet connection only during feed sync):

- [URLhaus](https://urlhaus.abuse.ch/)
- [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database)
- [StevenBlack Hosts](https://github.com/StevenBlack/hosts)

---

## Interface & Technical Specs

Built with a custom native Android UI featuring **Carbon Dark** and **Neutral Light** themes, 10 accent color presets, `DM Sans` typography, custom animated dashboard components, and non-intrusive slide-in notification banners.

| Property | Value |
|---|---|
| Application | Sentinel (`sentinel.org`) |
| Version | 3.1 (Build 20) |
| Language | Java (Java 11 compatibility) |
| Minimum Android | Android 7.0 (API 24) |
| Target / Compile SDK | Target API 34 / Compile API 36 |
| Android Gradle Plugin | 9.3.1 |
| Root Required | No (`Android VpnService`) |

---

## Building from Source

### Requirements
- **JDK 17** or newer
- **Android SDK Platform 36**
- **Gradle** compatible with Android Gradle Plugin `9.3.1`

### Build Steps
```bash
git clone https://github.com/busyshubham24-boop/Sentinel-android.git
cd Sentinel-android
gradle assembleDebug
```

For a release build:
```bash
gradle assembleRelease
```

---

## Permissions & Privacy

Sentinel requests Android permissions strictly for local VPN DNS filtering, installed-app inspection, optional storage access (for APK inspection), notifications, and background VPN persistence. Network filtering runs locally via `VpnService`; external requests occur only when syncing public threat feeds or running external Safe Web lookups.

## License

Released under the [MIT License](LICENSE).
