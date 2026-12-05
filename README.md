# Sentinel-android
Sentinel is an open-source Android security toolkit featuring DNS-based ad and threat blocking, device security scanning, website security analysis, and APK reverse engineering. Built with privacy in mind, it combines local security tools with publicly available threat intelligence to help users inspect understand and protect their Android devices.

# Sentinel

Sentinel is an Android security application that combines device security analysis, website auditing, APK inspection, threat intelligence, and local DNS-based network filtering.

The application is designed to operate without root access and uses Android's native APIs for its core functionality.

## Features

### Security Scanner

Scans the device for potentially unsafe configurations and suspicious application behavior.

- Installed application inspection
- Permission analysis
- Detection of suspicious permission combinations
- Sideloaded application analysis
- Malware endpoint matching
- Downloads directory inspection
- Device security configuration checks

### Safe Web

Provides website security analysis through a combination of local inspection engines and external security services.

The built-in auditing engine checks:

- TLS protocol and certificate validity
- HTTPS availability and redirects
- HTTP security headers
- DNS resolution
- Common network port exposure
- Known phishing and malware indicators

Integrated external resources include:

- VirusTotal
- Google Safe Browsing
- SSL Labs
- URLScan.io
- ScamAdviser
- OWASP Cheat Sheet Series

### Network Firewall

Sentinel includes a local DNS-based firewall implemented using Android's `VpnService` API.

It operates without root access and supports IPv4 and IPv6 DNS traffic.

**Features:**
- Domain-based filtering
- Advertisement and tracker blocking
- Malware domain blocking
- Custom allow and block rules
- Wildcard domain rules
- Live DNS query logging
- DNS query categorization
- Primary and backup DNS configuration
- Emergency network kill switch
- DNS leak checking

**DNS profiles:**

| Profile | Purpose |
|---|---|
| Normal | Standard filtering |
| Privacy | Privacy-focused filtering |
| Gaming | Gaming-oriented DNS configuration |
| School | Restricted browsing configuration |
| Strict Offline | Restrictive local DNS behavior |

### Application Controls

Manage network access policies for individual applications.

Available policies:

- Allow
- Block All
- Wi-Fi Only
- Mobile Only
- Background Restricted

Temporary permissions are also supported, with configurable expiration periods.

### Automation and Configuration

Additional network management functionality includes:

- Scheduled profile switching
- Wi-Fi SSID-based profile switching
- Battery Saver mode
- Rule history
- Audit logs
- DNS query history
- JSON configuration backup and restoration

### APK Inspector

An integrated APK inspection engine for examining Android application packages.

Supported analysis includes:

- APK archive inspection
- Android binary manifest decoding
- Permission extraction
- DEX file parsing
- Multi-DEX support
- Class and method inspection
- DEX decompilation and disassembly
- Native library inventory
- Suspicious endpoint detection
- Potential TLS verification bypass indicators
- Cleartext HTTP endpoint detection

The DEX engine supports versions 035–041.

## Architecture

Sentinel is implemented in Java using native Android components.

The VPN service runs in a separate `:vpn` process, isolating network filtering from the main application interface.

The application consists of several independent components:

| Component | Responsibility |
|---|---|
| `MainActivity` | Main application interface |
| `SecurityScanEngine` | Website security auditing |
| `DeviceScannerEngine` | Device and application scanning |
| `ApkInspectorEngine` | APK inspection |
| `DexDecompiler` | DEX parsing and decompilation |
| `AxmlDecoder` | Android binary XML decoding |
| `FirewallEngine` | Network filtering rules and policies |
| `BlockReachVpnService` | VPN-based DNS filtering |
| `BlockStore` | Domain rules and DNS data storage |
| `DomainIntelEngine` | Domain intelligence and categorization |
| `ThreatFeedManager` | Threat feed synchronization |
| `VpnWatchdogReceiver` | VPN recovery and monitoring |

## Threat Intelligence

Sentinel incorporates locally maintained domain intelligence using external threat feeds.

Current sources include:

- [URLhaus](https://urlhaus.abuse.ch/)
- [Phishing.Database](https://github.com/mitchellkrogza/Phishing.Database)
- [StevenBlack Hosts](https://github.com/StevenBlack/hosts)

Threat information is used for domain matching and security analysis.

Feed synchronization requires an internet connection.

## Interface

The application uses a custom native Android interface.

- Carbon Dark and Neutral Light themes
- Ten accent color presets
- DM Sans typography
- Custom dashboard and navigation components
- Animated security dashboard elements
- Custom notification banners

## Technical Information

| Property | Value |
|---|---|
| Application | Sentinel |
| Package ID | `sentinel.org` |
| Version | 3.1 |
| Build | 20 |
| Language | Java |
| Minimum Android | 7.0 (API 24) |
| Target SDK | 34 |
| Compile SDK | 36 |
| Android Gradle Plugin | 9.3.1 |
| Java Compatibility | 11 |
| Root Required | No |
| Network Filtering | Android VpnService |

## Building

### Requirements

- JDK 17 or newer
- Android SDK Platform 36
- Android Gradle Plugin 9.3.1
- Compatible Gradle installation

### Build

Clone the repository:

```bash
git clone <repository-url>
cd <repository-directory>
```

Build the release APK:

```bash
gradle assembleRelease
```

The output APK is generated at:

```text
app/build/outputs/apk/release/app-release.apk
```

The supplied source archive does not include a Gradle Wrapper.

## Permissions and Privacy

Sentinel uses Android permissions for network access, VPN operation, application inspection, storage access, notifications, and background execution.

Some functionality requires additional system permissions or user authorization.

Network filtering is performed through the local VPN service. External threat intelligence feeds and website security services may receive network requests when their respective features are used.

Sentinel does not require root access.

## License

MIT
---

**Sentinel**  
Android Security & Network Management
