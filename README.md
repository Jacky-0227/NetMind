<div align="center">

# NetMind

**Lightweight, Privacy-First Home Network Monitor, Local Threat Detection & AI Diagnostics for OpenWrt**

[![CI](https://github.com/Jacky-0227/NetMind/actions/workflows/ci.yml/badge.svg)](https://github.com/Jacky-0227/NetMind/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-teal.svg)](LICENSE)
[![Go](https://img.shields.io/badge/Go-go.mod-00ADD8?logo=go)](go.mod)
[![OpenWrt](https://img.shields.io/badge/OpenWrt-24.10%20(opkg)%20%7C%2025.12%20(apk)-00B5E2)](scripts/install-openwrt.sh)
[![iOS](https://img.shields.io/badge/iOS-16%2B%20Native%20UIKit-000000?logo=apple)](ios)

English | [简体中文](README_CN.md)

</div>

<p align="center">
  <img src="docs/images/ios-showcase.png" alt="NetMind Native iOS App — Security Center, Incident Forensics, Privacy-Gated AI" width="100%" />
</p>
<p align="center">
  <img src="docs/images/luci-overview.png" alt="NetMind OpenWrt LuCI Web Console" width="100%" />
</p>

---

## Why NetMind?

Most home routers tell you *how fast* your connection is — not *what your devices are actually doing* or *why your game suddenly lags*. Enterprise NDR appliances require heavy servers and upload household telemetry to third-party clouds.

**NetMind** runs directly on your OpenWrt router (NanoPi R4S / R5S, x86 soft-routers, ARM64 boards) in **~20–26 MiB RAM**, with **zero external web CDNs**, a **hard A03 privacy gate** before any optional AI request, a **bilingual LuCI Web Console** (`EN / 中文`), and a **zero-dependency native iOS app** (~245 KB IPA).

### Highlights

- **Ultra-Lightweight & Flash-Friendly**: Single static Go binary + pure-Go SQLite (`~22 MiB` RSS, 60-minute RAM ring buffer, 5-minute batched disk commits, and automatic mount/space write-guard protection).
- **3-Layer Local Security Defense**:
  - **Layer 1 — Local Multi-Feed Threat Intelligence**: Caches & updates 5 free public threat feeds (`FeodoTracker`, `SpamhausDROP`, `EmergingThreats`, `BinaryDefense`, `BlocklistDE`) + custom JSON IOCs **100% locally in router RAM** — never leaks household connections to external reputation APIs.
  - **Layer 2 — Per-Device Behavior Profiling (Delta-Counted & Proxy-Aware)**: Builds independent baselines per device (first seen, online hours, daily upload/download, active hours, 30+ offline-classified service vendors, 30-day new targets). Detects upload spikes (`D02`), connection bursts (`D03`), unusual-port unfamiliar target bursts (`D04`), and true periodic beaconing (`D05`, requiring ≥ 7 separated starts over ≥ 90 min within ±20% interval variance). Correlates `nf_conntrack` with optional OpenClash/Mihomo routes so proxy traffic requires corroboration (`D02`/`S01`) instead of spamming false alarms — while `S01` threat-intel hits remain strictly unexempted.
  - **Layer 3 — Cross-Event Correlation & Controlled Response**: Auto-merges related anomalies within 2 hours (`S02`), presents a 10-field local **Incident Investigation** view, and provides human-confirmed **Temporary Internet Restriction** (15/30/60 min via an isolated `inet netmind_guard` nftables table with kernel auto-expiry — never touches `fw4`, OpenClash, or CAKE, and keeps LAN reachable).
- **Contextual, Privacy-Gated AI Assistant (Reversible Aliasing + A03 Gate)**:
  - Works with **DeepSeek, OpenAI, OpenRouter, or local Ollama** (any OpenAI-compatible Chat Completions endpoint), or 100% offline.
  - **Local Reversible Alias Vault (`v1.1.0`)**: Automatically packs a full desensitized live router snapshot (CPU/RAM/WAN/CAKE, latency probes, OpenClash policy groups & node delays, top active devices, and 24h alerts) using request-scoped placeholders (`[[DEV_1]]`, `[[NODE_1]]`, `[[GRP_1]]`, `[[DST_1]]`), then seamlessly restores real device names, proxy nodes, and target `IP:port` locally before display — **zero off-topic blind guessing, zero raw privacy leakage**.
  - Hard outbound audit (`AuditOutboundJSON`) **blocks any request containing raw IPv4/IPv6 addresses, MAC addresses, domains, URLs, device names, or credentials** before a single byte leaves OpenWrt, plus **100% local destination-list lookup** with one-tap copy.
- **Bilingual Web & Native iOS Experience**:
  - **LuCI Web Console** (`Status → NetMind`): 7 views (Overview, Security, Devices, Routes + optional OpenClash node breakdown, AI Assistant, Reports, Settings) with instant **`EN / 中文`** toggle and browser-local timestamps.
  - **Native iOS App** (`ios/`, pure UIKit, ~245 KB IPA, `EN / 中文`): Layered protection shield Security Center, 7-day risk trend chart, Device Behavior Profiles, 10-field Incident Investigation, multi-turn AI chat, and TOFU TLS certificate pinning.

---

## Architecture

```mermaid
flowchart TD
    Devices["Home Network Devices (LAN / Optional VLANs)"] --> Collector["OpenWrt Collector (netdev nftables + conntrack + iwinfo + optional OpenClash/Mihomo)"]
    Collector --> Perf["Network Performance & CAKE Queue Engine"]
    Collector --> Sec["Security & Anomaly Engine (D01–D05, S01–S02)"]
    Collector --> Profile["Device Behavior Profiler (Delta-Counted)"]
    Sec --> Intel["Local Multi-Feed Threat Intel (RAM · Zero External Lookup)"]
    Perf --> DB["Local SQLite + 60m RAM Ring (Flash-Friendly 5m Batching)"]
    Intel --> DB
    Profile --> DB
    DB --> Web["LuCI Web Console (Unix Socket + rpcd · EN / 中文)"]
    DB --> iOS["Native iOS App (TOFU TLS Pinning · EN / 中文)"]
    DB --> Push["Rich Push Alerts (Bark / ntfy)"]
    DB --> Guard["Controlled Response (Human-Confirmed Timed nftables Block)"]
    DB -. "Sanitized Facts Only (A03 Privacy Gate)" .-> AI["Optional AI Engine (DeepSeek / OpenAI / Ollama)"]
    AI -. "On-Demand Diagnostics" .-> Web
    AI -. "On-Demand Diagnostics" .-> iOS
```

> **Engineering design choice**: Deterministic local rules and SQLite directly power the Web UI, iOS app, and push alerts with zero latency. Cloud/local AI runs strictly on-demand behind the A03 privacy gate, and controlled restriction (`netmind_guard`) is **never** triggered automatically by AI.

---

## Quick Start (OpenWrt)

Download the release package for your router architecture from [Releases](https://github.com/Jacky-0227/NetMind/releases) (`aarch64_generic` for NanoPi R4S/R5S/Raspberry Pi, `x86_64` for x86 routers, `arm_cortex-a7` for ARMv7).

### Option A — OpenWrt 25.12+ (`apk`) & Universal Tarball (Recommended)

OpenWrt 25.12 replaced `opkg` with `apk`. The universal `.tar.gz` bundle works identically on **both OpenWrt 25.12 (`apk`) and OpenWrt 24.10 (`opkg`)**, auto-installs dependencies, allocates a collision-free `netmind` UID/GID, and preserves existing configs on upgrade:

```sh
tar -xzf netmind-1.0.0-aarch64_generic.tar.gz
cd netmind-1.0.0-aarch64_generic
sh install-openwrt.sh
```

To uninstall later (preserving config/data unless `--purge` is passed):

```sh
/usr/share/netmind/uninstall.sh          # keep /etc/config/netmind & /opt/netmind
/usr/share/netmind/uninstall.sh --purge  # remove everything
```

### Option B — OpenWrt 24.10 (`opkg` `.ipk` packages)

```sh
opkg update
opkg install curl jq ca-bundle openssl-util
opkg install netmind_1.0.0_aarch64_generic.ipk luci-app-netmind_1.0.0_all.ipk
```

Open LuCI → **Status → NetMind**. NetMind auto-detects standard OpenWrt (`eth0` + `br-lan`) out of the box, defaults to `UTC` (configurable via `/etc/config/netmind`), and allows customizing HTTP 204 latency probes (`probe_domestic_url` / `probe_overseas_url`).

### Optional: Configure AI Provider (DeepSeek / OpenAI / OpenRouter / Ollama)

Store your API key in a `0600` secret file (never inside UCI config):

```sh
mkdir -p /etc/netmind/secrets && chmod 700 /etc/netmind/secrets
printf '%s\n' 'sk-your-api-key' > /etc/netmind/secrets/ai.key
chown netmind:netmind /etc/netmind/secrets/ai.key && chmod 600 /etc/netmind/secrets/ai.key
```

Edit `/etc/config/netmind` to pick your `base_url` & `model`, then enable live summaries:

```sh
uci set netmind.ai.allow_live_summaries='1'
uci commit netmind
/etc/init.d/netmind restart
```

### Optional: Pair the Native iOS App

Run the least-privilege pairing helper on OpenWrt:

```sh
/usr/share/netmind/pair-mobile.sh
```

It prints a one-line LAN pairing URI with your router IP, random token, and TLS leaf SHA-256 fingerprint:

```text
netmind://192.168.1.1/<48-hex-token>/<64-hex-cert-sha256>
```

Install `NetMind-1.0.0-unsigned.ipa` via AltStore, SideStore, TrollStore, or Xcode, tap **Pair Gateway**, and paste the URI. See [docs/IOS_BUILD.md](docs/IOS_BUILD.md) for details.

---

## Building from Source

```sh
# 1. Run full test suite (includes A03 privacy gate, delta sampling & threat intel tests)
go vet ./...
go test -race -count=1 ./...

# 2. Cross-compile for ARM64 OpenWrt & build both .ipk and universal .tar.gz
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o dist/netmindd ./cmd/netmindd
CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags='-s -w' -o dist/netmind-evidence ./cmd/netmind-evidence
python3 scripts/build-ipk.py \
  --version 1.0.0 --arch aarch64_generic \
  --binary dist/netmindd --evidence dist/netmind-evidence \
  --out dist --tarball
```

For the native iOS app, see [docs/IOS_BUILD.md](docs/IOS_BUILD.md).

---

## Related Projects

- **[openwrt-asuswrt-vlan-gateway](https://github.com/Jacky-0227/openwrt-asuswrt-vlan-gateway)** — Companion router architecture: SSID-as-Policy multi-VLAN trunking (`Direct` / `Proxy` / `Game`), OpenWrt `fw4`/nftables TProxy hardening, and sub-millisecond CAKE QoS on NanoPi R4S. NetMind natively monitors its VLANs, CAKE queues, and OpenClash/Mihomo routing without modifying a single firewall rule.

## Privacy & Security

Read [docs/PRIVACY_AND_SECURITY.md](docs/PRIVACY_AND_SECURITY.md) for the complete threat model, A03 outbound sanitization specification, least-privilege process split (`netmind` vs. `netmind-observe`), and timed nftables guard safeguards.

## License

Released under the [MIT License](LICENSE) © 2026 [Jacky-0227](https://github.com/Jacky-0227).
