# Contributing to NetMind

Thank you for your interest in contributing to NetMind!

## Core Principles

All pull requests should preserve NetMind's core guarantees:

1. **Zero privacy leakage (A03)**: Never add raw IPs, domains, MACs, hostnames, or secrets to cloud AI payloads. All AI changes must pass `go test ./internal/assistant/...`.
2. **Router-friendly footprint**: Keep RAM low (`< 64 MiB` target on OpenWrt) and avoid frequent flash/SD writes outside the 5-minute batch flush.
3. **Non-intrusive networking**: Never modify OpenWrt `fw4`, OpenClash, CAKE, or DNS configs automatically.
4. **Zero external web CDNs**: LuCI assets must remain self-contained for offline/LAN-only administration.

## Local Development Checks

```bash
go vet ./...
go test -count=1 ./...
python3 -m unittest discover -s tools
node --check deploy/openwrt/luci-app-netmind/www/luci-static/resources/view/netmind/dashboard.js
sh -n deploy/openwrt/observe.sh
```
