# Privacy & Security Architecture

NetMind is engineered from the ground up for **private home networks** where router telemetry is deeply sensitive.

## 1. Zero-Leak Outbound Privacy Gate (A03)

Whenever optional cloud AI analysis is triggered (strictly manually — refreshing dashboards or charts never calls any model):

1. Raw user text, hostnames, LAN IP addresses, destination IP addresses, domains, MAC addresses, SSIDs, and raw connection logs **never leave your OpenWrt router**.
2. `internal/assistant/service.go` builds a strictly allowlisted `SanitizedPayload` containing only anonymous subject aliases (`A`, `WAN`, `GATEWAY`, `PATH_DOMESTIC`, `PATH_OVERSEAS`) and numeric / categorical telemetry.
3. Before any HTTP request is created, `AuditOutboundJSON` (`internal/assistant/privacy.go`) runs regex & structural checks and **hard-blocks** the request if any IPv4, IPv6, MAC address, URL, domain name, API token, or prompt-injection directive is detected.
4. Redirects are disabled on AI HTTP clients so `Authorization` headers can never be leaked cross-origin.

## 2. 100% Local Threat Intelligence

- Public IP/CIDR blocklists (`FeodoTracker`, `SpamhausDROP`, `EmergingThreats`, `BinaryDefense`, `BlocklistDE`) are downloaded directly to router storage and matched **in local RAM**.
- NetMind **never** queries external IP/domain reputation APIs (e.g., VirusTotal / AbuseIPDB) with your household's live visited targets.

## 3. Process Isolation & Least Privilege

- `netmindd` runs as an **unprivileged user (`netmind`)** and listens solely on a local Unix domain socket (`/var/run/netmind/agent.sock`). No TCP port is exposed on LAN or WAN.
- `luci.netmind` (`rpcd` ucode plugin) communicates only over that Unix socket with strict parameter sanitization and separate read/write ACLs (`luci-app-netmind` vs. `luci-app-netmind-ai`).
- `netmind-observe` runs as a tiny fixed-source shell loop collecting nftables byte counters, conntrack summaries, DHCP leases, and optional local Mihomo stats. It accepts zero arbitrary commands from the web or mobile UI.

## 4. Controlled Security Response Safeguards (`netmind_guard`)

Temporary internet blocking is **strictly opt-in and human-confirmed** (never triggered by AI):

- Uses a completely isolated nftables table (`table inet netmind_guard`) — never modifies OpenWrt `fw4`, OpenClash, or CAKE qdisc rules.
- Blocks only external internet traffic (`ip daddr != RFC1918/multicast`) so LAN management and local communication remain intact.
- Refuses to block gateway addresses (`.1`), network (`.0`), broadcast (`.255`), or non-LAN IPs.
- Enforces Linux kernel nftables `flags timeout` (`5–120 min`): even if `netmindd` stops or crashes, the kernel automatically lifts the block when the timer expires.
- When no device is restricted, `table inet netmind_guard` is removed cleanly from the kernel.

## 5. iOS TOFU TLS Certificate Pinning

- The iOS app communicates exclusively over HTTPS `/ubus` with the dedicated least-privilege `netmind-mobile` rpcd login (no OpenWrt `root` password is ever stored on the phone).
- During pairing, the router's `uhttpd` leaf certificate SHA-256 fingerprint is pinned on the device (`Keychain` + `UserDefaults`). Any subsequent unexpected certificate change is rejected.
