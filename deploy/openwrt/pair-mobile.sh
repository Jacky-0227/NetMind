#!/bin/sh
# Create a dedicated least-privilege rpcd account for the NetMind iOS app
# and print a one-line TOFU pairing URI (including your router's TLS SHA-256 fingerprint).
set -eu
umask 077

[ -f /usr/share/rpcd/acl.d/luci-app-netmind.json ] || {
  echo "Error: luci-app-netmind ACL not found. Install luci-app-netmind first." >&2
  exit 1
}

lan_ip=$(uci -q get network.lan.ipaddr 2>/dev/null || echo "192.168.1.1")
cert_fp=""
if [ -r /etc/uhttpd.crt ] && command -v openssl >/dev/null 2>&1; then
  cert_fp=$(openssl x509 -in /etc/uhttpd.crt -outform der 2>/dev/null | openssl dgst -sha256 | awk '{print tolower($NF)}')
fi

rotate=0
[ "${1:-}" = "--rotate" ] && rotate=1

if [ "$rotate" -eq 0 ] && { uci -q get rpcd.netmind_mobile >/dev/null || uci show rpcd | grep -q "username='netmind-mobile'"; }; then
  echo "Existing netmind-mobile account found (pass --rotate to generate a new token)."
  [ -n "$cert_fp" ] && echo "Router TLS SHA-256 fingerprint: $cert_fp"
  exit 0
fi

[ -z "$(uci changes rpcd)" ] || { echo "Save pending rpcd edits first."; exit 1; }
token=$(openssl rand -hex 24)
hash=$(printf '%s' "$token" | openssl passwd -6 -stdin)
case "$hash" in '$6$'*) ;; *) echo "Failed to hash password"; exit 1;; esac

uci -q delete rpcd.netmind_mobile || true
uci set rpcd.netmind_mobile=login
uci set rpcd.netmind_mobile.username=netmind-mobile
uci set rpcd.netmind_mobile.password="$hash"
uci add_list rpcd.netmind_mobile.read=luci-app-netmind
uci add_list rpcd.netmind_mobile.read=luci-app-netmind-ai
uci add_list rpcd.netmind_mobile.write=luci-app-netmind-ai
uci commit rpcd
/etc/init.d/rpcd reload

echo "=== NetMind iOS Pairing URI (keep private, paste once into NetMind iOS) ==="
if [ -n "$cert_fp" ]; then
  echo "netmind://${lan_ip}/${token}/${cert_fp}"
else
  echo "netmind://${lan_ip}/${token}"
fi
