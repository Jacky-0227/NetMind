#!/bin/sh
# NetMind Universal OpenWrt Uninstaller
# Removes binaries, LuCI files, init scripts, and isolated nftables tables.
# Pass --purge to also delete /etc/config/netmind, /etc/netmind/secrets, and /opt/netmind/data.

set -eu

[ "$(id -u)" -eq 0 ] || { echo "Error: please run as root." >&2; exit 1; }
PURGE=0
[ "${1:-}" = "--purge" ] && PURGE=1

echo "==> Stopping NetMind services..."
for svc in netmind netmind-observe; do
  if [ -x "/etc/init.d/$svc" ]; then
    "/etc/init.d/$svc" stop 2>/dev/null || true
    "/etc/init.d/$svc" disable 2>/dev/null || true
    rm -f "/etc/init.d/$svc"
  fi
done

echo "==> Cleaning isolated NetMind nftables tables (fw4/OpenClash/CAKE untouched)..."
nft delete table inet netmind_guard 2>/dev/null || true
nft delete table netdev netmind_v1 2>/dev/null || true

echo "==> Removing NetMind binaries and LuCI Web Console..."
rm -f /usr/bin/netmindd
rm -rf /usr/share/netmind /var/run/netmind /var/run/netmind-observe
rm -f /usr/share/rpcd/ucode/luci.netmind \
      /usr/share/rpcd/acl.d/luci-app-netmind.json \
      /usr/share/luci/menu.d/luci-app-netmind.json \
      /www/luci-static/resources/view/netmind/dashboard.js
rmdir /www/luci-static/resources/view/netmind 2>/dev/null || true

if [ "$PURGE" -eq 1 ]; then
  echo "==> Purging config, secrets, and local SQLite data..."
  rm -f /etc/config/netmind
  rm -rf /etc/netmind /opt/netmind
else
  echo "    Config (/etc/config/netmind) and data (/opt/netmind) preserved."
  echo "    Re-run with --purge to remove them as well."
fi

rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload || true

echo "==> NetMind uninstalled."
