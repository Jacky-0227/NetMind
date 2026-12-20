#!/bin/sh
# NetMind Universal OpenWrt Installer
# Compatible with both OpenWrt 24.10 (opkg) and OpenWrt 25.12+ (apk).
# Preserves existing /etc/config/netmind and /etc/netmind/secrets/ on upgrade.

set -eu

SCRIPT_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
ROOT_DIR="${1:-$SCRIPT_DIR}"
if [ -d "$ROOT_DIR/rootfs" ]; then
  STAGE="$ROOT_DIR/rootfs"
else
  STAGE="$ROOT_DIR"
fi

[ "$(id -u)" -eq 0 ] || { echo "Error: please run as root on your OpenWrt router." >&2; exit 1; }
[ -f "$STAGE/usr/bin/netmindd" ] || { echo "Error: netmindd binary not found in $STAGE/usr/bin/netmindd" >&2; exit 1; }

echo "==> Checking runtime dependencies (curl, jq, ca-bundle, openssl-util)..."
missing=""
for bin in curl jq openssl; do
  command -v "$bin" >/dev/null 2>&1 || missing="$missing $bin"
done
if [ -n "$missing" ]; then
  if command -v apk >/dev/null 2>&1; then
    echo "Installing missing packages via apk..."
    apk update && apk add curl jq ca-bundle openssl-util || true
  elif command -v opkg >/dev/null 2>&1; then
    echo "Installing missing packages via opkg..."
    opkg update && opkg install curl jq ca-bundle openssl-util || true
  else
    echo "Warning: missing$missing — please install curl, jq, ca-bundle, and openssl-util." >&2
  fi
fi

echo "==> Creating least-privilege netmind service user/group..."
pick_free_id() {
  id_num=655
  while grep -qE "^[^:]+:[^:]*:${id_num}:" /etc/passwd /etc/group 2>/dev/null; do
    id_num=$((id_num + 1))
  done
  echo "$id_num"
}

if ! grep -q '^netmind:' /etc/group 2>/dev/null; then
  GID_VAL=$(pick_free_id)
  echo "netmind:x:${GID_VAL}:netmind" >> /etc/group
else
  GID_VAL=$(awk -F: '$1=="netmind"{print $3; exit}' /etc/group)
fi

if ! grep -q '^netmind:' /etc/passwd 2>/dev/null; then
  UID_VAL="$GID_VAL"
  if grep -qE "^[^:]+:[^:]*:${UID_VAL}:" /etc/passwd 2>/dev/null; then
    UID_VAL=$(pick_free_id)
  fi
  echo "netmind:x:${UID_VAL}:${GID_VAL}:NetMind:/var/run/netmind:/bin/false" >> /etc/passwd
fi

echo "==> Stopping running NetMind services (if any)..."
[ -x /etc/init.d/netmind ] && /etc/init.d/netmind stop 2>/dev/null || true
[ -x /etc/init.d/netmind-observe ] && /etc/init.d/netmind-observe stop 2>/dev/null || true

echo "==> Installing NetMind binaries, scripts, and LuCI Web Console..."
mkdir -p /usr/bin /usr/share/netmind /etc/init.d /etc/config \
  /etc/netmind/secrets /opt/netmind/data /opt/netmind/data/backups \
  /var/run/netmind /var/run/netmind-observe

cp "$STAGE/usr/bin/netmindd" /usr/bin/netmindd.new
chmod 755 /usr/bin/netmindd.new
mv -f /usr/bin/netmindd.new /usr/bin/netmindd

for f in netmind-evidence observe.sh pair-mobile.sh local-evidence.sh netmind.nft; do
  if [ -f "$STAGE/usr/share/netmind/$f" ]; then
    cp "$STAGE/usr/share/netmind/$f" "/usr/share/netmind/$f"
    case "$f" in
      *.nft) chmod 644 "/usr/share/netmind/$f" ;;
      *) chmod 755 "/usr/share/netmind/$f" ;;
    esac
  fi
done

for svc in netmind netmind-observe; do
  if [ -f "$STAGE/etc/init.d/$svc" ]; then
    cp "$STAGE/etc/init.d/$svc" "/etc/init.d/$svc"
    chmod 755 "/etc/init.d/$svc"
  fi
done

if [ ! -f /etc/config/netmind ] && [ -f "$STAGE/etc/config/netmind" ]; then
  cp "$STAGE/etc/config/netmind" /etc/config/netmind
  chmod 644 /etc/config/netmind
else
  echo "    Preserving existing /etc/config/netmind"
fi

# Install LuCI Web UI if present in bundle
if [ -f "$STAGE/usr/share/rpcd/ucode/luci.netmind" ]; then
  mkdir -p /usr/share/rpcd/ucode /usr/share/rpcd/acl.d /usr/share/luci/menu.d /www/luci-static/resources/view/netmind
  cp "$STAGE/usr/share/rpcd/ucode/luci.netmind" /usr/share/rpcd/ucode/luci.netmind
  chmod 755 /usr/share/rpcd/ucode/luci.netmind
  cp "$STAGE/usr/share/rpcd/acl.d/luci-app-netmind.json" /usr/share/rpcd/acl.d/luci-app-netmind.json
  chmod 644 /usr/share/rpcd/acl.d/luci-app-netmind.json
  cp "$STAGE/usr/share/luci/menu.d/luci-app-netmind.json" /usr/share/luci/menu.d/luci-app-netmind.json
  chmod 644 /usr/share/luci/menu.d/luci-app-netmind.json
  cp "$STAGE/www/luci-static/resources/view/netmind/dashboard.js" /www/luci-static/resources/view/netmind/dashboard.js
  chmod 644 /www/luci-static/resources/view/netmind/dashboard.js
fi

# Also keep uninstall script on router for convenience
if [ -f "$ROOT_DIR/uninstall-openwrt.sh" ]; then
  cp "$ROOT_DIR/uninstall-openwrt.sh" /usr/share/netmind/uninstall.sh
  chmod 755 /usr/share/netmind/uninstall.sh
fi

chmod 700 /etc/netmind/secrets
if [ ! -f /etc/netmind/secrets/identity.salt ]; then
  openssl rand -hex 32 > /etc/netmind/secrets/identity.salt
  chmod 600 /etc/netmind/secrets/identity.salt
fi
chown -R netmind:netmind /etc/netmind/secrets /opt/netmind /var/run/netmind 2>/dev/null || true

echo "==> Enabling and starting services..."
/etc/init.d/netmind-observe enable || true
/etc/init.d/netmind enable || true
/etc/init.d/netmind-observe restart || true
/etc/init.d/netmind restart || true

rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/* 2>/dev/null || true
[ -x /etc/init.d/rpcd ] && /etc/init.d/rpcd reload || true

echo "==> NetMind installed! Open LuCI -> Status -> NetMind."
echo "    Optional iOS pairing: /usr/share/netmind/pair-mobile.sh"
