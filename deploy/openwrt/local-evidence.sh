#!/bin/sh
# Entry point for a trusted local filter. No downloader and no network actions.
set -eu
umask 077
bin=/usr/share/netmind/netmind-evidence
list=/etc/netmind/indicators.json
run=/var/run/netmind-observe
case ${1:-} in
 install-list)
  test "$#" = 2
  test -f "$2"
  test "$(wc -c <"$2")" -le 2097152
  tmp=$(mktemp /etc/netmind/.indicators.XXXXXX)
  trap 'rm -f "$tmp"' EXIT
  cp "$2" "$tmp"
  chmod 600 "$tmp"
  echo '[]' | "$bin" -list "$tmp" >/dev/null
  mv "$tmp" "$list"
  ;;
 publish)
  test "$#" = 1
  test -d "$run"
  tmp=$(mktemp "$run/.evidence.XXXXXX")
  trap 'rm -f "$tmp"' EXIT
  if [ -e "$list" ];then
   "$bin" -list "$list" >"$tmp"
  else
   "$bin" >"$tmp"
  fi
  chown root:netmind "$tmp"
  chmod 640 "$tmp"
  mv "$tmp" "$run/evidence.json"
  ;;
 *) echo "usage: local-evidence.sh install-list LOCAL_FILE | publish < LOCAL_EVENTS" >&2;exit 2;;
esac
