#!/bin/sh
# NetMind OpenWrt Observer — non-intrusive local telemetry + opt-in kernel-timed guard.
# Auto-detects standard OpenWrt (br-lan) or optional multi-VLAN zones from /etc/config/netmind.
set -u
umask 027
mkdir -p /var/run/netmind-observe
cd /var/run/netmind-observe || exit 1
trap 'exit 0' INT TERM
last=0
guard_sig=""

discover_zones() {
  zones=$(uci -q get netmind.collector.lan_zones 2>/dev/null || true)
  if [ -n "$zones" ]; then
    printf '%s\n' "$zones" | tr ' ' '\n'
    return
  fi
  # Auto-detect standard OpenWrt LAN interface & subnet
  lan_dev=$(uci -q get network.lan.device 2>/dev/null || echo "br-lan")
  lan_ip=$(uci -q get network.lan.ipaddr 2>/dev/null || true)
  if [ -z "$lan_ip" ]; then
    lan_ip=$(ip -4 -o addr show dev "$lan_dev" 2>/dev/null | awk '{print $4; exit}' | cut -d/ -f1)
  fi
  if [ -n "$lan_ip" ]; then
    prefix=$(printf '%s' "$lan_ip" | awk -F. '{printf "%s.%s.%s.0/24", $1, $2, $3}')
    echo "${lan_dev}:${prefix}:LAN"
  else
    echo "br-lan:192.168.1.0/24:LAN"
  fi
}

ensure_nft_counters() {
  if nft list table netdev netmind_v1 >/dev/null 2>&1; then
    return 0
  fi
  {
    echo "table netdev netmind_v1 {"
    idx=0
    for spec in $(discover_zones); do
      dev=$(printf '%s' "$spec" | cut -d: -f1)
      cidr=$(printf '%s' "$spec" | cut -d: -f2)
      zname=$(printf '%s' "$spec" | cut -d: -f3 | tr -cd 'A-Za-z0-9_')
      [ -n "$dev" ] && [ -n "$cidr" ] || continue
      [ -n "$zname" ] || zname="LAN${idx}"
      ip link show dev "$dev" >/dev/null 2>&1 || continue
      cat <<EOF
  set up_${zname} { type ipv4_addr; flags dynamic,timeout; timeout 2h; size 256; }
  chain observe_up_${zname} {
    type filter hook ingress device "${dev}" priority -300;
    ip saddr ${cidr} update @up_${zname} { ip saddr timeout 2h counter };
  }
  set dn_${zname} { type ipv4_addr; flags dynamic,timeout; timeout 2h; size 256; }
  chain observe_dn_${zname} {
    type filter hook egress device "${dev}" priority 300;
    ip daddr ${cidr} update @dn_${zname} { ip daddr timeout 2h counter };
  }
EOF
      idx=$((idx + 1))
    done
    echo "}"
  } > /var/run/netmind-observe/netmind.nft.gen
  nft -f /var/run/netmind-observe/netmind.nft.gen 2>/dev/null || return 1
}

lan_ifnames_nft() {
  discover_zones | cut -d: -f1 | sort -u | awk 'BEGIN{s=""} {s = s (s?", ":"") "\"" $1 "\""} END{print s}'
}

sync_guard() {
  gf="/var/run/netmind/guard.json"
  now_g=$(date +%s)
  if [ ! -r "$gf" ]; then
    if [ "$guard_sig" != "empty" ]; then
      nft delete table inet netmind_guard 2>/dev/null || true
      guard_sig="empty"
    fi
    return
  fi
  entries=$(jq -r --argjson now "$now_g" '
    (.entries // [])[]
    | select((.ip // "") | test("^(192\\.168\\.|10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)[0-9.]+$"))
    | select((.ip // "") | test("\\.(0|1|255)$") | not)
    | ((.until_s // 0) - $now) as $ttl
    | select($ttl >= 10 and $ttl <= 7200)
    | "\(.ip) timeout \($ttl)s"
  ' "$gf" 2>/dev/null | paste -sd ',' -)
  if [ -z "$entries" ]; then
    if [ "$guard_sig" != "empty" ]; then
      nft delete table inet netmind_guard 2>/dev/null || true
      guard_sig="empty"
    fi
    return
  fi
  if [ "$entries" != "$guard_sig" ]; then
    iflist=$(lan_ifnames_nft)
    [ -n "$iflist" ] || iflist='"br-lan"'
    nft -f - <<EOF 2>/dev/null || true
table inet netmind_guard
delete table inet netmind_guard
table inet netmind_guard {
  set blocked_ipv4 {
    type ipv4_addr
    flags timeout
    elements = { $entries }
  }
  chain prerouting {
    type filter hook prerouting priority -150; policy accept;
    iifname { $iflist } ip saddr @blocked_ipv4 ip daddr != { 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 224.0.0.0/4, 255.255.255.255 } counter drop
  }
}
EOF
    guard_sig="$entries"
  fi
}

while :; do
  sync_guard
  ensure_nft_counters || { sleep 30; continue; }
  now=$(date +%s)
  : >next
  for spec in $(discover_zones); do
    dev=$(printf '%s' "$spec" | cut -d: -f1)
    cidr=$(printf '%s' "$spec" | cut -d: -f2)
    zname=$(printf '%s' "$spec" | cut -d: -f3 | tr -cd 'A-Za-z0-9_')
    [ -n "$dev" ] && [ -n "$cidr" ] && echo "zone $dev $cidr ${zname:-LAN}" >>next
  done
  nft -j list table netdev netmind_v1 2>/dev/null | jq -r '[.nftables[].set? | select(.)] | .[] | .name as $n | .elem[]?.elem | ["byte",$n,.val,.counter.bytes] | @tsv' >>next 2>/dev/null || true
  [ -r /tmp/dhcp.leases ] && awk -v now="$now" '$1==0||$1>now {print "lease",$3,tolower($2),$4}' /tmp/dhcp.leases >>next
  ip -4 neigh show | awk '$4=="lladdr" && $6!~/FAILED|INCOMPLETE/ {print "neigh",$1,tolower($5),$6,$3}' >>next

  # Native OpenWrt Wi-Fi client discovery (optional, via iwinfo)
  if command -v iwinfo >/dev/null 2>&1; then
    for wdev in $(iwinfo 2>/dev/null | awk '/ESSID:/{print $1}'); do
      echo "ap $wdev" >>next
      iwinfo "$wdev" assoclist 2>/dev/null | awk -v d="$wdev" '/^[0-9A-Fa-f]{2}:/{print "wifi",tolower($1),d}' >>next
    done
  fi

  # External connection summary from Linux conntrack (local-only, excludes private & Fake-IP ranges)
  if [ -r /proc/net/nf_conntrack ]; then
    awk '
      $1=="ipv4" && ($3=="tcp" || $3=="udp") {
        proto=$3; src=""; dst=""; sport=""; dport=""; tx=0; rx=0; bcnt=0;
        for (i=5; i<=NF; i++) {
          if (src=="" && substr($i,1,4)=="src=") src=substr($i,5);
          else if (dst=="" && substr($i,1,4)=="dst=") dst=substr($i,5);
          else if (sport=="" && substr($i,1,6)=="sport=") sport=substr($i,7);
          else if (dport=="" && substr($i,1,6)=="dport=") dport=substr($i,7);
          else if (substr($i,1,6)=="bytes=") {
            bcnt++;
            if (bcnt==1) tx=substr($i,7)+0;
            else if (bcnt==2) rx=substr($i,7)+0;
          }
        }
        if (src ~ /^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.)/ && dst != "" && dst !~ /^(192\.168\.|10\.|172\.(1[6-9]|2[0-9]|3[01])\.|127\.|169\.254\.|224\.|255\.|198\.1[89]\.|100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.)/) {
          k = src "\t" dst "\t" dport "\t" proto;
          if (sport!="" && ucnt[k]<64) sports[k]=sports[k] (sports[k]=="" ? "" : ",") sport;
          utx[k] += tx; urx[k] += rx; ucnt[k]++;
        }
      }
      END {
        n=0;
        for (k in ucnt) {
          printf "flow\t%s\t%.0f\t%.0f\t%d\t%s\n", k, utx[k], urx[k], ucnt[k], sports[k];
          n++; if (n >= 300) break;
        }
      }
    ' /proc/net/nf_conntrack >>next 2>/dev/null || true
  fi

  # Optional OpenClash / Mihomo local API integration (generic policy groups)
  oc_cfg=$(uci -q get openclash.config.config_path 2>/dev/null || true)
  y=""
  [ -n "$oc_cfg" ] && y="/etc/openclash/$(basename "$oc_cfg")"
  if [ -n "$y" ] && [ -r "$y" ]; then
    auth=$(awk '/^secret: / {gsub(/["\047\r]/,"",$2); print "Authorization: Bearer "$2;exit}' "$y")
    oc_port=$(awk '/^external-controller:/ {sub(/^.*:/,"",$2); gsub(/["\047\r]/,"",$2); print $2; exit}' "$y")
    [ -n "$oc_port" ] || oc_port=9090
    printf '%s\n' "$auth" |
      curl -fs --noproxy '*' --max-time 3 --max-filesize 4194304 -H @- "http://127.0.0.1:${oc_port}/connections" 2>/dev/null |
      jq -r 'select(has("connections")) | "core ok", ((.connections // [])[] | select((.metadata.sourceIP // "") | test("^(192\\.168\\.|10\\.|172\\.(1[6-9]|2[0-9]|3[01])\\.)")) | ["link",.metadata.sourceIP,(.metadata.type // "TCP"),((.chains // [])[-1] // "OTHER"),(if ((.chains // [])|index("DIRECT")) then "DIRECT" elif ((.chains // [])|index("REJECT")) then "REJECT" elif ((.chains // [])|length)>0 then "PROXY" else "UNKNOWN" end),((.chains // [])[0] // "UNKNOWN"),(.upload // 0),(.download // 0),(.metadata.destinationIP // ""),(.metadata.destinationPort // ""),(.metadata.host // ""),((.metadata.network // .metadata.type // "tcp")|ascii_downcase),(.metadata.sourcePort // "")]|@tsv)' >>next 2>/dev/null || true
    printf '%s\n' "$auth" |
      curl -fs --noproxy '*' --max-time 3 --max-filesize 1048576 -H @- "http://127.0.0.1:${oc_port}/proxies" 2>/dev/null |
      jq -r 'select(.proxies|type=="object") | .proxies as $p | $p | to_entries[] | select(.value.type=="Selector" or .value.type=="URLTest" or .value.type=="Fallback" or .value.type=="LoadBalance") | select(.key != "GLOBAL") | (.value.now // "") as $now | select($now != "") | ["proxy",.key,.value.type,$now,(($p[$now].history // [])[-1].delay // -1)] | @tsv' >>next 2>/dev/null || true
  fi

  if pidof dnsmasq >/dev/null 2>&1; then
    echo "services ok" >>next
  fi
  if [ -f /etc/netmind/secrets/probe.enabled ] || [ -f /etc/netmind/probe.enabled ]; then
    if [ "$((now-last))" -ge 270 ] || [ "$now" -lt "$last" ]; then
      dns=0; fake=0; pingms=-1
      timeout 3 nslookup example.com 127.0.0.1:53 2>/dev/null | awk '/^Address: / && $2 !~ /^127\./{a=1} END{exit !a}' && dns=1
      gw=$(ip -4 route show default | awk '/default via/{print $3;exit}')
      if [ -n "$gw" ]; then
        val=$(ping -c 1 -W 1 "$gw" 2>/dev/null | awk -F'/' '/^round-trip/{print $4+0}')
        [ -z "$val" ] || pingms=$val
      fi
      last=$now
    fi
    echo "reference $last $dns $fake $pingms" >>next
  fi
  heat=$(awk '{sum+=$1} END{print sum+0}' /sys/class/thermal/cooling_device*/cur_state 2>/dev/null || echo -1)
  oom=$(logread -l 500 2>/dev/null | grep -Eic 'oom-kill:|out of memory: killed process' || echo 0)
  echo "health ${heat:--1} $oom" >>next
  echo "time $now" >>next
  chown root:netmind next 2>/dev/null || true
  chmod 640 next && mv -f next state
  for _ in 1 2 3 4 5 6 7; do
    sleep 4 &
    wait $!
    sync_guard
  done
done
