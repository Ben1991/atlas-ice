#!/usr/bin/env bash
# Keeps the CrowdSec allowlist in step with ALLOWLIST (dynamic-DNS hostnames are
# re-resolved every run) and makes sure the firewall bouncer's rules survive a
# Plesk firewall reload. Run by atlas-ice-sync.timer every 5 minutes.
set -uo pipefail
. "${ATLAS_ETC:-/etc/atlas-ice}/atlas-ice.env"
DATA="${ATLAS_DATA:-/var/lib/atlas-ice}"
LAST="$DATA/allowlist.synced"
NAMES="$DATA/allowlist.names"  # "name address", one line for each address a name last had
LIST=atlas-ice

want=()
names=()
IFS=',' read -ra entries <<< "${ALLOWLIST:-}"
for e in "${entries[@]}"; do
  e="$(echo "$e" | tr -d '[:space:]')"; [ -z "$e" ] && continue
  if [[ "$e" =~ ^[0-9a-fA-F:.]+(/[0-9]+)?$ ]]; then
    want+=("$e")
  else
    found="$(getent ahosts "$e" | awk '{print $1}' | sort -u)"
    if [ -z "$found" ]; then
      # no answer says nothing about the address: keep the last ones this name had
      if [ -f "$NAMES" ]; then found="$(awk -v n="$e" '$1 == n {print $2}' "$NAMES")"
      # first run after an update from a version that did not note the names
      elif [ -f "$LAST" ]; then found="$(grep -vxF -f <(tr -d ' \t' <<< "$ALLOWLIST" | tr ',' '\n') "$LAST")"; fi
    fi
    while read -r ip; do [ -n "$ip" ] && want+=("$ip") && names+=("$e $ip"); done <<< "$found"
  fi
done

if cscli allowlists --help >/dev/null 2>&1; then
  cscli allowlists create "$LIST" -d "ATLAS//ICE: never ban these" >/dev/null 2>&1 || true
  for ip in "${want[@]}"; do
    cscli allowlists add "$LIST" "$ip" >/dev/null 2>&1 || true
    if [[ "$ip" == */* ]]; then cscli decisions delete --range "$ip" >/dev/null 2>&1 || true
    else cscli decisions delete --ip "$ip" >/dev/null 2>&1 || true; fi
  done
  if [ -f "$LAST" ]; then
    while read -r old; do
      [ -z "$old" ] && continue
      printf '%s\n' "${want[@]}" | grep -qxF "$old" || cscli allowlists remove "$LIST" "$old" >/dev/null 2>&1 || true
    done < "$LAST"
  fi
  printf '%s\n' "${want[@]}" > "$LAST"
  if t="$(mktemp "$DATA/.allow-XXXXXX")"; then  # made readable by root only
    [ "${#names[@]}" -eq 0 ] || printf '%s\n' "${names[@]}" > "$t"
    mv -f "$t" "$NAMES"
  fi
else
  echo "This CrowdSec version has no allowlists: update CrowdSec (apt upgrade crowdsec)." >&2
fi

# Plesk rewrites iptables when its firewall rules are applied: put the bouncer back.
if systemctl is-active --quiet crowdsec-firewall-bouncer; then
  if ! iptables -S INPUT 2>/dev/null | grep -qi crowdsec; then
    echo "CrowdSec rules missing from INPUT: restarting the firewall bouncer"
    systemctl restart crowdsec-firewall-bouncer
  fi
fi
# ...and the NAT rules that put the mail/FTP decoys on the real ports
if systemctl is-active --quiet atlas-ice-redirect; then
  if ! iptables -t nat -S PREROUTING 2>/dev/null | grep -q atlas-ice-redirect; then
    echo "Mail/FTP redirect rules missing: restarting atlas-ice-redirect"
    systemctl restart atlas-ice-redirect
  fi
fi
# The Black ICE around ICE City ripples with what the firewall stops: leave the total where
# the brain can read it. Numbers only, no addresses.
if n=$({ iptables -nvxL; ip6tables -nvxL; } 2>/dev/null | awk '/crowdsec/ && $3 == "DROP" { n += $1; ok = 1 } END { if (!ok) exit 1; printf "%d", n }'); then
  D="${WALL_DIR:-/run/atlas-ice-wall}"
  install -d -m 0755 "$D" && echo "$(date +%s) $n" > "$D/.stopped" && chmod 0644 "$D/.stopped" && mv "$D/.stopped" "$D/stopped"
fi
exit 0
