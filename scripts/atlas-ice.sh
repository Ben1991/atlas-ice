#!/usr/bin/env bash
# atlas-ice: small helper for day-to-day use.
set -uo pipefail
PREFIX=/opt/atlas-ice
UNITS=(atlas-ice-tarpit atlas-ice-shell atlas-ice-brain atlas-ice-lures)
OPTIONAL_UNITS=(atlas-ice-galah atlas-ice-gopot atlas-ice-redirect)
need_root() { [ "$(id -u)" -eq 0 ] || { echo "Run with sudo."; exit 1; }; }

case "${1:-help}" in
  status)
    echo "ATLAS//ICE $(cat $PREFIX/current/VERSION 2>/dev/null || echo '?')"
    for u in "${UNITS[@]}"; do
      printf '  %-28s %s\n' "$u" "$(systemctl is-active "$u")"
    done
    for u in "${OPTIONAL_UNITS[@]}"; do
      if systemctl is-enabled --quiet "$u" 2>/dev/null || systemctl is-active --quiet "$u" 2>/dev/null; then
        printf '  %-28s %s\n' "$u" "$(systemctl is-active "$u")"
      fi
    done
    for u in crowdsec crowdsec-firewall-bouncer; do
      printf '  %-28s %s\n' "$u" "$(systemctl is-active "$u")"
    done
    printf '  %-28s %s\n' "auto-update" "$(systemctl is-enabled atlas-ice-update.timer 2>/dev/null)"
    command -v cscli >/dev/null && echo "  active bans: $(cscli decisions list -o raw 2>/dev/null | tail -n +2 | grep -c . || true)"
    ;;
  logs)
    svc="${2:-brain}"; journalctl -u "atlas-ice-$svc" -f -n 50 ;;
  unban)
    need_root; [ -n "${2:-}" ] || { echo "Usage: atlas-ice unban IP"; exit 1; }
    cscli decisions delete --ip "$2" ;;
  bans)
    need_root; cscli decisions list ;;
  restart)
    need_root; rc=0
    for u in "${UNITS[@]}" "${OPTIONAL_UNITS[@]}"; do
      if systemctl is-enabled --quiet "$u" 2>/dev/null; then systemctl restart "$u" || rc=1; fi
    done
    exit "$rc" ;;
  update)
    need_root; "$PREFIX/current/scripts/update.sh" --force ;;
  reconfigure)
    need_root; bash "$PREFIX/current/install.sh" ;;
  password)
    need_root; grep -E '^DASH_PASS=' /etc/atlas-ice/secrets.env | cut -d= -f2- ;;
  uninstall)
    need_root; shift; bash "$PREFIX/current/uninstall.sh" "$@" ;;
  report)
    need_root
    getv() { grep -E "^$1=" "$2" 2>/dev/null | tail -1 | cut -d= -f2-; }
    listen="$(getv LISTEN /etc/atlas-ice/atlas-ice.env)"; listen="${listen:-127.0.0.1:8090}"
    user="$(getv DASH_USER /etc/atlas-ice/atlas-ice.env)"; user="${user:-admin}"
    pass="$(getv DASH_PASS /etc/atlas-ice/secrets.env)"
    if [ "${2:-}" = "now" ]; then
      curl -fsS -X POST -H "X-Atlas: 1" -u "$user:$pass" "http://$listen/api/weekly/now"
    else
      curl -fsS -u "$user:$pass" "http://$listen/api/weekly/latest.md" || echo "No weekly report yet: the first one is written on Monday. Try: sudo atlas-ice report now"
    fi ;;
  perimeter)
    need_root
    case "${2:-show}" in
      show|ok) python3 -I "$PREFIX/current/scripts/perimeter.py" "${2:-show}" ;;
      *) echo "Usage: atlas-ice perimeter [ok]"; exit 1 ;;
    esac ;;
  report-token)
    need_root
    S=/etc/atlas-ice/secrets.env
    tok="$(openssl rand -hex 32 2>/dev/null || head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
    if grep -qE '^REPORT_TOKEN=' "$S"; then
      sed -i "s/^REPORT_TOKEN=.*/REPORT_TOKEN=$tok/" "$S"
    else
      echo "REPORT_TOKEN=$tok" >> "$S"
    fi
    systemctl restart atlas-ice-brain
    echo "$tok" ;;
  token)
    need_root
    S=/etc/atlas-ice/secrets.env
    case "${2:-}" in
      new)
        tok="$(openssl rand -hex 32 2>/dev/null || head -c32 /dev/urandom | od -An -tx1 | tr -d ' \n')"
        hash="$(printf %s "$tok" | sha256sum | cut -d' ' -f1)"
        [ "${#tok}" -eq 64 ] && [ "${#hash}" -eq 64 ] || { echo "Could not make a token."; exit 1; } ;;
      revoke) tok=""; hash="" ;;
      *) echo "Usage: atlas-ice token new|revoke"; exit 1 ;;
    esac
    # only the hash is kept: the token itself is shown once, here
    cp -p "$S" "$S.new" && { grep -v '^READ_TOKEN_SHA256=' "$S"; echo "READ_TOKEN_SHA256=$hash"; } > "$S.new" && mv "$S.new" "$S" \
      || { rm -f "$S.new"; echo "Could not save it in $S."; exit 1; }
    systemctl restart atlas-ice-brain
    if [ -n "$tok" ]; then echo "$tok"; else echo "Revoked: the read-only token no longer works."; fi ;;
  version)
    cat "$PREFIX/current/VERSION" ;;
  *)
    cat <<'HELP'
Usage: atlas-ice <command>
  status        services, auto-update and active bans
  logs [svc]    follow logs: brain (default), tarpit, shell, lures
  bans          list active bans               (sudo)
  unban IP      remove a ban                   (sudo)
  restart       restart the traps and the brain (sudo)
  update        update now from GitHub         (sudo)
  reconfigure   run the setup questions again  (sudo)
  password      show the dashboard password    (sudo)
  perimeter     changes, logins and certificates of the real systems (sudo)
  perimeter ok  "it was me": mark those changes as seen (sudo)
  report [now]  last weekly report, or this week so far (sudo)
  report-token  new read-only token for the weekly reports (sudo)
  token new     new read-only token for a few numbers; the old one stops working (sudo)
  token revoke  turn that token off             (sudo)
  uninstall     remove ATLAS//ICE (--purge also deletes logs and data) (sudo)
HELP
    ;;
esac
