#!/bin/bash
# gpuwatch: a dedicated account for the hub on one machine, with the collector locked.
#
# The hub hands this file out with its own key, address and checksum filled in (Manage machines ->
# "Dedicated account" shows the command). Run on the machine, with sudo:
#
#   sudo bash gpuwatch-account.sh install --origin <hub address> --code <download code> [--same-host]
#       create the account the hub signs in as, put the collector in its home (downloaded from the hub and
#       checked against the hub's checksum) and authorize the hub's key to start that collector and nothing else
#   sudo bash gpuwatch-account.sh update --origin <hub address> --code <download code> [--account <name>] [--signed-updates]
#       after a gpuwatch update: replace the collector on a machine that already has it, and nothing else (no
#       account, SSH key or sudo rule is touched). The dashboard makes one command that does this on every machine
#       --signed-updates (also for install): from now on this machine takes a newer collector from the hub by itself,
#       but only one signed with the gpuwatch release key. Undo: delete .gpuwatch/update-key in the account's home
#   sudo bash gpuwatch-account.sh cleanup
#       once the hub signs in with the new account: take the hub's key away from every other account on this
#       machine (and, on a Mac, the old powermetrics rule)
#   sudo bash gpuwatch-account.sh status
#       show what is in place, change nothing
#
# Linux and macOS. Safe to run again. On TrueNAS, create the account in the TrueNAS web page first.
set -euo pipefail

ACCOUNT="${GPUW_ACCOUNT:-__ACCOUNT__}"
HUB_IP="${GPUW_HUB_IP-__HUB_IP__}"
PUBKEY="${GPUW_PUBKEY:-__PUBKEY__}"
SHA256="${GPUW_SHA256:-__SHA256__}"
SIGNERS='__SIGNERS__'                # the release key, as an ssh-keygen "allowed signers" line (it has " in it)
SIGNERS="${GPUW_SIGNERS:-$SIGNERS}"
SIGNED=""
ORIGIN="${GPUW_ORIGIN:-}"            # the hub's address as this machine reaches it, e.g. https://gpuwatch.example
CODE="${GPUW_CODE:-}"                # the short-lived download code from the dashboard
SAME_HOST="${GPUW_SAME_HOST:-}"      # 1 on the machine the hub itself runs on (Docker connects from 172.16.0.0/12)
MODE="${1:-}"; [ $# -gt 0 ] && shift
while [ $# -gt 0 ]; do
  case "$1" in
    --origin) ORIGIN="${2:-}"; shift 2 ;;
    --code) CODE="${2:-}"; shift 2 ;;
    --account) ACCOUNT="${2:-}"; shift 2 ;;
    --same-host) SAME_HOST=1; shift ;;
    --signed-updates) SIGNED=1; shift ;;
    *) echo "gpuwatch-account: unknown option $1" >&2; exit 1 ;;
  esac
done
ORIGIN="${ORIGIN%/}"
POWERMETRICS='/usr/bin/powermetrics --samplers gpu_power\,thermal -i 1000 -n 1'

say()  { printf '  %s\n' "$*"; }
die()  { printf 'gpuwatch-account: %s\n' "$*" >&2; exit 1; }
mac()  { [ "$(uname -s)" = Darwin ]; }
have() { id "$ACCOUNT" >/dev/null 2>&1; }
home_of() { if mac; then dscl . -read "/Users/$1" NFSHomeDirectory 2>/dev/null | awk '{print $2}'; else getent passwd "$1" | cut -d: -f6; fi; }
sha_of() { python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1],"rb").read()).hexdigest())' "$1"; }

[ "$(id -u)" = 0 ] || die "run it with sudo"
command -v python3 >/dev/null || die "python3 is not installed on this machine"
case "$PUBKEY" in ssh-*\ *gpuwatch-hub) ;; *) die "the hub's public key is not filled in: get this file from the hub (Manage machines)" ;; esac
case "$ACCOUNT" in ""|_*|-*|*[!A-Za-z0-9._-]*) die "no usable account name" ;; esac
truenas() { [ -e /usr/bin/midclt ] || [ -e /usr/local/bin/midclt ]; }

create_account() {
  if have; then say "account $ACCOUNT already exists"; return; fi
  truenas && die "this is TrueNAS: create the account $ACCOUNT in its web page first (SSH access only, a home folder on a pool), then run this again"
  if mac; then
    # an ordinary (non-admin) account with a random password nobody knows, hidden from the login window
    sysadminctl -addUser "$ACCOUNT" -fullName "gpuwatch collector" -shell /bin/bash -home "/Users/$ACCOUNT" \
                -password "$(openssl rand -base64 30)" >/dev/null 2>&1 || true
    have || die "could not create the account (sysadminctl)"
    createhomedir -c -u "$ACCOUNT" >/dev/null 2>&1 || true
    dscl . -create "/Users/$ACCOUNT" IsHidden 1
    # Remote Login set to "only these users": let this one in
    if dscl . -read /Groups/com.apple.access_ssh >/dev/null 2>&1; then
      dseditgroup -o edit -a "$ACCOUNT" -t user com.apple.access_ssh
    fi
  else
    useradd --create-home --user-group --shell /bin/bash --comment "gpuwatch collector" "$ACCOUNT"
    usermod -p '*' "$ACCOUNT"          # no password at all: key sign-in only
  fi
  say "created account $ACCOUNT (no admin rights, no usable password)"
}

download_collector() {   # $1: where to put it. Checked against the hub's checksum
  [ -n "$ORIGIN" ] && [ -n "$CODE" ] || die "--origin and --code are needed to download the collector: copy the whole command from the dashboard"
  curl -fsS -H "Authorization: Bearer $CODE" "$ORIGIN/collector.py" -o "$1" || { rm -f "$1"; die "could not download the collector from $ORIGIN (the code in the command is good for an hour: copy a fresh one)"; }
  [ "$(sha_of "$1")" = "$SHA256" ] || { rm -f "$1"; die "the downloaded collector does not match the hub's checksum; nothing was changed"; }
}

# The account owns ~/.gpuwatch, so root must not write through it: a link planted there would lead anywhere. The
# file is handed over on stdin and the account itself puts it in place, in one step.
put_collector() {        # $1: the checked file, $2: the account's home
  (cd / && sudo -u "$ACCOUNT" -H sh -c 'umask 077 && mkdir -p "$1/.gpuwatch" && cat > "$1/.gpuwatch/new.py" && mv -f "$1/.gpuwatch/new.py" "$1/.gpuwatch/gpuwatch.py"' sh "$2") < "$1" \
    || die "could not write the collector in $2/.gpuwatch"
}

accept_signed() {        # $1: the account's home
  [ -n "$SIGNED" ] || return 0
  [ -n "$SIGNERS" ] || die "this hub has no release key, so there are no signed updates"
  command -v ssh-keygen >/dev/null || die "signed updates need ssh-keygen (OpenSSH 8.1 or newer) on this machine"
  printf '%s\n' "$SIGNERS" | (cd / && sudo -u "$ACCOUNT" -H sh -c 'umask 077 && cat > "$1/.gpuwatch/update-key.new" && mv -f "$1/.gpuwatch/update-key.new" "$1/.gpuwatch/update-key"' sh "$1") \
    || die "could not write $1/.gpuwatch/update-key"
  say "this machine now accepts signed updates from the hub"
}

restart_collector() {    # a collector that is running keeps its old code; the hub starts the new one within seconds
  pkill -u "$ACCOUNT" -f 'gpuwatch\.py --stream --installed' 2>/dev/null || true
}

update_collector() {
  local h tmp; have || die "there is no account $ACCOUNT on this machine"
  h="$(home_of "$ACCOUNT")"
  [ -f "$h/.gpuwatch/gpuwatch.py" ] || die "$ACCOUNT has no collector on this machine: run install first"
  if [ "$(sha_of "$h/.gpuwatch/gpuwatch.py")" = "$SHA256" ]; then say "the collector is already the hub's"; accept_signed "$h"; restart_collector; return; fi
  tmp="$(mktemp)"; download_collector "$tmp"; put_collector "$tmp" "$h"; rm -f "$tmp"
  self_test; accept_signed "$h"; restart_collector
  say "collector updated"
}

install_collector() {
  local h tmp; h="$(home_of "$ACCOUNT")"; [ -d "$h" ] || die "$ACCOUNT has no home folder ($h)"
  tmp="$(mktemp)"; download_collector "$tmp"
  install -d -m 700 -o "$ACCOUNT" "$h/.gpuwatch" "$h/.ssh"
  install -m 600 -o "$ACCOUNT" "$tmp" "$h/.gpuwatch/gpuwatch.py"; rm -f "$tmp"
  # the hub's key: only from the hub, no terminal, no forwarding, and only this command
  local from=""
  [ -n "$HUB_IP" ] && from="from=\"$HUB_IP${SAME_HOST:+,172.16.0.0/12}\","
  local line="${from}restrict,command=\"python3 \$HOME/.gpuwatch/gpuwatch.py --stream --installed --interval 1\" $PUBKEY"
  touch "$h/.ssh/authorized_keys"
  grep -v 'gpuwatch-hub$' "$h/.ssh/authorized_keys" > "$h/.ssh/authorized_keys.new" || true
  printf '%s\n' "$line" >> "$h/.ssh/authorized_keys.new"
  mv "$h/.ssh/authorized_keys.new" "$h/.ssh/authorized_keys"
  chown "$ACCOUNT" "$h/.ssh/authorized_keys"; chmod 600 "$h/.ssh/authorized_keys"
  say "collector installed in $h/.gpuwatch and the hub's key authorized for it"
  if mac; then
    printf '%s ALL=(root) NOPASSWD: %s\n' "$ACCOUNT" "$POWERMETRICS" > /etc/sudoers.d/gpuwatch-gpuw.new
    chmod 440 /etc/sudoers.d/gpuwatch-gpuw.new
    if visudo -cf /etc/sudoers.d/gpuwatch-gpuw.new >/dev/null; then mv /etc/sudoers.d/gpuwatch-gpuw.new /etc/sudoers.d/gpuwatch-gpuw; say "GPU power readings allowed for $ACCOUNT (that one powermetrics command only)"
    else rm -f /etc/sudoers.d/gpuwatch-gpuw.new; say "WARNING: the powermetrics rule was not accepted; GPU clock/power will show N/A"; fi
  fi
}

self_test() {
  local h out; h="$(home_of "$ACCOUNT")"
  out="$(cd / && sudo -u "$ACCOUNT" -H python3 "$h/.gpuwatch/gpuwatch.py" --stream --installed --interval 1 </dev/null 2>/dev/null | head -n 1 || true)"
  case "$out" in *'"installed": true'*) say "test run as $ACCOUNT: OK ($(printf '%s' "$out" | python3 -c 'import json,sys; j=json.load(sys.stdin); print(j.get("kind"), "/", len(j.get("gpus") or []), "GPU(s)")'))" ;;
                 *) die "the collector did not run as $ACCOUNT" ;; esac
  if ! mac && command -v sshd >/dev/null 2>&1; then
    if sshd -T 2>/dev/null | grep -qiE '^(allowusers|allowgroups) '; then
      say "NOTE: sshd on this machine only lets listed accounts in (AllowUsers/AllowGroups): add $ACCOUNT there"
    fi
  fi
}

others_with_key() {   # authorized_keys files of other accounts that still hold the hub's key
  local f
  for f in /root/.ssh/authorized_keys /var/root/.ssh/authorized_keys /home/*/.ssh/authorized_keys /Users/*/.ssh/authorized_keys; do
    [ -f "$f" ] || continue
    [ "$f" = "$(home_of "$ACCOUNT")/.ssh/authorized_keys" ] && continue
    grep -q 'gpuwatch-hub$' "$f" && printf '%s\n' "$f"
  done
  return 0
}

case "$MODE" in
  install)
    echo "gpuwatch: dedicated account on $(hostname)"
    create_account; install_collector; self_test; accept_signed "$(home_of "$ACCOUNT")"; restart_collector
    say "done. If another account here still holds the hub's key, it keeps it until you run: sudo bash $0 cleanup"
    ;;
  update)
    echo "gpuwatch: updating the collector on $(hostname)"
    update_collector
    ;;
  cleanup)
    echo "gpuwatch: removing the hub's key from other accounts on $(hostname)"
    have && [ -f "$(home_of "$ACCOUNT")/.gpuwatch/gpuwatch.py" ] || die "run install first"
    found=0
    for f in $(others_with_key); do
      found=1
      cp -p "$f" "$f.before-gpuw"
      grep -v 'gpuwatch-hub$' "$f.before-gpuw" > "$f" || true
      say "removed from $f (the old file is kept as $f.before-gpuw)"
    done
    [ "$found" = 1 ] || say "no other account had it"
    if mac && [ -f /etc/sudoers.d/gpuwatch ]; then rm -f /etc/sudoers.d/gpuwatch; say "removed the old powermetrics rule (/etc/sudoers.d/gpuwatch)"; fi
    ;;
  status)
    echo "gpuwatch on $(hostname):"
    if have; then h="$(home_of "$ACCOUNT")"; say "account $ACCOUNT: yes, home $h"
      if [ -f "$h/.gpuwatch/gpuwatch.py" ]; then [ "$(sha_of "$h/.gpuwatch/gpuwatch.py")" = "$SHA256" ] && say "collector: installed, matches the hub" || say "collector: installed, but NOT the hub's version"; else say "collector: not installed"; fi
      [ -f "$h/.gpuwatch/update-key" ] && say "signed updates from the hub: accepted" || say "signed updates from the hub: not accepted"
      grep -q 'gpuwatch-hub$' "$h/.ssh/authorized_keys" 2>/dev/null && say "hub key for $ACCOUNT: yes" || say "hub key for $ACCOUNT: no"
    else say "account $ACCOUNT: no"; fi
    o="$(others_with_key)"; [ -n "$o" ] && say "other accounts still holding the hub's key: $(echo $o)" || say "other accounts holding the hub's key: none"
    ;;
  *) die "usage: sudo bash $0 install | update | cleanup | status" ;;
esac
