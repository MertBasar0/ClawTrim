#!/usr/bin/env bash
# Run inside lab/isolated. No arguments runs the original disposable scope probes.
# --test / --terminal / --dashboard FD / --unused start a fresh local OpenClaw lab.
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
branch=/history
case "$#" in
  0) branch='' ;;
  1)
    [[ "$1" = --test || "$1" = --unused || ( "$1" = --terminal && -t 0 && -t 1 ) ]] || exit 2
    ;;
  2)
    [[ "$1" =~ ^--dashboard(-exit|-expiry)?$ && "$2" =~ ^[1-9][0-9]*$ && "$2" -ge 3 && -S "/proc/self/fd/$2" ]] || exit 2
    # Reserve fd 9 for the host channel before acquiring the lab lock on fd 8.
    if [[ "$2" != 9 ]]; then
      channel=$2
      exec 9>&"$channel"
      exec {channel}>&-
    fi
    set -- "$1" 9
    ;;
  *) exit 2 ;;
esac

prepare_scope() {
  exec 8>"$LAB/check.lock"
  flock -n 8 || { echo "Another ClawTrim experiment is running"; exit 1; }
  docker info >/dev/null
  python3 -B - "$branch" <<'PY_PORTS'
import socket, sys
for port in ([27670, 21434] if sys.argv[1] else [27670]):
    with socket.socket() as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", port))
        s.listen()
PY_PORTS
  parent=$LAB
  scratch=$(mktemp -d /tmp/ct-grant.XXXXXXXX)
  export SINGLE_ID="${scratch##*/}"
  export CLAWTRIM_LAB="$scratch$branch/clawtrim-lab" OPENSHELL_GATEWAY=clawtrim
  mkdir -p "$CLAWTRIM_LAB"
  for pkg in node_modules tools os9; do ln -s "$parent/$pkg" "$CLAWTRIM_LAB/$pkg"; done
  source lab/env.sh
  [[ "$LAB" = "$scratch$branch/clawtrim-lab" && "$OPENCLAW_STATE_DIR" = "$LAB/home/.openclaw" ]]
  SCOPE_NET="ct-scope-$(openssl rand -hex 6)"
  export SCOPE_NET
}

# Give only the task access to the private dashboard channel.
prepare_scope 9>&-
exec python3 -B -m lab.scope_guard "$parent" "$@"
