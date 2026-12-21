#!/usr/bin/env bash
# Run inside lab/isolated. Keep the study's HOME, gateway DB and workspace closed.
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
branch=interactive
case "$#" in
  0) [[ -t 0 && -t 1 ]] || { echo "Use a host terminal for the approval prompt."; exit 2; } ;;
  1) [[ "$1" = --test ]] || exit 2; branch=integration ;;
  2)
    [[ "$1" = --dashboard && "$2" =~ ^[1-9][0-9]*$ && "$2" -ge 3 && -S "/proc/self/fd/$2" ]] || exit 2
    # Relocate before opening check.lock. Never leak this endpoint into a service.
    branch=dashboard
    if [[ "$2" != 9 ]]; then
      channel=$2
      exec 9>&"$channel"
      exec {channel}>&-
    fi
    set -- --dashboard 9
    ;;
  *) exit 2 ;;
esac

cleanup() {
  exec 9>&-
  kill "$model" 2>/dev/null || true
  wait "$model" 2>/dev/null || true
  # A killed owner can leave a live watchdog finishing its rollback.
  flock -w 150 "$LAB/lease.lock" true || echo "Watchdog timeout. Stopping the isolated lab." >&2
  bash lab/stop.sh
}

start_history_lab() {
  exec 8>"$LAB/check.lock"
  flock -n 8 || { echo "Another lab check is running"; exit 1; }
  parent=$LAB
  export CLAWTRIM_LAB="$parent/$branch/history/clawtrim-lab"
  mkdir -p "$CLAWTRIM_LAB"
  [[ "$(realpath "$CLAWTRIM_LAB")" = "$CLAWTRIM_LAB" ]]
  for pkg in node_modules tools; do
    if [[ ! -e "$CLAWTRIM_LAB/$pkg" ]]; then ln -s "$parent/$pkg" "$CLAWTRIM_LAB/$pkg"; fi
    [[ "$(realpath "$CLAWTRIM_LAB/$pkg")" = "$parent/$pkg" ]]
  done
  if [[ ! -d "$CLAWTRIM_LAB/os9" ]]; then cp -a "$parent/os9" "$CLAWTRIM_LAB/os9"; fi
  source lab/env.sh
  [[ "$LAB" = "$parent/$branch/history/clawtrim-lab" && "$OPENCLAW_STATE_DIR" = "$LAB/home/.openclaw" ]]
  export OPENSHELL_GATEWAY=clawtrim
  # The pinned containers and ports are reserved for one experiment at a time.
  docker info >/dev/null
  for c in clawtrim-grafana clawtrim-mcp; do
    if docker container inspect "$c" >/dev/null 2>&1; then
      [[ "$(docker inspect -f '{{.State.Running}} {{.HostConfig.NetworkMode}}' "$c")" = "false clawtrim-test" ]]
    fi
  done
  python3 -B - <<'PY'
import socket
for port in (21434, 27670):
    with socket.socket() as s:
        if s.connect_ex(("127.0.0.1", port)) == 0:
            raise SystemExit(f"Lab port {port} is busy")
PY
  bash lab/model.sh > "$LAB/model.log" 2>&1 8>&- &
  model=$!
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  bash lab/run.sh --prepare 8>&-
  kill -0 "$model"
  curl -fsS --max-time 240 http://127.0.0.1:21434/api/generate -H 'Content-Type: application/json' \
    -d '{"model":"gpt-oss:20b","stream":false,"options":{"num_ctx":16384}}' > "$LAB/warmup.json"
  kill -0 "$model"
}

# Close the monitor socket for all setup commands, including both long-lived services.
start_history_lab 9>&-
flock --no-fork "$LAB/lease.lock" python3 -Bu -m lab.history_run "$@"
