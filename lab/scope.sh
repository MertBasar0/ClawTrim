#!/usr/bin/env bash
# Run inside lab/isolated. No arguments runs the original disposable scope probes.
# --test / --terminal / --dashboard FD also start a fresh local OpenClaw agent.
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
branch=/history
case "$#" in
  0) branch='' ;;
  1)
    [[ "$1" = --test || ( "$1" = --terminal && -t 0 && -t 1 ) ]] || exit 2
    ;;
  2)
    [[ "$1" = --dashboard && "$2" =~ ^[1-9][0-9]*$ && "$2" -ge 3 && -S "/proc/self/fd/$2" ]] || exit 2
    # Reserve fd 9 for the host channel before acquiring the lab lock on fd 8.
    if [[ "$2" != 9 ]]; then
      channel=$2
      exec 9>&"$channel"
      exec {channel}>&-
    fi
    set -- --dashboard 9
    ;;
  *) exit 2 ;;
esac

archive_transcript() {
  local db="$OPENCLAW_STATE_DIR/agents/clawtrim/agent/openclaw-agent.sqlite"
  [[ -e "$db" ]] || return 0
  # Include committed WAL data. Retain no keys, gateway or other OpenClaw state.
  python3 -B - "$db" "$parent/single/$SINGLE_ID" <<'PY_DB'
from contextlib import closing
from pathlib import Path
import sqlite3, sys

db, folder = map(Path, sys.argv[1:])
if db.resolve() != db or folder.resolve() != folder:
    raise RuntimeError("Unexpected transcript path")
folder.mkdir(mode=0o700, parents=True, exist_ok=False)
with closing(sqlite3.connect(db.as_uri() + "?mode=ro", uri=True)) as src, \
     closing(sqlite3.connect(folder / db.name)) as dst:
    src.backup(dst)
    if dst.execute("PRAGMA quick_check").fetchall() != [("ok",)]:
        raise RuntimeError("Invalid transcript archive")
print("Local transcript", folder / db.name)
PY_DB
}

cleanup() {
  local rc=$? failed=0
  trap - EXIT
  set +e
  exec 9>&-
  if [[ -n "$model" ]]; then
    kill -TERM "$model" 2>/dev/null
    wait "$model"
    # Wait for any independent policy rollback before closing the lab.
    flock -w 150 "$LAB/lease.lock" true || failed=1
    archive_transcript || failed=1
  fi
  if [[ -n "$agent" && -s "$LAB/gw.pid" ]]; then
    if openshell sandbox get "$agent" -o json >/dev/null 2>&1; then
      openshell sandbox delete "$agent" || failed=1
    fi
  fi
  if [[ -s "$LAB/gw.pid" ]]; then
    pid=$(cat "$LAB/gw.pid")
    if [[ "$(readlink "/proc/$pid/exe")" = "$(realpath "$LAB/os9/bin/openshell-gateway")" &&
          "$(readlink "/proc/$pid/cwd")" = "$LAB" ]]; then
      kill -TERM "$pid" || failed=1
    else
      echo "Could not confirm ownership of temporary gateway" >&2; failed=1
    fi
  fi
  for cid in "$mcpid" "$grafid"; do
    [[ -n "$cid" ]] || continue
    docker stop -t 8 "$cid" >/dev/null || failed=1
  done
  if [[ -n "$netid" ]]; then docker network rm "$netid" >/dev/null || failed=1; fi
  if [[ $failed != 0 ]]; then echo "Check scoped lab cleanup $scratch" >&2; exit 1; fi
  # The private gateway state, including its throwaway TLS files, lives only
  # under the mktemp directory. Evidence is saved separately in the checkout.
  [[ "$scratch" =~ ^/tmp/ct-grant\.[a-zA-Z0-9]{8}$ && "$LAB" = "$scratch$branch/clawtrim-lab" ]] || exit 1
  rm -rf -- "$scratch" || exit 1
  echo "Disposable services stopped · $SCOPE_NET"
  exit "$rc"
}

start_scope_lab() {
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
  netid='' grafid='' mcpid='' agent='' model=''
  trap cleanup EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM
  if [[ -n "$branch" ]]; then
    bash lab/model.sh > "$LAB/model.log" 2>&1 8>&- &
    model=$!
  fi
  netid=$(docker network create --internal "$SCOPE_NET")
  [[ "$(docker network inspect -f '{{.Internal}}' "$netid")" = true ]]
  grafana=grafana/grafana@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2
  mcp=grafana/mcp-grafana@sha256:e01df3c489fd9efcc93c768b0bcc6db7d4884e2b814bd64a7c61f97f8249d67b
  grafid=$(docker create --rm --pull never --name "$SCOPE_NET-grafana" --network "$SCOPE_NET" \
    -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Editor \
    -e GF_SECURITY_ADMIN_PASSWORD="$(openssl rand -hex 30)" -e GF_ANALYTICS_REPORTING_ENABLED=false \
    -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -e GF_PLUGINS_PREINSTALL_DISABLED=true "$grafana")
  docker cp lab/datasources.yaml "$grafid:/etc/grafana/provisioning/datasources/clawtrim.yaml"
  docker start "$grafid" >/dev/null
  ipfmt='{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
  graf=$(docker inspect -f "$ipfmt" "$grafid")
  ip=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1])+1)' "$graf")
  mcpid=$(docker run -d --rm --pull never --name "$SCOPE_NET-mcp" --network "$SCOPE_NET" \
    -e GRAFANA_URL="http://$graf:3000" -e DO_NOT_TRACK=1 "$mcp" \
    -t streamable-http --address 0.0.0.0:8000 --allowed-hosts "$ip:8000,$ip")
  [[ "$(docker inspect -f "$ipfmt" "$mcpid")" = "$ip" ]]
  for _ in {1..60}; do
    if curl -fs --max-time 3 "http://$graf:3000/api/health" >/dev/null; then break; fi
    sleep 1
  done
  curl -fsS --max-time 5 "http://$graf:3000/api/health"
  echo
  install -m 600 lab/base.yaml "$LAB/base.yaml"
  bash lab/run.sh --gateway-only 8>&-
  agent=$(node lab/backend.mjs --agent)
  [[ "$agent" =~ ^oc-[a-z0-9]+$ ]]
  node lab/backend.mjs --bootstrap 8>&-
  [[ "$(cat "$LAB/agent-name")" = "$agent" ]]
  if [[ -n "$branch" ]]; then
    kill -0 "$model"
    curl -fsS --max-time 240 http://127.0.0.1:21434/api/generate -H 'Content-Type: application/json' \
      -d '{"model":"gpt-oss:20b","stream":false,"options":{"num_ctx":16384}}' > "$LAB/warmup.json"
    kill -0 "$model"
  fi
}

# Do not pass the private dashboard socket to Docker, Ollama or the gateway.
start_scope_lab 9>&-
if [[ -z "$branch" ]]; then
  python3 -Bu -m lab.scope_run
else
  flock --no-fork "$LAB/lease.lock" python3 -Bu -m lab.single_run "$@"
fi
