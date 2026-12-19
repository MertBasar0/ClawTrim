#!/usr/bin/env bash
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
if [[ -s "$LAB/name" || -s "$LAB/agent-name" ]] && [[ ! -s "$LAB/gw.pid" || ! -e /proc/$(cat "$LAB/gw.pid")/exe ]]; then
  bash lab/run.sh --gateway-only
fi
exec 9>"$LAB/run.lock"
flock -n 9 || exit 1
export OPENSHELL_GATEWAY=clawtrim
if [[ -f "$LAB/gw.pid" && -e /proc/$(cat "$LAB/gw.pid")/exe ]]; then
  pid=$(cat "$LAB/gw.pid")
  [[ "$(readlink "/proc/$pid/exe")" = "$LAB/os9/bin/openshell-gateway" ]]
  openshell status | grep -F 'https://127.0.0.1:27670'
  for scope in agent-name name; do
    [[ -s "$LAB/$scope" ]] || continue
    n=$(cat "$LAB/$scope")
    if [[ "$scope" = agent-name ]]; then
      [[ "$n" = "$(node lab/backend.mjs --agent)" ]]
    else
      [[ "$n" = oc-b479664fa5e5c873 ]]
    fi
    if ! openshell sandbox get "$n" -o json | grep -qi '"phase": "stopped"'; then openshell sandbox stop "$n"; fi
  done
  kill -TERM "$pid"
fi
for c in clawtrim-mcp clawtrim-grafana; do
  docker container inspect "$c" >/dev/null 2>&1 || continue
  [[ "$(docker inspect -f '{{.HostConfig.NetworkMode}}' "$c")" = clawtrim-test ]]
  docker stop "$c"
done
