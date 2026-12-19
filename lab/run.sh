#!/usr/bin/env bash
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
exec 9>"$LAB/run.lock"
flock -n 9 || { echo "ClawTrim is already running"; exit 1; }
[[ "$(openshell --version)" = "openshell 0.1.9" ]]
gw=https://127.0.0.1:27670
if [[ ! -e "$LAB/gw.pid" ]] || ! kill -0 "$(cat "$LAB/gw.pid")" 2>/dev/null; then
  nohup bash lab/gateway.sh > "$LAB/gateway.log" 2>&1 </dev/null 9>&- &
fi
export OPENSHELL_GATEWAY=clawtrim
for _ in {1..40}; do
  if [[ -f "$XDG_CONFIG_HOME/openshell/gateways/clawtrim/mtls/tls.crt" ]]; then
    if [[ ! -f "$XDG_CONFIG_HOME/openshell/gateways/clawtrim/metadata.json" ]]; then
      env -u OPENSHELL_GATEWAY openshell gateway add "$gw" --local --name clawtrim || true
    fi
    if openshell status 2>/dev/null | grep -q 'Status: Connected'; then break; fi
  fi
  sleep .25
done
openshell status | grep -F "$gw"
if [[ "${1:-}" = "--gateway-only" ]]; then exit 0; fi
if ! docker network inspect clawtrim-test >/dev/null 2>&1; then docker network create --internal clawtrim-test; fi
[[ "$(docker network inspect -f '{{.Internal}}' clawtrim-test)" = true ]]
grafana=grafana/grafana@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2
mcp=grafana/mcp-grafana@sha256:e01df3c489fd9efcc93c768b0bcc6db7d4884e2b814bd64a7c61f97f8249d67b
if ! docker container inspect clawtrim-grafana >/dev/null 2>&1; then
  docker create --name clawtrim-grafana --network clawtrim-test -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Editor -e GF_SECURITY_ADMIN_PASSWORD="$(openssl rand -hex 30)" -e GF_ANALYTICS_REPORTING_ENABLED=false -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -e GF_PLUGINS_PREINSTALL_DISABLED=true "$grafana"
fi
check_container(){
  local expected
  expected=$(docker image inspect -f '{{.Id}}' "$2")
  [[ "$(docker inspect -f '{{.Image}} {{.HostConfig.NetworkMode}}' "$1")" = "$expected clawtrim-test" ]]
  if [[ "$(docker inspect -f '{{.State.Running}}' "$1")" != true ]]; then docker start "$1"; fi
}
if [[ "$(docker inspect -f '{{.State.Running}}' clawtrim-grafana)" != true ]]; then
  [[ "$(docker inspect -f '{{.Image}} {{.HostConfig.NetworkMode}}' clawtrim-grafana)" = "$(docker image inspect -f '{{.Id}}' "$grafana") clawtrim-test" ]]
  docker cp lab/datasources.yaml clawtrim-grafana:/etc/grafana/provisioning/datasources/clawtrim.yaml
fi
check_container clawtrim-grafana "$grafana"
graf=$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' clawtrim-grafana)
if ! docker container inspect clawtrim-mcp >/dev/null 2>&1; then
  ip=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1])+1)' "$graf")
  docker run -d --name clawtrim-mcp --network clawtrim-test --ip "$ip" -e GRAFANA_URL=http://clawtrim-grafana:3000 -e DO_NOT_TRACK=1 "$mcp" -t streamable-http --address 0.0.0.0:8000 --allowed-hosts "$ip:8000,$ip"
fi
check_container clawtrim-mcp "$mcp"
curl -fsS --retry 12 --retry-delay 1 --retry-connrefused "http://$graf:3000/api/health"
echo
if [[ "$(curl -sS -o /dev/null -w '%{http_code}' "http://$graf:3000/api/dashboards/uid/clawtrim-checkout")" = 404 ]]; then
  curl -fsS "http://$graf:3000/api/dashboards/db" -H 'Content-Type: application/json' -d '{"dashboard":{"title":"ClawTrim Checkout","uid":"clawtrim-checkout","panels":[{"type":"timeseries","title":"Checkout latency","id":1,"datasource":{"uid":"metrics-missing","type":"prometheus"},"targets":[{"expr":"up","refId":"A"}]}],"schemaVersion":39},"overwrite":false}'
fi
install -m 600 lab/base.yaml "$LAB/base.yaml"
scope=name
if [[ "${1:-}" = "--prepare" ]]; then scope=agent-name; fi
if [[ -s "$LAB/$scope" ]]; then
  n=$(cat "$LAB/$scope")
  if [[ "$scope" = agent-name ]]; then
    [[ "$n" = "$(node lab/backend.mjs --agent)" ]]
  else
    [[ "$n" = oc-b479664fa5e5c873 ]]
  fi
  for _ in {1..60}; do
    phase=$(openshell sandbox get "$n" -o json | python3 -c 'import json,sys; print(json.load(sys.stdin)["phase"])')
    case "$phase" in
      Ready) break ;;
      Stopped) openshell sandbox start "$n" ;;
      Failed|Error) echo "Lab sandbox failed, see $LAB/gateway.log"; exit 1 ;;
    esac
    sleep 1
  done
  [[ "$phase" = Ready ]]
fi
if [[ "${1:-}" = "--prepare" ]]; then node lab/backend.mjs --bootstrap; else python3 lab/verify.py; fi
