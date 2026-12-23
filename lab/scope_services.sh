#!/usr/bin/env bash
# Provision only under the scope supervisor, before any task can start.
set -euo pipefail
[[ "$LAB" =~ ^/tmp/ct-grant\.[a-zA-Z0-9]{8}(/history)?/clawtrim-lab$ &&
   "$SCOPE_NET" =~ ^ct-scope-[a-f0-9]{12}$ && "$HOME" = "$LAB/home" ]]
label="clawtrim.scope=$SINGLE_ID"
netid=$(docker network create --internal --label "$label" "$SCOPE_NET")
[[ "$(docker network inspect -f '{{.Internal}}' "$netid")" = true ]]
grafana=grafana/grafana@sha256:0dcf4655bb133fe9f477dadc16c89b28d3da234b4598221ea693c391ac0d68b2
mcp=grafana/mcp-grafana@sha256:e01df3c489fd9efcc93c768b0bcc6db7d4884e2b814bd64a7c61f97f8249d67b
grafid=$(docker create --rm --label "$label" --pull never --name "$SCOPE_NET-grafana" --network "$SCOPE_NET" \
  -e GF_AUTH_ANONYMOUS_ENABLED=true -e GF_AUTH_ANONYMOUS_ORG_ROLE=Editor \
  -e GF_SECURITY_ADMIN_PASSWORD="$(openssl rand -hex 30)" -e GF_ANALYTICS_REPORTING_ENABLED=false \
  -e GF_ANALYTICS_CHECK_FOR_UPDATES=false -e GF_PLUGINS_PREINSTALL_DISABLED=true "$grafana")
docker cp lab/datasources.yaml "$grafid:/etc/grafana/provisioning/datasources/clawtrim.yaml"
docker start "$grafid" >/dev/null
ipfmt='{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}'
graf=$(docker inspect -f "$ipfmt" "$grafid")
ip=$(python3 -c 'import ipaddress,sys; print(ipaddress.ip_address(sys.argv[1])+1)' "$graf")
mcpid=$(docker run -d --rm --label "$label" --pull never --name "$SCOPE_NET-mcp" --network "$SCOPE_NET" \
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
bash lab/run.sh --gateway-only
agent=$(node lab/backend.mjs --agent)
[[ "$agent" =~ ^oc-[a-z0-9]+$ ]]
printf '%s\n' "$agent" > "$LAB/expected-agent"
node lab/backend.mjs --bootstrap
[[ "$(cat "$LAB/agent-name")" = "$agent" ]]
