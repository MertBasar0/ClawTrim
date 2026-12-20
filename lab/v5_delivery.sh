#!/usr/bin/env bash
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
[[ $# = 0 ]] || exit 1
command -v zstd >/dev/null
exec 8>"$LAB/check.lock"
flock -n 8 || { echo "Another lab check is running"; exit 1; }
export OPENSHELL_GATEWAY=clawtrim
bash lab/model.sh > "$LAB/model.log" 2>&1 8>&- &
model=$!
cleanup() {
  kill "$model" 2>/dev/null || true
  wait "$model" 2>/dev/null || true
  bash lab/stop.sh
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
bash lab/run.sh --prepare 8>&-
kill -0 "$model"
curl -fsS http://127.0.0.1:21434/api/tags | python3 -c '
import json, sys
if "gpt-oss:20b" not in [m["name"] for m in json.load(sys.stdin)["models"]]:
    sys.exit("Expected local gpt-oss:20b weights")'
curl -fsS --max-time 240 http://127.0.0.1:21434/api/generate -H 'Content-Type: application/json' \
  -d '{"model":"gpt-oss:20b","stream":false,"options":{"num_ctx":16384}}' > "$LAB/warmup.json"
kill -0 "$model"
python3 -Bu -m lab.v5_delivery evidence/20261220T063108Z-v5-review-dd4826
