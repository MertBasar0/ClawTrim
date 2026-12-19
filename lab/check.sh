#!/usr/bin/env bash
# Keep the gateway and cleanup in the same invocation, even under a job runner.
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
exec 8>"$LAB/check.lock"
flock -n 8 || exit 1
trap 'bash lab/stop.sh' EXIT
bash lab/run.sh 8>&-
