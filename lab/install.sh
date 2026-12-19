#!/usr/bin/env bash
# Run through lab/isolated. No system installation, OCM or global npm writes.
set -euo pipefail
[[ "$HOME" = "$LAB/home" && "$LAB" = */clawtrim-lab ]] || exit 1
cd "$LAB/downloads"
file=clawtrim-os.snap
if [[ ! -f "$file" ]]; then
  curl -fsSL --retry 3 https://api.snapcraft.io/api/v1/snaps/download/ltw2m6EZ9UVOiglLDFP4blLwLO92hNhu_2609.snap -o "$file"
fi
echo "9522a8ffa970b3def5225d253e8cb74b1f6e1a81fafbc305cc3ab268bbf3e7d8  $file" | sha256sum -c -
if [[ ! -x "$LAB/os9/bin/openshell-gateway" ]]; then
  unsquashfs -d "$LAB/os9" "$file" bin/openshell bin/openshell-gateway bin/openshell-sandbox
fi
# Recreate only the lab dependencies. Keep OpenClaw state and gateway data separate.
install -d "$LAB/tools"
install -m 600 "$ROOT"/lab/runtime/node/package{,-lock}.json "$LAB/tools/"
npm ci --prefix "$LAB/tools" --no-audit --no-fund --ignore-scripts
install -m 600 "$ROOT"/lab/runtime/package{,-lock}.json "$LAB/"
npm ci --prefix "$LAB" --no-audit --no-fund --ignore-scripts
docker build --network=none -f "$ROOT/lab/Dockerfile" -t clawtrim-probe:v1 "$ROOT/lab"
