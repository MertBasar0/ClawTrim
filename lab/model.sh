#!/usr/bin/env bash
# Reuse only the installed public model weights in a separate loopback runtime.
set -euo pipefail
: "${LAB:?launch through lab/isolated}"
source_dir=/usr/share/ollama/.ollama/models
export OLLAMA_MODELS="$LAB/models" OLLAMA_HOST=127.0.0.1:21434 OLLAMA_NO_CLOUD=1 OLLAMA_NUM_PARALLEL=1 OLLAMA_KEEP_ALIVE=10m
mkdir -p "$OLLAMA_MODELS"/{blobs,manifests/registry.ollama.ai/library/gpt-oss}
if [[ -r "$source_dir/manifests/registry.ollama.ai/library/gpt-oss/20b" ]]; then
  python3 - "$source_dir" "$OLLAMA_MODELS" <<'PY'
import json, sys, pathlib, shutil, re
src, dst=map(pathlib.Path,sys.argv[1:])
name="manifests/registry.ollama.ai/library/gpt-oss/20b"
manifest=json.loads((src/name).read_text())
for layer in [manifest['config'],*manifest['layers']]:
    if not re.fullmatch('sha256:[0-9a-f]{64}',layer['digest']): raise ValueError("Invalid model digest")
    path='blobs/'+layer['digest'].replace(':','-')
    if not (dst/path).exists(): (dst/path).symlink_to(src/path)
shutil.copyfile(src/name,dst/name)
PY
fi
exec ollama serve
