#!/usr/bin/env bash
# Source only inside a dedicated child process.
set -eo pipefail
export LAB="${CLAWTRIM_LAB:-$HOME/.local/share/clawtrim-lab}"
export ROOT
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
export HOME="$LAB/home" XDG_CONFIG_HOME="$LAB/home/.config" XDG_DATA_HOME="$LAB/home/.local/share" XDG_CACHE_HOME="$LAB/home/.cache" XDG_STATE_HOME="$LAB/home/.local/state-os9"
export OPENCLAW_HOME="$HOME" OPENCLAW_STATE_DIR="$HOME/.openclaw" OPENCLAW_CONFIG_PATH="$HOME/.openclaw/openclaw.json"
export PATH="$LAB/tools/node_modules/node-linux-x64/bin:$LAB/os9/bin:$LAB/bin:$LAB/node_modules/.bin:$PATH"
export TMPDIR="$LAB/tmp" npm_config_cache="$LAB/npm-cache" OPENCLAW_DISABLE_BONJOUR=1
umask 077
mkdir -p "$LAB"/{bin,home,downloads,tmp} "$OPENCLAW_STATE_DIR"
cd "$ROOT"
