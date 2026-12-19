#!/usr/bin/env bash
set -euo pipefail
cd "$LAB"
export OPENSHELL_LOCAL_TLS_DIR="$XDG_STATE_HOME/openshell/tls"
mtls="$XDG_CONFIG_HOME/openshell/gateways/clawtrim/mtls"
mkdir -p "$mtls"
openshell-gateway generate-certs --output-dir "$OPENSHELL_LOCAL_TLS_DIR" --server-san host.openshell.internal --server-san 127.0.0.1
cp "$OPENSHELL_LOCAL_TLS_DIR/ca.crt" "$OPENSHELL_LOCAL_TLS_DIR/client/"tls.{crt,key} "$mtls/"
echo $$ > "$LAB/gw.pid"
exec openshell-gateway --name clawtrim --port 27670 --compute-driver docker --config-delivery-mode push
