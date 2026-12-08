#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ]; then
    echo "Uso: $0 <host-dns> [porta] [truststore.p12] [senha]" >&2
    echo "Exemplos:" >&2
    echo "  $0 chat.seu-dominio.exemplo 8443                  # usa truststore padrao do JDK (Let's Encrypt)" >&2
    echo "  $0 localhost 8443 certs/dev-truststore.p12        # apenas teste/dev local" >&2
    exit 1
fi

HOST="$1"
PORT="${2:-8443}"
TRUSTSTORE="${3:-}"
PASS="${4:-}"

cd "$(dirname "$0")/.."
./scripts/build.sh

if [ -n "$TRUSTSTORE" ] && [ -n "$PASS" ]; then
    java -cp target/securechat-all.jar securechat.tools.TlsInspector "$HOST" "$PORT" "$TRUSTSTORE" "$PASS"
elif [ -n "$TRUSTSTORE" ]; then
    java -cp target/securechat-all.jar securechat.tools.TlsInspector "$HOST" "$PORT" "$TRUSTSTORE"
else
    java -cp target/securechat-all.jar securechat.tools.TlsInspector "$HOST" "$PORT"
fi
