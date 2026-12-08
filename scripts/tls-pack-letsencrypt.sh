#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"

if [ "$#" -lt 2 ]; then
    echo "Uso: $0 <caminho/fullchain.pem> <caminho/privkey.pem> [saida.p12]" >&2
    echo "Exemplo:" >&2
    echo "  export TLS_KEYSTORE_PASS='sua-senha-forte'" >&2
    echo "  $0 /etc/letsencrypt/live/seu-dominio/fullchain.pem /etc/letsencrypt/live/seu-dominio/privkey.pem" >&2
    exit 1
fi

FULLCHAIN="$1"
PRIVKEY="$2"
OUT="${3:-$ROOT_DIR/certs/server-tls.p12}"

if ! command -v openssl >/dev/null 2>&1; then
    echo "Erro: 'openssl' nao encontrado no PATH." >&2
    exit 1
fi

if [ ! -f "$FULLCHAIN" ]; then
    echo "Erro: arquivo fullchain nao encontrado: $FULLCHAIN" >&2
    exit 1
fi

if [ ! -f "$PRIVKEY" ]; then
    echo "Erro: arquivo privkey nao encontrado: $PRIVKEY" >&2
    exit 1
fi

if [ -z "${TLS_KEYSTORE_PASS:-}" ]; then
    echo "Erro: defina a variavel de ambiente TLS_KEYSTORE_PASS antes de executar." >&2
    echo "Exemplo: export TLS_KEYSTORE_PASS='sua-senha-forte'" >&2
    exit 1
fi

CERT_COUNT="$(grep -c "BEGIN CERTIFICATE" "$FULLCHAIN" || true)"
if [ "$CERT_COUNT" -lt 2 ]; then
    echo "[AVISO] '$FULLCHAIN' contem apenas $CERT_COUNT certificado(s)." >&2
    echo "        Para o truststore padrao do JDK validar a cadeia Let's Encrypt, use fullchain.pem (folha + intermediaria), nao cert.pem." >&2
fi

mkdir -p "$(dirname "$OUT")"

openssl pkcs12 -export \
    -in "$FULLCHAIN" \
    -inkey "$PRIVKEY" \
    -name tls \
    -out "$OUT" \
    -passout env:TLS_KEYSTORE_PASS

chmod 600 "$OUT"

echo "Keystore PKCS#12 gerado com sucesso em: $OUT (alias=tls, certificados na cadeia=$CERT_COUNT)"
echo "--- Resumo do certificado folha ---"
openssl x509 -in "$FULLCHAIN" -noout -subject -issuer -dates -ext subjectAltName 2>/dev/null \
    || openssl x509 -in "$FULLCHAIN" -noout -subject -issuer -dates
echo "Lembrete: NAO versionar arquivos .p12/.pem nem gravar TLS_KEYSTORE_PASS em server.properties."
