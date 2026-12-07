#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
mkdir -p certs

PASS="${TLS_KEYSTORE_PASS:-changeit}"
KEYSTORE="certs/dev-tls.p12"
CRT="certs/dev-tls.crt"
TRUSTSTORE="certs/dev-truststore.p12"

rm -f "$KEYSTORE" "$CRT" "$TRUSTSTORE"

keytool -genkeypair \
    -alias tls \
    -keyalg RSA \
    -keysize 2048 \
    -sigalg SHA256withRSA \
    -validity 365 \
    -dname "CN=localhost" \
    -ext "SAN=dns:localhost" \
    -keystore "$KEYSTORE" \
    -storetype PKCS12 \
    -storepass "$PASS"

keytool -exportcert \
    -alias tls \
    -keystore "$KEYSTORE" \
    -storepass "$PASS" \
    -file "$CRT"

keytool -importcert \
    -alias dev-tls \
    -file "$CRT" \
    -keystore "$TRUSTSTORE" \
    -storetype PKCS12 \
    -storepass "$PASS" \
    -noprompt

echo "Certificado TLS de teste gerado em $KEYSTORE (SAN=dns:localhost) e truststore em $TRUSTSTORE."
