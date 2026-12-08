#!/usr/bin/env bash
set -euo pipefail

CFG="${1:-config/client.properties}"
cd "$(dirname "$0")/.."
./scripts/build.sh
java -cp target/securechat-all.jar securechat.tools.OidcLoginCheck "$CFG"
