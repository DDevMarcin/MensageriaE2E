#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")/.."
./scripts/build.sh
java -cp target/securechat-all.jar securechat.tools.DemoScenarioRunner badframe
