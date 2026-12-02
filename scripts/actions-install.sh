#!/usr/bin/env bash
set -euo pipefail
root="$HOME/.cache/rea-runtime-v7"
mkdir -p "$root"
if [ ! -f "$root/npm/node_modules/rea-agents/package.json" ]; then
 npm install --prefix "$root/npm" rea-agents@7.0.0
fi
jar="$root/jadx-headless-mcp-0.8.0-all.jar"
if [ ! -f "$jar" ]; then
 gh release download v0.8.0 --repo 1013503897/jadx-headless-mcp --pattern 'jadx-headless-mcp-0.8.0-all.jar' --dir "$root"
fi
echo "4b9a01c23845c123c217840182d2b5f2c26a7ca20dec3d08810b310fc80a2372  $jar" | sha256sum -c -
echo "$root/npm/node_modules/.bin" >> "$GITHUB_PATH"
echo "REA_JADX_MCP_JAR=$jar" >> "$GITHUB_ENV"
echo 'REA_JADX_HEAP_MIB=2048' >> "$GITHUB_ENV"
echo 'REA_JADX_OPERATION_TIMEOUT_MS=240000' >> "$GITHUB_ENV"
node --version
"$root/npm/node_modules/.bin/rea" --version
