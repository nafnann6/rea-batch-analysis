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
jdk="$root/jdk-17.0.21.1+2"
if [ ! -x "$jdk/bin/java" ]; then
 gh release download 'jdk-17.0.21.1+2' --repo adoptium/temurin17-binaries --pattern 'OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz' --dir "$root"
 echo "0b0ac5eab6db6abaec68c9913bcddb31321e5da411c45073d520d9c125e6f7b4  $root/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz" | sha256sum -c -
 tar -xzf "$root/OpenJDK17U-jdk_x64_linux_hotspot_17.0.21.1_2.tar.gz" -C "$root"
fi
echo "JAVA_HOME=$jdk" >> "$GITHUB_ENV"
echo "$jdk/bin" >> "$GITHUB_PATH"
"$jdk/bin/java" -version
node --version
"$root/npm/node_modules/.bin/rea" --version
