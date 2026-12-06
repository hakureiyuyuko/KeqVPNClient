#!/usr/bin/env bash
# Downloads the Wintun prebuilt DLL used by the Windows client. The DLL is not
# committed to git; see third_party/wintun/LICENSE.txt for its license.
set -euo pipefail
cd "$(dirname "$0")/.."

VER=0.14.1
OUT=cmd/keqvpn-win/wintun_amd64.dll
mkdir -p third_party/wintun
if [[ -s "$OUT" ]]; then
  echo "wintun already present: $OUT"
  exit 0
fi
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT
curl -fsSL "https://www.wintun.net/builds/wintun-$VER.zip" -o "$TMP/wintun.zip"
unzip -q "$TMP/wintun.zip" -d "$TMP"
cp "$TMP/wintun/bin/amd64/wintun.dll" "$OUT"
cp "$TMP/wintun/LICENSE.txt" third_party/wintun/LICENSE.txt
echo "installed $OUT ($(stat -c%s "$OUT") bytes)"
