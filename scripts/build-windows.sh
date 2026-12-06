#!/usr/bin/env bash
# Cross-compiles the Windows GUI (amd64) with manifest and icon resources.
set -euo pipefail
cd "$(dirname "$0")/.."

GO=${GO:-go}
"$GO" run ./scripts/genicon -ico cmd/keqvpn-win/app.ico
"$GO" run github.com/akavel/rsrc@latest -arch amd64 \
  -manifest cmd/keqvpn-win/app.manifest \
  -ico cmd/keqvpn-win/app.ico \
  -o cmd/keqvpn-win/rsrc_windows_amd64.syso
./scripts/fetch-wintun.sh

mkdir -p dist
GOOS=windows GOARCH=amd64 CGO_ENABLED=0 "$GO" build -trimpath \
  -ldflags "-H windowsgui -s -w" \
  -o dist/keqvpn.exe ./cmd/keqvpn-win
ls -lh dist/keqvpn.exe
