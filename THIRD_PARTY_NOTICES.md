# Third-Party Notices

KeqVPNClient is licensed under the GNU Affero General Public License v3.0.
It contains or links against the following third-party components:

## gVisor

- Project: https://gvisor.dev/
- License: Apache License 2.0
- Usage: userspace TCP/IP stack (`gvisor.dev/gvisor`)

## Pion DTLS

- Project: https://github.com/pion/dtls
- License: MIT
- Usage: Cisco-style DTLS data channel (`github.com/pion/dtls/v3`)

## Wintun

- Project: https://www.wintun.net/
- Files: `wintun.dll` 0.14.1 (amd64), embedded into the Windows executable at
  build time and extracted to `%ProgramData%\KeqVPN` at runtime.
- License: Wintun Prebuilt Binaries License, Copyright (C) 2018-2021 WireGuard
  LLC. The full text is in `third_party/wintun/LICENSE.txt`.
- The DLL is distributed alongside KeqVPN, which uses it only through the
  documented Wintun API. It is **not** committed to this git repository;
  `scripts/fetch-wintun.sh` downloads it from wintun.net for builds.

## lxn/walk and lxn/win

- Project: https://github.com/lxn/walk
- License: BSD-3-Clause
- Usage: native Win32 GUI (Windows client only)

## golang.org/x/sys, golang.org/x/crypto, golang.org/x/net

- License: BSD-3-Clause
- Usage: low-level system calls, cryptography and networking support

## Go standard library

- License: BSD-3-Clause
