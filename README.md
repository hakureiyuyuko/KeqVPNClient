# KeqVPNClient

基于 **ocserv-go** 服务端协议的 Android / Windows VPN 客户端，使用 Go 从头实现 AnyConnect / OpenConnect 的登录与隧道协议。

- 服务端：[hakureiyuyuko/ocserv-go](https://github.com/hakureiyuyuko/ocserv-go)（也兼容实现了 Cisco AnyConnect webvpn 登录 + CSTP 的网关）
- 语言：Go（协议、用户态 TCP/IP 栈）+ Kotlin（Android UI/服务）+ Win32（Windows 原生界面）
- 许可：**GNU AGPL v3**

> 本项目是独立实现，不复用 openconnect 的代码。协议常量与帧格式依据公开的 Cisco AnyConnect / OpenConnect 行为编写。

## 功能

- webvpn 表单登录（ocserv 风格 / ASA 风格），自动处理 `webvpn` 等 Cookie
- CSTP over TLS 隧道：`X-CSTP-Address` / Netmask / DNS / MTU / DPD 协商
- **DTLS 数据通道**：按 Cisco 的 `X-DTLS-Master-Secret` 恢复握手，UDP 数据面 + TCP 自动回退
- 用户态 TCP/IP 栈（gVisor netstack）：无需 root、无需额外驱动（Android 使用 VpnService，Windows 使用 Wintun）
- DPD 保活与服务器踢下线处理
- 证书校验：系统根证书、自定义 CA、SHA-256 指纹固定、自签开关
- Android：VpnService + 前台通知，全部 IPv4 流量经隧道
- Windows：原生 GUI，管理员权限，Wintun 虚拟网卡，自动配置路由与 DNS

## 平台与限制

| 项目 | 状态 |
| --- | --- |
| Windows 10/11 x64 | 可用（需要管理员） |
| Android 8.0+（arm64/armv7/x86_64） | 可用（Debug APK 由 CI 构建） |
| Linux CLI（诊断） | 可用 |
| 断线自动重连 | 暂未实现（界面会显示断开原因，可手动重连） |
| IPv6 | 暂不接管：Android 仅路由 IPv4，Windows 未改 IPv6 路由 |
| 分应用代理 / 分流 | 暂未实现 |
| 客户端证书认证 | 暂未实现（仅用户名+密码） |

> **注意**：Android 端同时把自身应用排除在 VPN 之外（`addDisallowedApplication`）并对每个 socket 调用 `VpnService.protect(fd)`，避免控制连接被路由回隧道；其它应用正常走 VPN。Windows 端通过为服务器 IP 添加 /32 路由保持控制连接。两者都不提供“断网保护/kill switch”。

## 使用

### Windows

1. 从 Releases 下载 `keqvpn.exe`（或自行构建）。
2. 双击运行，UAC 提权；填写 `服务器:端口`（默认 443）、用户名、密码。
3. 点击「连接」。首次连接会创建 Wintun 网卡，随后添加 `0.0.0.0/1`、`128.0.0.0/1` 路由并把 DNS 指向服务端下发的地址。
4. 断开时自动删除路由、恢复网卡配置。

配置保存在 `%APPDATA%\KeqVPN\profile.json`，勾选「记住密码」时密码用 Windows DPAPI 加密（仅当前用户可解）。日志在 `%APPDATA%\KeqVPN\keqvpn.log`。

### Android

1. 安装 CI 产出的 `app-debug.apk`（debug 签名，仅用于测试/自用；自行构建可改用正式签名）。
2. 填写服务器、用户名、密码，点击「连接」，首次会弹出系统 VPN 授权。
3. 连接状态与日志显示在应用内，通知栏常驻。

密码仅在勾选「记住密码」时保存到应用私有 `SharedPreferences`（未加密；手机未 root 时其它应用无法读取）。如需更强保护，可用 Android Keystore 二次封装（后续版本）。

### 命令行诊断（Linux/macOS/Windows）

```bash
go build -o keqvpn-cli ./cmd/keqvpn-cli

# 仅登录 + 建立隧道，打印参数并保持 10 秒
./keqvpn-cli -server vpn.example.com:443 -user alice -pass-stdin

# 无 TUN 权限时做端到端验证：内置模拟网卡
./keqvpn-cli -server 127.0.0.1:4443 -user test -pass testpass \
  -insecure -simulate -get 192.168.1.10:80 -dns example.com
```

`-simulate` 会在进程内创建一个模拟应用侧网络栈，走与真实 TUN 完全相同的转发路径，适合排查服务端/协议问题。

## 构建

### 依赖

- Go **1.24+**
- Windows：无需 MinGW（纯 Go 交叉编译），需要 `rsrc`（脚本自动 `go run`）
- Android：JDK 17、Android SDK 35、NDK r27、[gomobile](https://pkg.go.dev/golang.org/x/mobile/cmd/gomobile)、Gradle 8.11+

### Windows

```bash
./scripts/build-windows.sh
# 产物：dist/keqvpn.exe（已内嵌 wintun.dll、图标与管理员清单）
```

脚本会下载 Wintun 0.14.1 预编译 DLL（不提交进仓库，见 `third_party/wintun/LICENSE.txt`），生成 `app.ico` 与 `.syso` 资源后交叉编译。

### Android

```bash
# 1. 生成 Go AAR
go install golang.org/x/mobile/cmd/gomobile@latest
gomobile bind -target=android -androidapi 26 -o android/app/libs/keqvpn.aar ./mobile

# 2. 构建 APK（需要 ANDROID_HOME / ANDROID_NDK_HOME）
gradle -p android assembleDebug
# 产物：android/app/build/outputs/apk/debug/app-debug.apk
```

CI（`.github/workflows/build.yml`）会在每次 push 时构建 Windows exe 与 Android APK，打 `v*` tag 时自动创建 Release。

### 协议自测

```bash
go test ./...
```

## 架构

```
Android VpnService fd ──┐
                        ├─> appStack (gVisor)  ── TCP/UDP forwarder ──┐
Windows Wintun ─────────┘                                            │
                                                                      ├─ relay ─> vpnStack (gVisor) ─> CSTP/DTLS ─> ocserv-go
应用回包 <── appStack <── 转发器 endpoint <── relay <── vpnStack <───┘
```

- `internal/acproto`：webvpn 登录、CONNECT 头协商、CSTP 分帧、DTLS 恢复握手与保活
- `internal/vpn`：双 gVisor 栈、TCP/UDP 转发、`Link` 抽象（Wintun / fd / 模拟网卡）
- `cmd/keqvpn-win`：Win32 GUI、Wintun 封装、路由/DNS 配置、DPAPI
- `android/`：Kotlin VpnService 与界面
- `mobile/`：gomobile 导出层（Connect / Attach / Disconnect / StatusJSON / Logs）

### DTLS 细节

客户端在 `CONNECT /CSTP` 中发送 48 字节随机主密钥和 `X-DTLS12-CipherSuite`；服务端返回 `X-DTLS-Session-ID` / `X-DTLS-Port`。客户端用该 ID 与主密钥预置 Pion DTLS 会话并做恢复握手（`ECDHE-RSA-AES256-GCM-SHA384`），之后数据面为 1 字节类型 + IP 包。UDP 静默超过 3×DPD 时数据自动回落到 TCP，收到 UDP 包后再切回。

## 安全说明

- 默认严格校验服务器证书；`允许自签证书` 会关闭证书链校验，仅建议在自建测试环境使用，生产环境应配置受信任证书或使用 `-pin` 固定指纹。
- Windows 客户端必须管理员运行（创建虚拟网卡、修改路由）。请从本仓库 Releases 获取二进制，或自行从源码构建。
- 本项目不收集任何遥测；日志仅写入本地。
- 发现安全问题请开 issue（不要公开利用细节）。

## 第三方组件

- [gVisor](https://gvisor.dev/) — Apache License 2.0（用户态网络栈）
- [Pion DTLS](https://github.com/pion/dtls) — MIT（DTLS 实现）
- [Wintun](https://www.wintun.net/) — Wintun Prebuilt Binaries License（Windows 虚拟网卡 DLL，见 `third_party/wintun/LICENSE.txt`）
- [lxn/walk](https://github.com/lxn/walk) — BSD-3-Clause（Windows GUI）

## 许可证

GNU Affero General Public License v3.0，见 [LICENSE](LICENSE)。
