# Smooth 网络丝滑连接器

把你的多条链路汇总起来，自动升级降级链路，支持 Mac ↔ Mac 双向全端口透明互连（支持同时接管多台配对设备）。

## 原理

```text
任意一端的 SSH (:22) / RustDesk (:21118) / Web (:3000) / 任意 TCP 服务
            ↓ 访问对端 .local 域名 (smooth 运行时本机 lo0 自动接管到 127.0.0.2 / 127.0.0.3...)
本机 smooth (pf 全端口透明转发 -> 127.0.0.2:42180 + DIOCNATLOOK)
            ↓ 走当前最优可用链路 (mTLS 1.3 + 会话无感热迁移)
对端 smooth (:42181)
            ↓
对端本机任意 TCP 端口 (127.0.0.1 / [::1]:<原始目标端口>)
```

- `smooth` 运行时，仅在本机 `lo0`（`LocalOnly`）接管对端 `.local` 域名，**不广播到局域网**，所有 TCP 端口透明进入无感迁移隧道；
- `smooth` 停止后，本机接管在 1 秒内自动撤销，同一域名无缝回退为局域网直连，**上层应用无需修改任何配置**。

### 链路设置

| 默认顺序 | `-priority` 参数值 | 启用方式 |
| --- | --- | --- |
| 1. 雷电 | `thunderbolt` | 两台 Mac 启用「Thunderbolt 网桥」，动态识别雷电网桥接口，插线后通过 macOS Bonjour（支持 IPv4 与 IPv6 Link-Local）或 UDP 广播自动发现。已有会话时，也可用对端报告的雷电网桥地址。 |
| 2. 局域网 | `lan` | 同一局域网自动发现（macOS 优先走 Bonjour，UDP 广播兜底；Android 走 UDP 广播）。广播/组播受限时，加 `-lan IP`。 |
| 3. AWDL | `awdl` | 仅 Mac ↔ Mac 可用，适合两台 Mac 在附近但无雷电线、或公司 Wi-Fi 开启客户端隔离的场景。平时在雷电/局域网下不启用，仅当更高优先级不可用时按需开启 P2P 发现。 |
| 4. OpenVPN | `openvpn` | 两端先连上可互访的 VPN。macOS 上的 Tunnelblick 地址可自动发现并同步，也可用 `-openvpn IP` 手动指定。 |
| 5. Tailscale | `tailscale` | 两端连上可互访的 tailnet。配对时自动双向同步地址，无需加参数，也可用 `-tailscale` 覆盖。 |

默认参数为 `-priority thunderbolt,lan,awdl,openvpn,tailscale`，按从左到右的顺序尝试。

- 所有持久化凭据、对端地址和上次成功连通路径均默认收口在 **`~/Library/Application Support/Smooth/`**（权限 `0700` / `0600`）。
- 切换采用**先连后断**：升级探测不影响当前连接；断线重连后最多尝试恢复约 60 秒，并补发尚未确认的数据。

### 链路升级

连接正常时，只探测比当前链路优先级更高的候选。全部由 Bonjour 事件、内核网卡/IP 变更（`AF_ROUTE`）以及对端路由通告实时触发，**零后台定时轮询**。


## CLI 命令

| 命令 | 用途 |
| --- | --- |
| `pair` | 一次性 6 位配对码双向配对（免拷证书，自动同步对端 `.local` 主机名与 VPN 地址，支持热生效）。 |
| `run` | 启动连接器：macOS 默认双向（全端口透明接管对端 `.local` 域名，支持 `-log-level debug\|info\|warn\|error` 或 `SMOOTH_LOG_LEVEL` 控制日志等级，默认 `info`；无 `.local` 短名可直接在 `/etc/hosts` 添加 `127.0.0.2 <短名>`）。 |
| `status` | 查看当前接管的 `.local` 别名，以及入站/出站会话的端口、链路和状态。 |
| `install` | 一键安装全局命令 `/usr/local/bin/smooth` 并启用 macOS 开机自启（含入站守护进程、轻量 `pf` 透明转发助手与登录后 `Smooth.app` 出站代理）。 |

各命令的参数通过 `-h` 查看。


## 快速开始

### 1. 编译

```sh
# Apple Silicon Mac（启用 CGO 以支持 Bonjour + AWDL）
CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -o ~/smooth/smooth-apple .

# Intel Mac（启用 CGO 以支持 Bonjour + AWDL）
CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -o smooth-intel .

# Android / Termux（纯 Go 零 CGO）
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -o smooth-android-arm64 .
```

### 2. 一次配对（默认保存在 `~/Library/Application Support/Smooth/`）

```sh
# 机器 A（如 Mac mini）
~/smooth/smooth-apple pair
# 输出 6 位配对码，例如 482-915

# 机器 B（如 MacBook Pro 或 Android）
~/smooth/smooth-intel pair 482915
# 跨网配对可加 -host <机器 A IP>
```

配对一次后，两台 Mac 自动互信并交换 Tailscale / OpenVPN 地址，之后**双向互连**。同一台 Mac 可多次 `pair` 配对多台设备，且运行中的服务自动热重载生效，无需重启。

### 3. 运行与开机自启

- **手动运行**：
  - Mac 上直接一条命令双向运行：`~/smooth/smooth-apple run`
  - Android (Termux) 上直接运行：`./smooth-android-arm64 run -priority lan,tailscale`（默认自动 `-client-only`，不监听 `42181`）
- **macOS 一键开机自启**：
  ```sh
  ~/smooth/smooth-apple install
  ```
  一条命令同时配置：
  1. 系统级 `LaunchDaemon`（`smooth run -host-only`）：**重启未登录桌面即可被 SSH 连上**；
  2. 用户级 `LaunchAgent`（`~/Applications/Smooth.app` 运行 `smooth run -client-only -request-local-network`）：登录桌面后本机 `2222`/`2223` 代理自动就绪。
  - 取消自启：`smooth install disable`

### 4. SSH、RustDesk 与任意端口使用

- **SSH**（无需修改端口或 `ProxyCommand`，开不开 `smooth` 都一样）：
  ```sh
  ssh <你的用户名>@<对端主机名>.local
  ```
- **RustDesk**：客户端直接填 `<对端主机名>.local`（默认端口 `21118`，被连端需在 RustDesk 设置里开启「允许直接 IP 访问」）。
- **任意其他 TCP 服务（Web / VNC / 数据库等）**：直接访问 `<对端主机名>.local:<端口>`，自动走 `smooth` 隧道与无感热迁移，无需任何额外配置。
- **自定义无 `.local` 短名**：如需在浏览器直接访问 `http://mini:5174`，在 `/etc/hosts` 添加 `127.0.0.2 mini` 即可。
- **macOS 远程登录**：在「系统设置 → 通用 → 共享」打开「远程登录」。

> 更多架构细节见 [docs/README.md](docs/README.md)。
