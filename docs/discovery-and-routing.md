# 发现与选路设计

## 1. 链路优先级

默认优先级为：

```text
thunderbolt > lan > awdl > openvpn > tailscale
```

设计考量：
- **`thunderbolt` 最优**：雷电点对点直连，超高带宽、亚毫秒级延迟。
- **`lan` 优先于 `awdl`**：常规有线/Wi-Fi 不需要网卡在路由器信道和 AWDL 信道间分时跳频，不拖慢整机上网 Wi-Fi，持续吞吐更稳、更省电。
- **`awdl` 补齐公司隔离 Wi-Fi 场景**：当两台 Mac 物理上在附近、未插雷电线且公司 Wi-Fi 开启 AP 客户端隔离导致 `lan` 不通时，由 AWDL 承接直连，避免直接掉到绕外网的 VPN。
- **`openvpn` / `tailscale` 远距离兜底**：超出局域网与近场直连范围后无缝降级。
- 所有链路均可通过 `-priority` 自定义顺序或禁用。

---

## 2. macOS Bonjour（DNS-SD）与按需 AWDL

### 2.1 为什么采用系统 `<dns_sd.h>`（方案 A）
- 直接调用 macOS `libSystem` 提供的 `mDNSResponder` C API，与 Orbit 采用相同底层机制，零第三方 Go 包依赖。
- 服务类型为 `_smooth._tcp`，与 Orbit 的 `_orbit._tcp` 完全隔离，由系统 `mDNSResponder` 统一复用 `5353` 端口，零冲突。
- 通过 Go build tag 隔离（`bonjour_darwin.go` 仅 `darwin && cgo`，`bonjour_other.go` 供 Android 等 `CGO_ENABLED=0` 平台），不影响 Android 零 CGO 交叉编译。

### 2.2 身份绑定
Host 与 Client 各自对 Host 证书（Host 读 `cert.pem`，Client 读 `peer.pem`）的 DER 字节计算 `SHA-256` 前 8 字节（16 位 hex），得到完全一致的 `hostFingerprint`：
- Host 注册服务实例名：`smooth-<fingerprint>._smooth._tcp.local.`（带 `kDNSServiceFlagsIncludeP2P`，同时在 `bridge*`、`en*`、`awdl0` 响应）。
- Client 仅解析匹配 `smooth-<fingerprint>` 的服务实例，自动忽略局域网内其他 Smooth Host。

### 2.3 按需 AWDL P2P 控制（防日常 Wi-Fi 抖动）
Client 的 `bonjourBrowser` 维护两个独立的浏览流：
1. **常驻基础浏览（`baseOp`，不带 `kDNSServiceFlagsIncludeP2P`）**：持续监听 `thunderbolt` 与 `lan`，零 Wi-Fi 跳频开销。
2. **按需 P2P 浏览（`p2pOp`，带 `kDNSServiceFlagsIncludeP2P`）**：仅处理 `awdl*` 接口，受 `updateAWDLState(rank)` 控制：
   - 当连接已建立在高于 `awdl` 的链路（`thunderbolt` / `lan`）时：**关闭 `p2pOp`** 并清理 AWDL 解析句柄。
   - 当 `thunderbolt` / `lan` 不可用（准备尝试 `awdl`），或已降级到 `openvpn` / `tailscale` 时：**开启 `p2pOp`**，一旦进入近场即可通过 AWDL 升级。

```mermaid
stateDiagram-v2
    [*] --> BaseOnly: 启动 Client (仅监听 thunderbolt / lan)
    BaseOnly --> P2PActive: thunderbolt & lan 均不可用 / 降级到 openvpn 或 tailscale
    P2PActive --> BaseOnly: 成功连上或升级回 thunderbolt / lan
```

---

## 3. IPv6 Link-Local 与动态雷电网桥

### 3.1 IPv6 Link-Local 支持
- `awdl0` 仅分配 IPv6 Link-Local（`fe80::...%awdl0`），无 IPv4；雷电网桥插线时 IPv6 Link-Local 也是毫秒级就绪（无需等待 DHCP 失败回退 `169.254.x.x`，也不要求手动配置静态 IPv4 子网）。
- `bonjour_darwin.go` 在 `DNSServiceGetAddrInfo` 中同时请求 `kDNSServiceProtocol_IPv4 | kDNSServiceProtocol_IPv6`，对 IPv6 Link-Local 自动附带接口 zone（`%bridge0` / `%awdl0`）。
- `dialPath()`（`main.go`）根据目标地址自动选择 `tcp4` / `tcp6`，并在 `socket_darwin.go` 中分别绑定 `IP_BOUND_IF`（`25`）或 `IPV6_BOUND_IF`（`125`）。
- Host 侧 `net.Listen("tcp", ":"+port)` 默认双栈监听，无需特殊改动。

### 3.2 动态识别雷电网桥
- `thunderbolt_darwin.go` 通过 `networksetup -listallhardwareports` 查找 `Thunderbolt Bridge` 对应的设备名（结果缓存 5 秒，并在 `AF_ROUTE` 网卡事件触发时立即失效），找不到时回退到 `bridge0`。
- `classifyInterface(name)` 将接口统一映射为：
  - 雷电网桥设备名 → `thunderbolt`
  - `awdl*` → `awdl`
  - 排除 `lo*` / `llw*` / `utun*` / `gif*` / `stf*` / `anpi*` / `ap*` / `nan*` / 其他 `bridge*` / `tun*` / `tap*` → 其余为 `lan`

---

## 4. UDP 发现提速、共享缓存与上次路径记忆

### 4.1 UDP 发现协议 `mini-connector/2`（去 350ms 硬等待）
- 原协议 `mini-connector/1 <token>` 无法区分多个 Host，Client 必须等满 `350ms` deadline。
- 新协议 `mini-connector/2 <token> <fingerprint>`：
  - Host 仅回复指纹匹配的请求，回复格式为 `<token> <kind> <fingerprint>`（同时向后兼容 `mini-connector/1`）。
  - Client 收到指纹匹配的合法回复后**立即返回**（局域网/雷电通常 1~2ms），仅在未收到回复时以 `350ms` 兜底超时。

### 4.2 进程级共享发现缓存（`route_cache.go`）
- `client` 进程内维护唯一一份 `discoveryCache`，保存按 `(ifIndex, addr, port)` 索引的已解析端点。
- 所有 SSH / RustDesk 会话共享该缓存，新建连接直接 0ms 读取候选地址；仅当 Bonjour 未激活或缓存为空时才回退发 UDP 广播。

### 4.3 凭据目录记忆上次成功路径（`last_route.go`）
- 每次 `establish()` 成功连上新链路后，将 `{kind, address, interface, updatedAt}` 原子写入当前凭据目录（默认 `~/Library/Application Support/Smooth/last-route-<fingerprint>.json`，目录权限 `0700`，文件权限 `0600`），与证书和远端地址收口在同一目录。
- 客户端重启后可直接读取上次成功路径参与并发拨号，减少首连等待。

---

## 5. 纯事件驱动（零后台轮询）

- **Host 端路由提示（`watchRouteHints`）**：仅由内核 `AF_ROUTE` 网卡/IP 事件唤醒，刷新雷电网桥与 OpenVPN 地址，无定时轮询。
- **Client 端升级探测（`monitor`）**：完全由 Bonjour 推送（`discoveryChanged`）、内核网卡变更（`networkChanged`）以及对端路由通告（`openVPNChanged` / `bridgeChanged`）触发，无后台定时补查。
- **状态存活检查（`status.go`）**：基于进程 `PID` 实时校验，无状态文件保活定时器。

---

## 6. 本机 `.local` 无感接管与全端口透明转发（macOS）

### 6.1 设计目标
- **开闭无感、免改上层配置**：用户始终使用对端本地域名（如 `my-macbook.local`）直接访问 SSH（`:22`）、RustDesk（`:21118`）或任意 Web/TCP 服务（如 `:3000`），无需配置 `127.0.0.1:2222 / 2223` 或 `ProxyCommand`。
  - `smooth` 运行时：自动进入 `smooth` mTLS 隧道，享受多链路选路与 60s 无感热迁移；
  - `smooth` 停止后：1 秒内自动撤回本机接管，新发起的连接无缝回退局域网直连。
- **零第三方依赖**：不引入 `utun` 用户态 TCP/IP 协议栈，继续保持 `go.mod` 零外部依赖。
- **不污染局域网、不与代理 TUN 冲突**：回环地址 `127.0.0.2` 位于 `127.0.0.0/8`，不被 Clash/Surge TUN 或 Tailscale 劫持。

### 6.2 `lo0` LocalOnly 接管原理（含 AAAA 0ms 加速）
macOS `mDNSResponder` 在返回多接口 `.local` 解析结果时，按底层接口索引（Interface Index）从小到大排序。本机回环接口 `lo0` 索引为 **IF 1**（全系统最小，永远排在 `en0` / `bridge0` / `en1` 之前）：
- `startLocalAlias()`（`bonjour_darwin.go`）通过 `DNSServiceCreateConnection` + `DNSServiceRegisterRecord` 在 `kDNSServiceInterfaceIndexLocalOnly` + `kDNSServiceFlagsShared` 上**同时注册** `A`（`127.0.0.x`）与 IPv4-mapped IPv6 `AAAA`（`::ffff:127.0.0.x`）：
  - 仅在本机生效，不向任何物理网卡发送组播包，不会导致局域网内对端设备触发 mDNS 冲突改名；
  - 即使出门跨网（对端不在当前局域网），双栈客户端（浏览器/`curl`）也能在 **<5ms** 内完成解析，彻底消除 5 秒 AAAA 组播超时；
  - 进程退出或崩溃时 `mDNSResponder` 自动回收记录，1 秒内回退为局域网直连。
- 多对端支持：按 `peer.pem` 中的证书指纹自动分配稳定的回环地址（`127.0.0.2`、`127.0.0.3`...）并持久化到 `peers.json`，各对端独立发现与选路。
- `lan` 内优先有线：通过 `networksetup -listallhardwareports` 识别 Wi-Fi 设备名，同属 `lan` 的候选优先拨号有线以太网，有线不可达再尝试 Wi-Fi。
- 接管域名规则：默认接管对端系统本地域名（`peers.json[<fingerprint>].hostname`，并随 Bonjour 发现新 `hosttarget` 自动热更新）；如需无 `.local` 的自定义短名（如浏览器直接访问 `http://mini:5174`），在 `/etc/hosts` 中添加 `127.0.0.2 mini` 即可。

### 6.3 权限分离的 `pf + DIOCNATLOOK` 全端口透明转发与锚点自愈
为了既能拦截特权端口（如 `:22`）又不破坏 macOS 15+ 对 `Smooth.app`（普通用户）的 Local Network Privacy 权限，采用「极薄 root Helper + 普通用户代理」分离架构（`pf_darwin.go`）：
1. **root LaunchDaemon（`local.smooth.pf`）**：运行 `/usr/local/bin/smooth --pf-helper -gid <user_gid>`：
   - 绑定回环别名 `ifconfig lo0 alias 127.0.0.2 up`（并支持客户端按需动态注册 `127.0.0.3..254`）；
   - 通过 `pfctl -E` 引用计数式启用 PF，在 macOS 默认 `/etc/pf.conf` 已预留的子锚点 `com.apple/smooth` 中加载规则（**零修改 `/etc/pf.conf`**）；
   - 监听 `AF_ROUTE` 网卡/路由事件：若系统或其他防火墙/VPN 冲掉 `com.apple/smooth` 锚点，自动重绑回环并自愈加载；
   - 打开 `/dev/pf` 并监听受限 Unix socket `/var/run/smooth-pf.sock`（`0660 root:<user_gid>`），通过 `ioctl(DIOCNATLOOK)` 同时返回原始目标 IP（区分多对端）与原始目标端口；退出或卸载时释放 PF token、清空锚点并全量移除所有动态绑定的 `127.0.0.x` 回环别名。
2. **普通用户 `Smooth.app`**：监听单一入口 `127.0.0.2:42180`，启动时若 `pf-helper` 暂未就绪会优雅等待最多 3 秒（防开机时序竞态），再根据 `DIOCNATLOOK` 返回的 `(origIP, origPort)` 路由到对应对端的 mTLS 隧道与无感热迁移会话。
3. **自启可靠性**：`local.smooth.host`、`local.smooth.client`、`local.smooth.pf` 均配置 `KeepAlive` + `ThrottleInterval = 3s`，异常退出自动拉起。
