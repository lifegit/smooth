# 会话迁移与多平台构建

## 1. 传输层与会话模型

- **外层安全承载**：所有链路统一跑在 **TCP + mTLS 1.3** 之上（Host 监听 `42181`），双向校验 `peer.pem` 证书，ALPN 协议为 `smooth/2`。
- **全端口动态协议**：
  - 所有连接统一通过 `attachRequest` 直接携带 2 字节大端 `uint16` 目标端口号（`1..65535`），无硬编码服务表；
  - 日志与 `smooth status` 直接展示目标端口号（如 `:22`、`:21118`、`:18080`）；
  - Host 端拨号 `127.0.0.1:<port>`（失败自动回退 `[::1]:<port>`），并显式拒绝自环端口（网关自身监听端口 `42181`）。
- **应用解耦**：`wireSession`（`session.go`）把本地应用连接与底层传输连接 `s.link` 解耦，内部维护发送窗口 `queue`（带单调递增序号 `seq`）、已确认序号 `acked` 与接收序号 `received`。

---

## 2. 先连后断（Make-before-break）升级流程

当 `monitor()`（`migration.go`）收到升级触发信号（Bonjour 推送、网卡变更、Host 路由通告或定时补查）且当前不是最高优先级（`rank > 0`）时：

1. **旧连接保持转发**：升级探测全程在后台进行，现有 SSH / RustDesk 流量不中断。
2. **新链路完整建连**：`establish(ctx, req, rank)` 按优先级在更高链路执行：
   - 候选并发竞速（`choosePath`，Happy Eyeballs 风格）完成 TCP + mTLS 1.3 握手；
   - 发送带递增 `generation` 的 `attachRequest`（`resume=true` + 链路类型编码）；
   - 等待 Host 回复 `sessionAccepted`。
3. **原子切换**：只有新链路完全就绪后，两端才调用 `s.attach(conn, generation)`：
   - 将 `s.link` 切换为新连接并关闭旧连接；
   - `writeLink` 从 `s.acked` 之后自动补发旧链路上尚未收到 ACK 的数据帧；
   - 接收端按 `seq <= s.received` 去重，保证应用层字节流不丢、不重、不乱序。
4. **失败无影响**：若更高链路探测或握手失败，直接忽略并继续维持旧连接。

---

## 3. 断线检测与降级重连

- **心跳保活**：`writeLink` 每 `1s` 发送心跳帧 `pulse`，`readLink` 设定 `4s` 读超时（`linkTimeout`），即使出现网络黑洞（无 TCP RST/FIN）也能在 4 秒内发现断链。
- **降级恢复**：当前链路断开后，Client 进入 `reconnect()`，在 `resumeTimeout`（60 秒）内按 `-priority` 从头循环尝试所有链路；Host 侧对断链会话保留 `hostRetention`（75 秒）。在窗口内连上任意可用链路后即可恢复原会话并补发未确认数据。

---

## 4. 链路类型协议编码（向后兼容）

`migration.go` 中 `linkNames` 编码保持增量追加，确保老版本 Host/Client 互操作性：

| 编码 | 链路名 |
| --- | --- |
| `1` | `thunderbolt` |
| `2` | `lan` |
| `3` | `openvpn` |
| `4` | `tailscale` |
| `5` | `awdl` |

---

## 5. 多平台构建策略

项目保持 **零第三方 Go 依赖**（`go.mod` 无任何 `require`），按平台能力做编译期裁剪：

| 目标平台 | 构建命令 | 启用能力 |
| --- | --- | --- |
| Apple Silicon Mac | `CGO_ENABLED=1 GOOS=darwin GOARCH=arm64 go build -o smooth-apple .` | 原生 Bonjour (`<dns_sd.h>`)、LocalOnly `.local` 接管、`pf + DIOCNATLOOK` 全端口透明转发、按需 AWDL、IPv6 Link-Local、动态雷电网桥、`IP_BOUND_IF`/`IPV6_BOUND_IF`、UDP 广播、`pair` |
| Intel Mac | `CGO_ENABLED=1 GOOS=darwin GOARCH=amd64 go build -o smooth-intel .` | 同上（在 Apple Silicon Mac 上装有 Xcode CLT 即可直接交叉编译） |
| Android (Termux) | `CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -o smooth-android-arm64 .` | 零 CGO 纯 Go、本地 `127.0.0.1:2222/2223` 监听、UDP 广播（`mini-connector/2`）、Tailscale / OpenVPN、`pair` |
