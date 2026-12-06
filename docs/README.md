# Smooth 设计文档

本目录记录 Smooth 多路径网络代理器的核心架构与子系统设计，方便后续维护、排障和扩展。

## 文档索引

| 文档 | 内容概览 |
| --- | --- |
| [发现与选路设计](discovery-and-routing.md) | 链路优先级（`thunderbolt > lan(有线优先于Wi-Fi) > awdl > openvpn > tailscale`）、macOS Bonjour (`<dns_sd.h>`)、按需 AWDL P2P、IPv6 Link-Local、动态雷电网桥、纯事件驱动（0 后台轮询）、**多对端本机 `lo0` `.local` 毫秒级接管（A+AAAA）与 `pf` 自愈全端口透明转发** |
| [免拷证书配对设计](pairing.md) | `smooth pair` 6 位一次性配对码、X25519 ECDH + HMAC-SHA256 转录绑定、配对期 Bonjour/UDP 自动发现、Tailscale/OpenVPN/`LocalHostName` 双向同步、`peers.json` 统一存储、Host `peer.pem` 热重载与**多对端出站 TLS 指纹强绑定** |
| [会话迁移与多平台构建](session-migration.md) | 先连后断（Make-before-break）升级流程、60s/75s 断线重连（3s/8s 心跳）、mTLS 1.3 + `smooth/2` 全端口协议、分级日志与 `KeepAlive`、Apple Silicon / Intel Mac 构建与零外部依赖策略 |

## 总体架构

```mermaid
flowchart LR
    App["任意 TCP 应用<br/>SSH (:22) / RustDesk (:21118) / Web (:3000)"] -->|"<peer>.local -> 127.0.0.2 / .3...<br/>(macOS lo0 LocalOnly A+AAAA)"| PF["pf 锚点 com.apple/smooth<br/>127.0.0.x:* -> 127.0.0.2:42180"]
    PF --> Local["Smooth Client<br/>(127.0.0.2:42180 + DIOCNATLOOK)"]
    Local --> Cache["每对端独立发现缓存<br/>Bonjour / UDP / LastRoute"]
    Local -->|"mTLS 1.3 (指纹强绑定) · smooth/2<br/>(thunderbolt / lan / awdl / openvpn / tailscale)"| Host["Smooth Host<br/>(:42181)"]
    Host --> Backend["Host 本机任意 TCP 端口<br/>127.0.0.1 / [::1]:&lt;port&gt;"]
```

## 核心代码映射

| 模块 | 文件 |
| --- | --- |
| 入口、拨号与并发选路 | `main.go`, `socket_darwin.go`, `socket_unix.go`, `socket_windows.go` |
| Bonjour、LocalOnly 别名与共享缓存 | `bonjour_darwin.go`, `bonjour_other.go`, `route_cache.go` |
| macOS `pf` 全端口透明转发与 `DIOCNATLOOK` | `pf_darwin.go`, `pf_other.go` |
| UDP 发现与动态雷电网桥 | `discovery.go`, `thunderbolt_darwin.go`, `thunderbolt_other.go`, `network_events_darwin.go` |
| 上次路径记忆 | `last_route.go` |
| 凭据、指纹与热重载 | `credentials.go` |
| 一次性配对码与 `peers.json` 统一存储 | `pair.go`, `peers.go` |
| 会话保活、动态端口与先连后断迁移 | `session.go`, `migration.go`, `status.go` |
| OpenVPN / Tailscale 适配 | `openvpn.go`, `tailscale.go` |
| macOS 安装、PF Helper 与权限 | `install.go`, `client_app.go` |
| 分级日志与自动轮转 | `logger.go`（`-log-level debug\|info\|warn\|error` / `SMOOTH_LOG_LEVEL`，默认 `info`，5MB 自动轮转） |
