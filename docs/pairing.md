# 免拷证书配对设计（`smooth pair`）

## 1. 设计目标

通过一次性 6 位配对码完成双向互信，达到：
1. **私钥永不离开本机**：两端各自在本地生成同时具备 `ServerAuth + ClientAuth` 的对等证书（macOS 默认存入 `~/Library/Application Support/Smooth/`）。
2. **一次配对，双向互连**：配对一次后，双方均可直接运行 `smooth run` 双向收发连接，无需手工拷贝证书。
3. **零外部依赖**：仅使用 Go 标准库（`crypto/ecdh`, `crypto/hmac`, `crypto/sha256`, `crypto/x509`）。
4. **不干扰后台 `smooth run`**：使用独立临时配对端口（默认 TCP `42183` / UDP `42184`），配对成功后后台运行中的入站服务自动热重载 `peer.pem`，无需重启。
5. **支持多设备与元数据双向同步**：同一台机器可配对多台 Mac 与 Android，互不覆盖；配对成功时双方互相交换 Tailscale 地址、OpenVPN 地址以及本机 `.local` 主机名（`peer-host.txt`）。

---

## 2. 配对流程与安全握手

```mermaid
sequenceDiagram
    participant H as Host (smooth pair)
    participant C as Client (smooth pair <6位码>)

    Note over H: 本地确保 cert.pem/key.pem<br/>生成 6 位随机码 code<br/>开启 Bonjour(含AWDL) + UDP 42184
    Note over C: 本地确保 cert.pem/key.pem<br/>通过 Bonjour/UDP 自动发现 Host<br/>(或 -host 直接指定地址)

    C->>H: 1. ClientHello {X25519 PubC, NonceC, ClientCertPEM, tailscale, openvpn, localHost}
    Note over H: 计算 shared = X25519(PrivH, PubC)<br/>authKey = SHA256("smooth-pair/1" || shared || code || NonceC || NonceH || ClientDER || HostDER)<br/>hostMAC = HMAC(authKey, "host" || tailscale || openvpn)
    H->>C: 2. HostHello {X25519 PubH, NonceH, HostCertPEM, hostMAC, tailscale, openvpn, localHost}

    Note over C: 派生相同 authKey<br/>常量时间校验 hostMAC (不通过立刻中止, 不写盘)<br/>clientMAC = HMAC(authKey, "client" || tailscale || openvpn)
    C->>H: 3. ClientConfirm {clientMAC}

    Note over H: 常量时间校验 clientMAC<br/>连续失败 3 次立即关闭配对窗口<br/>校验通过: 追加 ClientCert 到 peer.pem<br/>同步写入 tailscale.json / openvpn-addresses / peer-host.txt
    H->>C: 4. HostResult {ok: true}
    Note over C: 保存 HostCert 到 peer.pem<br/>同步写入 tailscale.json / openvpn-addresses / peer-host.txt
```

### 安全特性说明
- **防中间人替换证书**：`ClientDER`、`HostDER`、双方临时 X25519 公钥协商出的 `shared` 以及 6 位 `code` 全部绑定进 `authKey` 转录；不知道 `code` 的攻击者无法伪造 `hostMAC` 或 `clientMAC`。
- **防暴力猜解 6 位码**：
  - 每次握手使用独立临时 X25519 密钥对与 16 字节随机 Nonce，无法离线重放。
  - Host 端限制配对窗口（默认 2 分钟）且累计 **3 次校验失败**立即终止配对服务。
  - Bonjour 实例名与 UDP 发现包中仅携带 `pairTag(code) = SHA256("smooth-pair-tag:" + code)[:6]`，不暴露明文配对码。

---

## 3. 多客户端信任与 Host 热重载

### 3.1 多客户端证书追加
`appendTrustedCert(dir, certPEM)`（`credentials.go`）：
- 解析并校验新证书为合法 X.509 证书。
- 扫描现有 `peer.pem` 中所有 PEM 块，按 DER 字节去重。
- 去重后拼接写入临时文件再原子 `os.Rename` 覆盖 `peer.pem`（权限 `0600`）。

### 3.2 Host `ClientCAs` 热重载
`tlsConfig(dir, host=true)` 在 `tls.Config` 上注册 `GetConfigForClient` 回调：
- 每次新 TLS 握手时检查 `peer.pem` 的 `ModTime` 与 `Size`（单次 `os.Stat`）。
- 文件未变化直接返回缓存的 `*tls.Config`；文件变化时重新解析 `peer.pem` 构建新的 `x509.CertPool` 并原子替换缓存。
- 因此，通过 `launchd` 常驻运行的 `smooth run -host-only` 在执行 `smooth pair` 配对新设备后立即可用，无需重启。

### 3.3 多对端出站 TLS 指纹强绑定
虽然多个对端证书都存在同一份 `peer.pem` 中，但 Client 为每个出站对端构建独立的 `pinPeerFingerprint(clientTLS, fp)`（`credentials.go`）：
- 在 `VerifyPeerCertificate` 回调中严格校验对端实际出示的证书指纹必须等于目标 `fp`；
- 即使局域网 DHCP 发生 IP 漂移把旧 IP 分配给了另一台已配对设备，也会在 TLS 握手阶段直接拒绝，彻底杜绝多对端串线。

---

## 4. 凭据目录收口

所有配对产出的文件均以 `0600` 权限保存在同一凭据目录（macOS 默认 `~/Library/Application Support/Smooth/`，目录权限 `0700`）：
- `cert.pem` / `key.pem`：本机双向对等证书与私钥
- `peer.pem`：已信任对端证书集合（支持多设备追加）
- `peers.json`：按 16 位证书指纹索引的对端元数据集合（统一收口 `hostname`、`loopback`、`tailscale`、`openvpn`、`lastRoute`；隧道中收到对端新 OpenVPN IP 时自动落盘更新，并自动兼容迁移旧版零散文件）
