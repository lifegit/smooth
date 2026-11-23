# Smooth 网络丝滑连接器

把你的多条链路汇总起来，自动升级降级链路。

## 原理

```text
Client 上的 SSH / RustDesk
            ↓
Client 上的 smooth
            ↓ 走一条可用链路
Host 上的 smooth
            ↓
Host 上的 SSH / RustDesk
```

Client 上的 smooth 负责选路，Host 上的 smooth 负责把连接交给对应的服务。

### 链路设置

| 默认顺序 | `-priority` 参数值 | 启用方式 |
| --- | --- | --- |
| 1. 雷电 | `thunderbolt` | 两台 Mac 启用「Thunderbolt 网桥」，插线后用 UDP 广播发现。已有会话时，也可用 Host 通过该会话报告的雷电网桥地址。 |
| 2. 局域网 | `lan` | 同一 IPv4 局域网自动发现。广播受限时，加`-lan IP` (填 host 的当前局域网 IP)。 |
| 3. OpenVPN | `openvpn` | 两端先连上可互访的 VPN。Host 上的 Tunnelblick 地址可自动发现，也可用 `-openvpn IP` 手动指定。 |
| 4. Tailscale | `tailscale` | 两端连上可互访的 tailnet。客户端从配对目录读取地址，无需加参数。 |

默认参数为 `-priority thunderbolt,lan,openvpn,tailscale`，按从左到右的顺序尝试，省略的链路禁用。例如 `-priority lan,tailscale` 只尝试局域网和 Tailscale。

- Host 会通过已连通的 smooth 会话报告 OpenVPN 地址。若只有 OpenVPN 可用，使用 Host 在 VPN 连通时生成或更新的 `.client/`，也可以直接指定 `-openvpn`。
- 切换时可能短暂停顿。进入重连后，smooth 最多尝试恢复约 30 秒。应用先超时、Host 重启或恢复超时，都需要重新连接。OpenVPN 和 Tailscale 仍由各自的应用建立连接。

### 链路升级

连接正常时，Client 只探测比当前链路优先级更高的候选。找到可用链路后，现有会话会切过去。

| 当前链路（默认顺序） | 探测 |
| --- | --- |
| 雷电 | 无 |
| 局域网 | 雷电 |
| OpenVPN | 雷电、局域网 |
| Tailscale | 雷电、局域网、OpenVPN |

macOS 网卡状态或 IP 地址变化、Host 报告新的雷电或 OpenVPN 地址都会触发升级探测。另每 15 秒补查一次。

### 链路降级

当前链路断开后，Client 按 `-priority` 从头尝试，找到可用链路后继续原会话，并补发尚未确认的数据。


## CLI 命令

| 命令 | 用途 |
| --- | --- |
| `init` | 生成 Host 和 Client 的配对凭据。 |
| `host` | 启动主机端，接收连接并转发给 SSH 或 RustDesk。 |
| `client` | 启动客户端，提供 SSH 和 RustDesk 的本地入口。 |
| `proxy-ssh` | 供 OpenSSH 的 `ProxyCommand` 按需启动 SSH 代理。 |
| `status` | 分别统计当前用户的 Host 入站和 Client 出站会话，显示各自的链路和状态。 |
| `install` | 安装全局命令，并启用或取消 macOS 自启。 |

各命令的参数通过 `-h` 查看。


## Host 主机端

在项目目录执行：

```sh
# 编译 Apple Silicon 版本
GOOS=darwin GOARCH=arm64 go build -o smooth-apple .
# 只首次执行一次，生成配对凭据。`.host` 留在 Host，`.client` 整个复制到 Client。
./smooth-apple init
# 每次需要启动主机端时运行。读取凭证并持续网络发现服务。
./smooth-apple host
```

- `init` 默认在当前目录生成 `.host/` 和 `.client/`。用 `-dir` 可指定生成位置。
- Host 监听 TCP `42181` 接收连接，监听 UDP `42182` 响应雷电和局域网自动发现。SSH 和 RustDesk 客户端无需填写这两个端口。
- 按 `Ctrl+C` 可退出 Host 或 Client，并释放该进程监听的端口。
- 按需打开：
  - **SSH**：在 Mac 打开「系统设置 → 通用 → 共享」，点「远程登录」旁的 ⓘ，打开「远程登录」。在「允许访问」里选「仅这些用户」，添加用于 SSH 登录的账号（例如 `yxs`）。[Apple 设置说明](https://support.apple.com/zh-cn/guide/mac-help/mchlp1066/mac)
  - **RustDesk**：在 Mac 打开「RustDesk → 设置 → 安全」，在安全选项里开启「允许直接 IP 访问」，端口保留默认的 `21118`。[RustDesk 设置说明](https://rustdesk.com/docs/en/self-host/client-configuration/advanced-settings/#direct-server)

### install 安装和自启

- `install` 安装全局命令并启用自启。重新安装时，会停止并重新启动已有的受管实例，当前会话需要重连。
- 传入参数可直接运行，未传入需交互。
- 如果端口已被手动启动的实例占用，自启任务会在下次开机或登录时接管。取消自启也会停止正在运行的受管实例，程序和凭据会保留。
- 两端都安装 `/usr/local/bin/smooth`，之后可在任意目录运行 `smooth`。手动运行 Host、Client 或 SSH 代理时，当前目录没有凭据会自动使用安装目录里的凭据。

凭据：
- **Host** 开机启动。凭据从 `.host/` 自动复制到 `/Library/Application Support/Smooth/.host/`。
- **Client** 登录后从 `~/Applications/Smooth.app` 启动。启动时主动检查本地网络。macOS 弹出权限提示时，允许 Smooth 访问本地网络。凭据自动复制到 `~/Library/Application Support/Smooth/.client/`。


## Client 客户端

### MacBook Pro

```sh
# 编译 Intel Mac 版本
GOOS=darwin GOARCH=amd64 go build -o smooth-intel .
```

将 `smooth-intel` 和完整的 `.client/` 目录复制到 Client，放在同一目录。Finder 中按 `⌘⇧.` 可显示隐藏目录。在终端进入该目录后运行：

```sh
./smooth-intel client
```

#### SSH

将下面配置加入 `~/.ssh/config`，把 `User` 设为 Host 上允许远程登录的账号，再执行 `ssh smooth`：

```sshconfig
Host smooth
User root
HostName 127.0.0.1
Port 2222
```

ProxyCommand 还可以按需启动的 SSH 代理（上述二选一）。每次执行 ssh smooth，OpenSSH 会临时启动 smooth 来选路和转发。这样可以只在用 SSH 时自动启动连接器，也无需提前运行  `./smooth-intel client` 长期监听端口。

```sshconfig
Host smooth
User root
ProxyCommand "$HOME/smooth/smooth-intel" proxy-ssh -dir "$HOME/smooth/.client"
```

#### RustDesk

RustDesk 客户端输入 `smooth.localhost:2223`。若名称无法解析，填 `127.0.0.1:2223`。


### Android

```sh
# 编译 ARM64 版本
CGO_ENABLED=0 GOOS=android GOARCH=arm64 go build -o smooth-android-arm64 .
```

`smooth-android-arm64` 和 `.client` 复制到  [Termux](https://github.com/termux/termux-app#installation) 的私有目录，运行：

```sh
chmod 700 smooth-android-arm64
./smooth-android-arm64 client -priority lan,tailscale
```

 - SSH 和 RustDesk 使用同样的地址和端口。
 - 若手机无法解析 `smooth.localhost`，用 `127.0.0.1`。
 - 局域网自动发现失败，且希望走局域网时追加 `-lan` ，填主机端当前的局域网 IP」。
 - Android 同一用户只能启用一个系统 VPN，OpenVPN 和 Tailscale 需在对应 App 中手动切换。