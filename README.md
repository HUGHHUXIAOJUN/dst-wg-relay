# dst-wg-relay

基于 **WireGuard + 进程级分流 + 动态 nftables 映射** 的零门槛游戏联机穿透与公益中转服务（首期重点适配《饥荒联机版 / Don't Starve Together》多世界/洞穴开服）。

> **核心体验目标**
> - **进服的普通玩家**：**零安装**，不用装任何加速/穿透软件，直接在游戏官方大厅或用中转节点 `公网IP:端口` 连入。
> - **无公网 IP 的开服者**：运行专用客户端，只把游戏服务端进程流量送进公益节点 WireGuard 隧道，本地其余上网/游戏完全不走隧道；客户端自动对齐主世界与洞穴端口，保证官方大厅正常显示并可下洞穴。

---

## 这套架构能做到什么（核心能力）

1. **无公网 IP 本地开服且官方大厅可见**：处于 CGNAT / 多层路由器后的本地电脑也能把服务暴露到公网，并且因为出站大厅注册流量统一从中转机出口，官方大厅里会直接展示中转节点的公网 IP:端口。
2. **进服玩家完全零安装**：路人或朋友不用装任何穿透客户端/虚拟网卡工具，直接打开原版游戏从官方大厅点房进入。
3. **原生支持多世界 / 洞穴无缝衔接**：针对《饥荒联机版》一次申请连续公网 UDP 端口组，自动备份并对齐 `Master` / `Caves` / 附加世界的 `server_port`（退出可自动还原），`127.0.0.1` 本地 Shard 同步旁路直通。
4. **进程级分流，不抢占主机日常网速**：客户端仅将目标游戏服务端进程的公网流量送入隧道（Windows 采用 `WinDivert + wireguard-go` 内存隧道，Linux 采用 `ip netns` 网络命名空间隔离），开服者同时看视频、下载、打其他游戏不走中转带宽；同时支持纯用户态 `gVisor netstack` 端口映射（`--forward`）与受控 SOCKS5 全流量出口代理（`--socks5`），免驱动即可跨平台运行。
5. **公益运营级防滥用与资源控制**：中转端通过 `dnsproxy` + `nftables` 动态出站白名单（仅放行游戏大厅/认证域名与玩家回包），配合按 Peer 的 UDP/TCP SYN 防洪限速与私网/云元数据拦截，防止被人当成免费梯子或肉鸡；支持单房间 `tc` 限速、月流量统计与超限熔断、租约心跳与握手超时双保险回收端口。
6. **兼作海外源服“玩家免安装加速器”与横向扩展**：配合“海外优化线路中转 + 海外内部 WireGuard”可为海外源服（如日本/新加坡机房）优化国内玩家入站体验并隐藏源服真实 IP；控制面（1H1G 即可）不转发游戏数据流，后续增加区域中转节点只需新机单独跑 `relay-agent` 接入，且通过内置/节点 `gamespec` 模板可扩展支持其他联机游戏。

---

## 快速下载与从零安装（新手必看）

* **开源仓库**：[https://github.com/HUGHHUXIAOJUN/dst-wg-relay](https://github.com/HUGHHUXIAOJUN/dst-wg-relay)
* **预编译安装包下载**：👉 **[GitHub Releases 最新版本下载](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest)**（[全部历史版本](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases)）
* **保姆级分场景从零教程**：👉 **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**（按「只装控制面板 / 只做中转节点 / 只需开服端」完全拆解，照顾零基础新手）

### 构建产物与架构对照表（仅在推送 `v*` Tag 时自动构建发布）

Linux 可执行 `uname -m` 确认架构：`x86_64` 选 **`amd64`**，`aarch64` 选 **`arm64`**。

| 下载压缩包 | 适用角色 | 适用系统 / 架构 | 说明（解压即用，无需东拼西凑） |
| --- | --- | --- | --- |
| [`dst-wg-relay-panel-linux-amd64.tar.gz`](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-panel-linux-amd64.tar.gz) | **控制面板** | Linux `x86_64` | 含 `control-server` + 已编译前端 `web/portal/dist/` + 示例配置 |
| [`dst-wg-relay-panel-linux-arm64.tar.gz`](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-panel-linux-arm64.tar.gz) | **控制面板** | Linux `ARM64` | 同上（适用 OCI ARM / 树莓派等） |
| [`dst-wg-relay-node-linux-amd64.tar.gz`](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-node-linux-amd64.tar.gz) | **中转节点** | Linux `x86_64` | 含 `relay-agent` + 一体化安装脚本 `setup-relay.sh` + `sysctl.conf` |
| [`dst-wg-relay-node-linux-arm64.tar.gz`](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-node-linux-arm64.tar.gz) | **中转节点** | Linux `ARM64` | 同上 |
| [`dst-wg-relay-client-windows-amd64.zip`](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-client-windows-amd64.zip) | **开服客户端** | Windows 64位 | 含 `host-client.exe` + 官方 `WinDivert.dll` / `WinDivert64.sys` + 示例配置 |
| [`dst-wg-relay-client-linux-amd64.tar.gz`](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-client-linux-amd64.tar.gz) | **开服客户端** | Linux `x86_64` | 含 `host-client` + `run-dst-in-netns.sh` + 示例配置 |
| [`dst-wg-relay-client-linux-arm64.tar.gz`](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-client-linux-arm64.tar.gz) | **开服客户端** | Linux `ARM64` | 同上 |

### 按场景一句话快速起步（详细步骤见 [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)）

* **我只装面板（Layer 1）**：下载 `dst-wg-relay-panel-linux-<架构>.tar.gz` 解压，放行 `8080/tcp`，直接执行 `./control-server --admin-token 你的管理员密码` 即可访问控制台。
* **我只做节点（Layer 2）**：放行安全组 `51820/udp`、`20000-21000/udp`、`18080/tcp` 后，**一条 `.sh` 脚本全自动完成环境初始化 + 安装 + 启动**（无需单独下载 `sysctl.conf` 或二进制）：
  ```bash
  curl -fsSL https://raw.githubusercontent.com/HUGHHUXIAOJUN/dst-wg-relay/main/deploy/relay-init/setup-relay.sh -o setup-relay.sh
  sudo bash setup-relay.sh --control http://面板地址:8080 --enroll-token <Token> --node-id node-01 --public-ip <节点公网IP> --dns-proxy
  ```
* **我只要开服（Layer 3）**：Windows 下载解压 `dst-wg-relay-client-windows-amd64.zip`，从面板下载对应节点的 `host-client.json` 放到 `host-client.exe` 同目录，游戏开服右键**以管理员身份运行** `host-client.exe` 后再开游戏；Linux 用 `sudo ./host-client` 并用 `sudo ip netns exec dstns <游戏启动命令>` 启动游戏；进服玩家**零安装**。

---

## 快速导航（推荐新环境接手必读）

如果你是在新电脑 / 家里继续开发本项目，建议先阅读以下文档：

- **[docs/DEPLOYMENT.md](docs/DEPLOYMENT.md)**（⭐ **零基础从零安装指南，新手必看**）：按「只安装面板 / 只做节点 / 只需要开服端」三大场景拆解完整操作步骤、架构/包对应说明与常见踩坑排查。
- **[docs/REFERENCE.md](docs/REFERENCE.md)**（⭐ **全量参数与接口总览，AI/新开发者必读**）：三层架构全量命令行/环境变量/JSON 配置参数表、无参数默认执行行为、JSON 加载与优先级规则、4 大模式对比、游戏规则扩展 Schema 与控制面 HTTP/gRPC 接口清单。
- **[docs/HANDOFF.md](docs/HANDOFF.md)**：完整前序讨论沉淀、技术决策依据（为什么不用 FRP / Tailscale、饥荒大厅上报与多世界原理、OCI ARM64 兼容性结论）、**当前已实现 vs 待接入清单**与优先级 Roadmap。
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**：三端架构（官网 Control Plane、公益 Relay Node、开服 Host Client）与目录模块职责。
- **[docs/NETWORK_DESIGN.md](docs/NETWORK_DESIGN.md)**：数据包流转路径（DNAT/SNAT、`nftables` O(1) Map、DNS 联动动态出站白名单防滥用、`WinDivert` 进程分流原理、Linux `sysctl` 基线）。
- **[docs/PROTOCOL.md](docs/PROTOCOL.md)**：控制面、Relay Agent、客户端之间的 HTTP/JSON 接口契约与端口分配状态机。
- **[docs/LATENCY.md](docs/LATENCY.md)**：两段延迟拆分设计（`用户↔中转 TCP 参考` vs `中转↔房主隧道探测`）与后续替换 WebRTC/UDP 测速指引。

---

## 目录结构

```text
dst-wg-relay/
├── cmd/
│   ├── control-server/   # 官网后端 + 调度 API + gRPC 推送 + Portal 静态托管
│   ├── relay-agent/      # 公益中转机守护进程 (WireGuard + nftables + DNS白名单 + QoS + 流量限额)
│   └── host-client/      # 开服/穿透客户端 (DST端口对齐 + WinDivert/netns + netstack转发/SOCKS5)
├── internal/
│   ├── pkg/
│   │   ├── wgkey/        # 纯标准库 Curve25519 (X25519) WireGuard 密钥对生成与校验
│   │   ├── gamespec/     # 内置嵌入式游戏模板 (presets/*.json) 与节点自定义模板合并
│   │   ├── proto/        # 控制面 / Relay / 客户端共享协议 DTO
│   │   ├── pushrpc/      # 基于 HTTP/2 (h2c/gRPC) 的控制面主动推送通道
│   │   ├── jsoncfg/      # 三端统一的 JSON 配置发现、严格解析与优先级覆盖
│   │   ├── identity/     # 设备公钥、节点凭证与运行时元数据持久化
│   │   └── svcctl/       # systemd / Windows 自启管理与本地状态控制端点
│   ├── control/
│   │   ├── auth/         # PBKDF2 账号体系、会话与防爆破锁定
│   │   ├── store/        # 持久化存储 (SQLite WAL 主存储 + JSON 存储与自动迁移)
│   │   ├── allocator/    # 连续/指定端口块分配、内网 IP 分配、租约过期与节点生命周期管理
│   │   └── server/       # HTTP REST API、外网安全组可达性探测、gRPC 推送与 Portal 托管
│   ├── relay/
│   │   ├── wg/           # WireGuard Peer 动态管理 (Linux wg CLI / DryRun 模式)
│   │   ├── nft/          # nftables 动态 Map/防洪限速与白名单 Set 生成 (原子 nft -f - / DryRun)
│   │   ├── qos/          # Linux tc 单房间出向限速
│   │   ├── traffic/      # 网卡流量统计 (/proc/net/dev + vnstat) 与月度配额熔断
│   │   ├── dnsproxy/     # 10.66.0.1:53 白名单 DNS 代理 + 自动触发防火墙放行
│   │   ├── probe/        # 隧道内 Relay↔Host 探活、/ping 限流测速与 UDP/TCP 安全组回显
│   │   └── agent/        # Relay 周期对账、gRPC 推送响应、僵尸握手/闲置清理、地理识别与热加载模板
│   └── client/
│       ├── game/dst/     # 饥荒存档扫描、cluster.ini/server.ini 解析、端口备份对齐与还原
│       ├── divert/       # IPv4/TCP/UDP 包与端口双向改写、校验和重算、Windows WinDivert 进程分流
│       └── tunnel/       # 多引擎实现 (WinDivert+wireguard-go / Linux netns / netstack转发与SOCKS5 / DryRun)
├── web/portal/           # Vue 3 + Vite + TypeScript 控制面板 (节点监控、参数生成器与房间管理)
├── deploy/               # Linux 中转机/客户端脚本、systemd unit 与三端 JSON 示例配置
└── .github/workflows/    # GitHub Actions 自动测试、跨平台构建与 WinDivert 打包
```

---

## 当前版本实现状态

- **Go 核心模块（Go 1.25+，支持 `CGO_ENABLED=0` 跨平台静态编译）**：
  - 引入 `wireguard-go`、`gVisor netstack`、`gRPC` 与 `modernc.org/sqlite` 等核心依赖，并在全三端接入 `jsoncfg` 统一 JSON 配置预设支持。
  - **控制面 (`control-server`)**：完整实现 SQLite WAL 持久化（兼容旧 JSON 自动迁移）、PBKDF2 账号登录与 3 次错误锁定、连续/指定端口块调度与 `exclude_ports` 避让、外网安全组 TCP/UDP 可达性探活、HTTP/2 `h2c`（及可选独立 `--grpc-listen`）gRPC 主动推送。
  - **中转端 (`relay-agent`)**：完整实现 `wg` CLI、`nftables` UDP/TCP DNAT 与动态/静态出站白名单、UDP/TCP SYN 防洪、`--allow-egress` 受控出口、`/proc/net/dev` + `vnstat` 月流量配额熔断与重置、`--instance` 多实例隔离、CLI `release` / `kick`，并提供 `--dry-run` 本地联调模式。
  - **客户端 (`host-client`)**：完整实现四大工作模式（DST 多世界预探测与 `server.ini` 自动对齐/还原、通用游戏免改本地端口 NAT、纯用户态 `netstack` `--forward` 端口映射、`--socks5` 受控出口网关），以及 Windows `WinDivert + wireguard-go`、Linux `ip netns`、`DryRun` 引擎。
  - **CI / 发布流程**：[ci.yml](.github/workflows/ci.yml) 在日常 push / PR 时运行 `go vet`、`go test -v -race ./...` 与 `web/portal` 构建检查；[release.yml](.github/workflows/release.yml) 仅在推送 `v*` Tag 时自动交叉编译全架构完整压缩包、校验打包官方 WinDivert 2.2.2 并发布到 GitHub Releases。
- **Web 控制台（`web/portal`）**：
  - Vue 3 + TypeScript + Vite 界面，支持**白色（浅色）/ 黑色（深色）主题一键切换**与仓库快捷入口，提供控制面状态、节点分段延迟与安全组可达性展示、流量监控与重置、账号登录/注册与 `EnrollToken` 管理、节点释放与踢房操作，以及交互式 `relay-agent` / `host-client` 启动命令与 JSON 配置导出（`relay-agent.json` / `host-client.json`）。

---

## 本地运行与构建（需安装 Go 1.25+ 与 Node 22+）

### 1. 运行测试
```bash
go test ./...
```

### 2. 本地模拟三端联调（Windows / macOS / Linux 均可）
无需 root 或真实 WireGuard 驱动即可用 `--dry-run` 跑通**控制面调度 ↔ Relay 规则生成 ↔ 客户端扫描与租约心跳**：

```bash
# 终端 1：构建并启动控制面（默认 SQLite ./data/control.db，同时托管 HTTP API、控制台与 gRPC 主动推送）
go run ./cmd/control-server --listen :8080 --data ./data/control.db --admin-token dev-admin-secret

# 终端 2：以 DryRun 模式启动 Relay Agent（支持 --private 注册私有节点）
go run ./cmd/relay-agent run \
  --control http://127.0.0.1:8080 \
  --enroll-token dev-admin-secret \
  --node-id dev-hk-1 \
  --public-ip 203.0.113.10 \
  --dry-run

# 终端 3：运行客户端（自动持久化设备公钥与 session_key，断线重连幂等复用原端口）
go run ./cmd/host-client run \
  --control http://127.0.0.1:8080 \
  --game dst \
  --shards 2 \
  --dry-run
```

### 2.1 通过 JSON 配置文件启动（支持自动发现与 Windows 双击）
三端均支持通过 `--config <路径>` 或自动发现（可执行文件同目录 / 当前目录 / Linux `/etc/dst-wg-relay/`）加载同名 JSON 配置文件（优先级：`命令行参数 > 环境变量 DWR_* > JSON 配置文件 > 默认值`，详见 [docs/REFERENCE.md](docs/REFERENCE.md)）：
- 服务端示例：[deploy/systemd/control-server.example.json](deploy/systemd/control-server.example.json)
- 中转端示例：[deploy/systemd/relay-agent.example.json](deploy/systemd/relay-agent.example.json)
- 客户端示例：[deploy/client-windows/host-client.example.json](deploy/client-windows/host-client.example.json)（重命名为 `host-client.json` 放在 `host-client.exe` 同目录即可双击启动）

### 3. 日常运维指令与开机自启（`relay-agent` / `host-client` 通用）
两个端均内置以下管理命令，方便在 Linux / Windows 查看状态和加入开机启动：

```bash
# 查看当前运行状态、已挂载房间/端口与开机自启状态
relay-agent status
host-client status

# 安装并开启开机自启（Linux 自动安装 systemd Restart=on-failure 服务；Windows 写入当前用户开机启动）
sudo relay-agent service install --control https://ctrl.example.com --enroll-token <TOKEN> --node-id hk-1 --public-ip <IP>
host-client service install --control https://ctrl.example.com --cluster-dir "<存档路径>"

# 常用启停 / 重启 / 踢房间 / 释放节点（网页点击“释放节点”也会自动停用代理并关闭开机自启）
relay-agent service start | stop | restart | uninstall | status
relay-agent kick <tunnel_id>            # 踢掉指定房间（也支持 --all 踢掉本节点全部房间）
relay-agent release                     # 从控制面释放当前节点、踢掉全部房间、停止并取消开机自启
host-client stop
host-client service start | stop | restart | uninstall | status
```

### 3.1 通用 TCP/UDP 本地服务端口转发（Web / 后端 / 任意端口穿透）
无需 WinDivert 驱动或管理员权限，基于用户态 WireGuard + gVisor `netstack` 把本机或局域网内的任意服务映射至中转机公网端口（转发 TCP 或 `both:` 需目标节点开启 `--allow-tcp`；纯 `udp:` 映射默认即可使用）：

```bash
# 1. 中转节点开启 TCP+UDP 转发能力（建议搭配 --private 作为私有穿透节点）
sudo relay-agent run --control https://ctrl.example.com --enroll-token <TOKEN> \
  --node-id my-fwd --public-ip <公网IP> --allow-tcp --private

# 2. 客户端把本地 localhost:2888 Web 服务和 7777/udp 服务同时暴露到公网（支持开机自启）
host-client run --control https://ctrl.example.com --token <TOKEN> --node my-fwd \
  --forward 127.0.0.1:2888 --forward udp:127.0.0.1:7777
```

### 3.2 通用游戏“免改配置”端口改写 NAT 与自定义公网端口
* **饥荒默认对齐模式**：传入 `--cluster-dir "<存档路径>"` 时保持自动修改 `server.ini` 对齐公网端口，兼容官方大厅上报。
* **免改本地端口改写模式**：如 `--game palworld`（自动识别本地 `8211/udp` ↔ 公网随机端口），或对节点已开放的自定义模板手动覆盖：
  ```bash
  # 本地游戏固定监听 25565，向支持该模板与 --allow-tcp 的节点申请指定公网端口 20025（若被占用或未开放会被节点拒绝）
  host-client run --control https://ctrl.example.com --token <TOKEN> --node my-fwd \
    --game mc --local-ports 25565 --public-ports 20025 --proto tcp --process-names java.exe
  ```

### 3.3 全流量受控出口 / SOCKS5 网关模式（`--allow-egress` + `--socks5`）
无需系统级虚拟网卡与管理员权限，即可让浏览器 / 终端 / curl / 游戏启动器将全流量（TCP + UDP + 隧道内 DNS 解析）通过 WireGuard 经中转机公网出口发出（节点默认关闭，需显式开启 `--allow-egress` 并自动屏蔽内网/云元数据防 SSRF）：

```bash
# 1. 中转节点开启受控出口网关（强烈建议配合 --private 与 --rate-mbps / --monthly-limit-gb）
sudo relay-agent run --control https://ctrl.example.com --enroll-token <TOKEN> \
  --node-id my-egress --public-ip <公网IP> --allow-egress --private

# 2. 客户端启动本地 RFC1928 SOCKS5 代理（支持 TCP + UDP + 可选账号认证，不消耗公网 DNAT 端口）
host-client run --control https://ctrl.example.com --token <TOKEN> --node my-egress \
  --socks5 127.0.0.1:10808
```

### 4. 单台服务器同时接入多个控制面板（方案 B：多实例隔离）
使用 `--instance` 为每个面板分配独立的 WireGuard 接口、端口池、内网网段、测速端口与 `nftables` 表，互不干扰（一个面板释放节点不会影响另一面板）：

```bash
# 1. 初始化两个独立 WireGuard 接口（wg0 与 wg1）
sudo ./deploy/relay-init/setup-relay.sh 51820 10.66.0.1/16 wg0
sudo ./deploy/relay-init/setup-relay.sh 51821 10.67.0.1/16 wg1

# 2. 分别安装为独立 systemd 实例
sudo relay-agent service install --instance panel1 \
  --control https://panel1.example.com --enroll-token <TOKEN1> \
  --node-id hk-p1 --public-ip <公网IP> --wg-iface wg0 --wg-port 51820 \
  --tunnel-cidr 10.66.0.0/16 --port-start 20000 --port-end 20499 --probe-listen :18080 --dns-proxy

sudo relay-agent service install --instance panel2 \
  --control https://panel2.example.com --enroll-token <TOKEN2> \
  --node-id hk-p2 --public-ip <公网IP> --wg-iface wg1 --wg-port 51821 \
  --tunnel-cidr 10.67.0.0/16 --port-start 20500 --port-end 20999 --probe-listen :18081 --dns-proxy

# 3. 按实例名查看或启停
relay-agent status --instance panel2
sudo relay-agent service restart --instance panel2
```

### 5. 启动 Web 控制台开发服务器
```bash
cd web/portal
pnpm install
pnpm dev
```
