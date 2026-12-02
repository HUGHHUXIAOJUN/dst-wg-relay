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
4. **进程级分流，不抢占主机日常网速**：客户端仅将目标游戏服务端进程的公网流量送入隧道（Linux `ip netns` / Windows 规划采用 `WinDivert` + `wireguard-go`），开服者同时看视频、下载、打其他游戏不走中转带宽。
5. **公益运营级防滥用与资源控制**：中转端通过 `dnsproxy` + `nftables` 动态出站白名单（仅放行游戏大厅/认证域名与玩家回包），防止被人当成免费梯子或肉鸡；支持单房间 `tc` 限速、租约心跳与握手超时双保险回收端口。
6. **兼作海外源服“玩家免安装加速器”与横向扩展**：配合“海外优化线路中转 + 海外内部 WireGuard”可为海外源服（如日本/新加坡机房）优化国内玩家入站体验并隐藏源服真实 IP；控制面（1H1G 即可）不转发游戏数据流，后续增加区域中转节点只需新机单独跑 `relay-agent` 接入，且通过 `gamespec` 模板可扩展支持其他联机游戏。

---

## 快速导航（推荐新环境接手必读）

如果你是在新电脑 / 家里继续开发本项目，建议先让 AI 或开发者阅读以下文档：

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
│   ├── control-server/   # 官网后端 + 调度 API + Portal 静态托管
│   ├── relay-agent/      # 公益中转机守护进程 (WireGuard + nftables + DNS白名单 + QoS)
│   └── host-client/      # 开服端客户端 (存档扫描/端口对齐 + 隧道生命周期 + 分流引擎)
├── internal/
│   ├── pkg/
│   │   ├── wgkey/        # 纯标准库 Curve25519 (X25519) WireGuard 密钥对生成与校验
│   │   ├── gamespec/     # 可扩展游戏模板 (DST 多世界配置、进程名、域名白名单)
│   │   └── proto/        # 控制面 / Relay / 客户端共享协议 DTO
│   ├── control/
│   │   ├── store/        # 持久化存储抽象 (JSON 文件原子存储 + SQLite/PG Schema)
│   │   ├── allocator/    # 连续端口块分配、内网 IP 分配、租约过期回收
│   │   └── server/       # HTTP API 服务、鉴权、内置 Portal 托管
│   ├── relay/
│   │   ├── wg/           # WireGuard Peer 动态管理 (Linux wg CLI / DryRun 模式)
│   │   ├── nft/          # nftables 动态 Map 与白名单 Set 生成 (原子 nft -f - / DryRun)
│   │   ├── qos/          # Linux tc 单房间限速
│   │   ├── dnsproxy/     # 10.66.0.1:53 白名单 DNS 代理 + 自动触发防火墙放行
│   │   ├── probe/        # 隧道内 Relay↔Host 探活 + 浏览器 /ping TCP 测速接口
│   │   └── agent/        # Relay 周期对账、僵尸握手清理、心跳上报
│   └── client/
│       ├── game/dst/     # 饥荒存档扫描、cluster.ini/server.ini 解析、端口备份对齐与还原
│       ├── divert/       # IPv4/TCP/UDP 零分配改写、校验和重算、内网/回环旁路判定
│       └── tunnel/       # 隧道引擎抽象 (DryRun 联调引擎 + wireguard-go/WinDivert 接入位)
├── web/portal/           # Vue 3 + Vite + TypeScript 控制面板原型
├── deploy/               # Linux 中转机 sysctl / setup 脚本 / systemd unit
└── .github/workflows/    # GitHub Actions 自动测试与跨平台构建
```

---

## 当前版本实现状态（MVP 骨架 + 联调闭环）

- **Go 核心模块（仅依赖 Go 1.22+ 标准库，无第三方编译门槛）**：
  - 完整实现控制面端口块调度、租约心跳、快照同步 API（`control-server`）
  - 完整实现中转机 DNS 白名单代理、`nftables` 原子脚本生成、`wg` 管理与对账循环（`relay-agent`，提供 `DryRun` 本地调试模式和 Linux 真实模式）
  - 完整实现饥荒多世界（Master + Caves + 附加世界）存档扫描与 `server_port` 自动对齐/恢复（`internal/client/game/dst`）
  - 实现客户端 IPv4 包头改写、RFC1071 增量校验和、回环/LAN 旁路过滤器（`internal/client/divert`）
  - **CI 验证状态**：GitHub Actions（`go vet`、`go test -v -race ./...`、Linux `amd64/arm64` 与 Windows `amd64` 交叉编译）已在首次推送后验证通过。
  - **待接真实数据面驱动**（详见 `docs/HANDOFF.md`）：`wireguard-go` 内存隧道对接与 Windows `WinDivert64.sys` 进程拦截器，以及生产环境 Linux 实机压测。
- **Web 控制台（`web/portal`）**：
  - Vue 3 + TypeScript + Vite 控制台原型，展示节点监控、活跃房间、一键申请测试隧道流程。

---

## 本地运行与构建（需安装 Go 1.22+ 与 Node 20+）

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

# 终端 3：运行客户端（自动持久化设备公钥、3.2 幂等防重房）
go run ./cmd/host-client run \
  --control http://127.0.0.1:8080 \
  --game dst \
  --shards 2 \
  --dry-run
```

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
relay-agent service start | stop | restart | uninstall
relay-agent kick <tunnel_id>            # 踢掉指定房间（也支持 --all 踢掉本节点全部房间）
relay-agent release                     # 从控制面释放当前节点、踢掉全部房间、停止并取消开机自启
host-client stop
```

### 3.1 通用 TCP/UDP 本地服务端口转发（Web / 后端 / 任意端口穿透）
无需 WinDivert 驱动或管理员权限，基于用户态 WireGuard + gVisor `netstack` 把本机或局域网内的任意服务映射至中转机公网端口（需目标节点启动 `relay-agent` 时开启 `--allow-tcp`）：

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
