# dst-wg-relay

基于 **WireGuard + 进程级分流 + 动态 nftables 映射** 的零门槛游戏联机穿透与公益中转服务（首期重点适配《饥荒联机版 / Don't Starve Together》多世界/洞穴开服）。

> **核心体验目标**
> - **进服的普通玩家**：**零安装**，不用装任何加速/穿透软件，直接在游戏官方大厅或用中转节点 `公网IP:端口` 连入。
> - **无公网 IP 的开服者**：运行专用客户端，只把游戏服务端进程流量送进公益节点 WireGuard 隧道，本地其余上网/游戏完全不走隧道；客户端自动对齐主世界与洞穴端口，保证官方大厅正常显示并可下洞穴。

---

## 快速导航（推荐新环境接手必读）

如果你是在新电脑 / 家里继续开发本项目，建议先让 AI 或开发者阅读以下文档：

- **[docs/HANDOFF.md](docs/HANDOFF.md)**：完整前序讨论沉淀、技术决策依据（为什么不用 FRP / Tailscale、饥荒大厅上报与多世界原理、OCI ARM64 兼容性结论）、**当前已实现 vs 待接入清单**与优先级 Roadmap。
- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**：三端架构（官网 Control Plane、公益 Relay Node、开服 Host Client）与目录模块职责。
- **[docs/NETWORK_DESIGN.md](docs/NETWORK_DESIGN.md)**：数据包流转路径（DNAT/SNAT、`nftables` O(1) Map、DNS 联动动态出站白名单防滥用、`WinDivert` 进程分流原理、Linux `sysctl` 基线）。
- **[docs/PROTOCOL.md](docs/PROTOCOL.md)**：控制面、Relay Agent、客户端之间的 HTTP/JSON 接口契约与端口分配状态机。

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
# 终端 1：构建并启动控制面（默认监听 :8080，含控制台接口）
go run ./cmd/control-server --listen :8080 --data ./data/control-state.json --admin-token dev-admin-secret

# 终端 2：以 DryRun 模式启动 Relay Agent（注册为测试节点并定期对账打印 nftables/wg 操作）
go run ./cmd/relay-agent \
  --control http://127.0.0.1:8080 \
  --admin-token dev-admin-secret \
  --node-id dev-hk-1 \
  --public-ip 203.0.113.10 \
  --dry-run

# 终端 3：运行客户端预览/绑定测试（支持自动扫描饥荒存档并申请连续端口）
go run ./cmd/host-client \
  --control http://127.0.0.1:8080 \
  --game dst \
  --shards 2 \
  --dry-run
```

### 3. 启动 Web 控制台开发服务器
```bash
cd web/portal
pnpm install
pnpm dev
```
