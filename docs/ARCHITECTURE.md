# 系统架构设计（ARCHITECTURE）

## 1. 设计目标与边界

`dst-wg-relay` 解决的核心问题是：**没有公网 IP 的玩家本地开服，让普通路人玩家零安装直连并能从游戏官方大厅进入**，并在此基础上支持免改配置端口改写 NAT、通用 TCP/UDP 本地服务穿透（`--forward`）与受控全流量 SOCKS5 出口代理（`--socks5`）。

设计上坚持四项原则：
1. **数据流不经过控制面**：官网（`control-server`）只下发控制信令和端口租约，所有游戏/转发数据包只在 `开服客户端 <-> 公益中转机 <-> 玩家/目标服务` 之间流转。
2. **按模式适配端口映射策略**：对依赖上报本地监听端口的游戏（`require_port_align=true`，如《饥荒联机版》）自动改写配置保证 `本地端口 == 公网端口`；对免改本地端口的游戏（`require_port_align=false` 或 `--local-ports`）自动执行双向端口改写 NAT；对 `--forward` 直接转发至本地目标地址；对 `--socks5` 不消耗节点公网 DNAT 端口。
3. **只分流目标进程或指定入口，不劫持整机网络**：游戏模式采用进程/命名空间级分流（Windows `WinDivert + wireguard-go`、Linux `ip netns`），显式放行回环与内网网段；服务转发与 SOCKS5 模式运行于纯用户态 `wireguard-go/tun/netstack`，无需修改宿主机全局路由。
4. **推拉结合的最终一致性对账（Reconciliation）**：中转机不把内存当成唯一真值源，通过周期性快照拉取与控制面 gRPC 主动推送对齐本地 `wg` 和 `nftables` 状态，断网重启后自动自愈。

---

## 2. 三大运行组件职责

### 2.1 Control Plane (`cmd/control-server`)
* **持久化存储与账号鉴权 (`internal/control/store`, `internal/control/auth`)**：
  * 默认使用 SQLite WAL 模式持久化状态（支持从历史 JSON 自动迁移及纯内存/JSON 存储）。
  * 提供节点贡献者注册/登录与管理员 `admin-token` 鉴权（PBKDF2-HMAC-SHA256 加盐哈希 + 连续 3 次错误锁定 1 小时防爆破）。
* **资源池管理 (`internal/control/allocator`)**：
  * 为每个中转节点维护 `TunnelCIDR` 内网地址池（如 `10.66.0.0/16`，`10.66.0.1` 保留给中转机自身）与公网端口范围（默认 `20000-21000`，支持 UDP/TCP/both 及 `preferred_ports` / `exclude_ports`）。
  * 按房间申请的 Shard 数量（例如主世界+洞穴 = 2 个端口）分配连续端口块或校验指定端口。
* **租约与生命周期回收**：
  * 每条隧道带有 `ExpiresAt`（默认 3 分钟，客户端每 30 秒续约）；后台定期清理过期租约与长时间离线节点（`90s` 标离线、`10m` 淘汰）。
* **gRPC 主动推送与外网可达性探测 (`internal/control/server`)**：
  * 单端口 HTTP/2 `h2c` 复用（或 `--grpc-listen` 独立端口）向在线中转节点即时推送房间变更、流量重置与释放/吊销事件。
  * 从外网定期对节点的 `/ping` 与 `port_end` 回显端口发起 HTTP / UDP / TCP 可达性检测，辅助排查云服务器安全组问题。
* **Portal 前端托管**：
  * 通过 `--web-dir`（默认 `./web/portal/dist`）静态目录托管 `web/portal` 编译产物（支持 SPA 路由回退），提供可视化节点监控、参数配置生成与房间管理面板。

### 2.2 Relay Agent (`cmd/relay-agent`)
部署在每个拥有公网 IP 的 Linux 公益节点上（支持 `--dry-run` 跨平台本地联调与 `--instance` 同机多面板隔离）：
* **`wg` 模块 (`internal/relay/wg`)**：管理指定 `--wg-iface`（默认 `wg0`）的 Peer 列表，按需执行 `wg set` 增删 Peer，并通过 `wg show <iface> dump` 读取各 Peer 最近握手时间与收发字节数。
* **`nft` 模块 (`internal/relay/nft`)**：启动时通过 `nft -f -` 初始化节点对应的 `ip` 表（默认 `dst_relay`，按 `--instance` / `--wg-iface` / `--nft-table` 隔离），使用 `@port_to_peer` 与可选 `@tcp_port_to_peer`（`--allow-tcp`）实现 O(1) DNAT；同步端口映射时原子刷新对应 Map（不影响 `@egress_whitelist`）；内置按 Peer 的 UDP/TCP SYN 防洪限速，以及普通白名单（`@egress_whitelist` + `@static_egress_cidrs`）或受控全网出口（`--allow-egress`，强制拦截私网与云元数据）策略。
* **`dnsproxy` 模块 (`internal/relay/dnsproxy`)**：可选监听 `<server_wg_ip>:53/udp`（默认 `10.66.0.1:53`），仅转发允许的域名（常规模式按内置与节点自定义 `gamespec` 后缀白名单，`--allow-egress` 模式放开通用域名），并将解析出的 **IPv4 `A` 记录**按钳位后的 TTL（`60s~3600s`）动态注入 `nftables` `@egress_whitelist` 集合。
* **`qos` & `traffic` 模块 (`internal/relay/qos`, `internal/relay/traffic`)**：调用 Linux `tc` 对 `wg` 网卡出向流量（`match ip dst <client_wg_ip>/32`）挂接 HTB 速率上限；通过 `/proc/net/dev` 与 `vnstat` 统计日/月流量并在超出 `--monthly-limit-gb` 时自动熔断与响应控制面重置。
* **`probe` & `agent` 模块 (`internal/relay/probe`, `internal/relay/agent`)**：暴露 CORS `/ping`（带按 IP 限流）与 `port_end` 安全组探测回显，周期性向隧道内 `10.66.0.x` 发送 ICMP 探测 RTT；结合周期拉取快照与 gRPC 推送实时对账，监测并清理握手超时（`--client-offline-ttl` 默认 `3m`）或无业务流量（可选 `--idle-timeout`）的隧道。

### 2.3 Host Client (`cmd/host-client`)
运行在开服或需要穿透的本地主机上：
* **密钥与身份 (`internal/pkg/wgkey`, `internal/pkg/identity`)**：本地生成并持久化 X25519 密钥对（`client-identity.json`），私钥始终留在本地，结合 `session_key` 实现断线重连幂等复用原端口。
* **DST 游戏适配 (`internal/client/game/dst`)**：
  * 扫描指定的 `Cluster_*` 路径，解析 `cluster.ini` 与各 Shard 下的 `server.ini`（`Master`、`Caves` 等）。
  * 申请隧道前可预探测本地 UDP 端口占用并通过 `exclude_ports` 顺延避让；修改前自动生成 `.wg-relay.bak` 备份并对齐 `[NETWORK] server_port`，退出时默认自动还原。
* **四大模式数据面引擎 (`internal/client/divert` + `internal/client/tunnel`)**：
  * **Windows 游戏进程分流 (`WireGuardEngine` + `WinDivert`)**：通过 `FLOW` / `SOCKET` / `NETWORK` 层识别目标游戏进程流量与匹配白名单的 UDP:53 DNS 请求（含系统 `Dnscache` 查询），旁路回环/内网地址，执行 IPv4 地址与 `LocalPorts ↔ ServerPorts` 双向 NAT 改写并经 `wireguard-go` 内存隧道收发（同时在内存 TUN 内直接应答控制/中转端 ICMP Ping）。
  * **Linux 游戏隔离命名空间 (`LinuxNetnsEngine`)**：自动创建 `ip netns`（默认 `dstns`）与内核 `wg-dst` 接口及 `resolv.conf`，免改配置 NAT 模式下自动生成 `dst_client_nat` nftables 表。
  * **通用端口转发 (`ForwardEngine`)** & **SOCKS5 出口代理 (`Socks5Engine`)**：基于 `wireguard-go/tun/netstack`（gVisor 纯用户态协议栈），无需内核驱动或管理员权限即可暴露本地 TCP/UDP 服务或提供带 SSRF 过滤的 RFC 1928 SOCKS5（TCP `CONNECT` + `UDP ASSOCIATE`）出口代理。

---

## 3. 已实现扩展能力与后续演进

1. **多游戏与节点级扩展（已实现）**：内置 `internal/pkg/gamespec/presets/*.json`（含 `dst`、`palworld`），并支持单节点通过 `--custom-templates-file` / `--custom-templates-url` 热加载自定义游戏域名与静态 CIDR 白名单。
2. **推拉结合同步（已实现）**：Control Plane 已通过 HTTP/2 `h2c`（及可选 `--grpc-listen`）实现 gRPC Server-Streaming 主动推送，Relay Agent 同时保留 5s 周期全量对账兜底。
3. **后续演进方向**：高可用 PostgreSQL 存储适配（沿用 `schema.sql`）、桌面端 GUI（如 Wails 封装）与更多游戏模板沉淀（详见 [docs/HANDOFF.md](HANDOFF.md)）。
