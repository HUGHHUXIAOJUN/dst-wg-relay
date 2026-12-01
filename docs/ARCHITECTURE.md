# 系统架构设计（ARCHITECTURE）

## 1. 设计目标与边界

`dst-wg-relay` 解决的核心问题是：**没有公网 IP 的玩家本地开服，让普通路人玩家零安装直连并能从游戏官方大厅进入。**

设计上坚持四项原则：
1. **数据流不经过控制面**：官网（`control-server`）只下发控制信令和端口租约，所有游戏数据包只在 `开服客户端 <-> 公益中转机 <-> 玩家` 之间流转。
2. **端口严格对齐（`本地端口 == 公网端口`）**：游戏服务端的 `server_port` 与中转机对外暴露的公网端口保持 1:1 一致，彻底规避大厅上报端口错位以及多世界/洞穴跳转失败。
3. **只劫持游戏进程，不劫持整机网络**：客户端侧采用进程级分流，并显式放行回环与内网网段，保护用户日常网络与中转机带宽。
4. **最终一致性对账（Reconciliation）**：中转机不把内存当成唯一真值源，启动或异常恢复后向控制面拉取全量活跃快照重建本地 `wg0` 和 `nftables` 状态。

---

## 2. 三大运行组件职责

### 2.1 Control Plane (`cmd/control-server`)
* **资源池管理 (`internal/control/allocator`)**：
  * 为每个中转节点维护 `TunnelCIDR` 内网地址池（如 `10.66.0.0/16`，`10.66.0.1` 保留给中转机自身）与连续 UDP 端口范围（如 `20000-30000`）。
  * 按房间申请的 Shard 数量（例如主世界+洞穴 = 2 个端口，或预留 3~4 个端口）分配连续端口块。
* **租约与回收**：
  * 每条隧道带有 `ExpiresAt`（默认 3 分钟，客户端每 30 秒续约）。
  * 后台定期清理过期租约，归还内网 IP 和端口块。
* **Portal 前端托管**：
  * 通过 Go `embed`（可选）或静态目录托管 `web/portal` 编译产物，提供可视化节点监控与隧道面板。

### 2.2 Relay Agent (`cmd/relay-agent`)
部署在每个拥有公网 IP 的 Linux 公益节点上：
* **`wg` 模块 (`internal/relay/wg`)**：管理 `wg0` 接口的 Peer 列表，按需执行 `wg set` 增删 Peer，并通过 `wg show wg0 dump` 读取各 Peer 最近握手时间与字节数。
* **`nft` 模块 (`internal/relay/nft`)**：通过 `nft -f -` 原子下发整张 `ip dst_relay` 表，使用命名 Map `@port_to_peer` 实现 O(1) DNAT，配合 `@egress_whitelist` 集合限制出站。
* **`dnsproxy` 模块 (`internal/relay/dnsproxy`)**：监听 `10.66.0.1:53/udp`，仅转发 `gamespec` 允许的域名后缀，并将解析出的 A/AAAA IP 带 TTL 注入 `nftables` 白名单集合。
* **`qos` 模块 (`internal/relay/qos`)**：调用 Linux `tc` 给单个内网 IP 挂上 HTB 速率上限。
* **`agent` 对账器 (`internal/relay/agent`)**：每 N 秒向 Control Plane 发送节点心跳并拉取该节点的全量活跃隧道快照，将本机实际状态与目标快照对齐；同时监测长期无握手/无流量的僵尸 Peer 通知控制面回收。

### 2.3 Host Client (`cmd/host-client`)
运行在开服玩家本地电脑：
* **密钥与身份 (`internal/pkg/wgkey`)**：本地生成 X25519 私钥与公钥，私钥始终留在本地，只向官网提交公钥换取隧道内网 IP 与端口段。
* **DST 游戏适配 (`internal/client/game/dst`)**：
  * 自动扫描 Klei 存档目录（或由用户指定 `Cluster_*` 路径）。
  * 解析 `cluster.ini` 与各个 Shard 下的 `server.ini`（`Master`、`Caves` 等）。
  * 修改前自动生成 `.wg-relay.bak` 备份；将各个 Shard 的 `[NETWORK] server_port` 依次改写为分配到的中转端口；退出时支持自动还原。
* **包拦截与路由 (`internal/client/divert` + `internal/client/tunnel`)**：
  * 识别目标游戏进程（如 `dontstarve_dedicated_server_*.exe`）。
  * 对回环/内网地址放行；将游戏进程向外部发起的 DNS（UDP 53）改写重定向至 `10.66.0.1:53`；将公网 IP 包源地址改写为隧道内网 IP 并交由 `wireguard-go` 加密发送。

---

## 3. 扩展方向（多游戏与高可用）

1. **多游戏支持**：通过 `internal/pkg/gamespec` 定义游戏模板（进程列表、所需端口数、协议类型 UDP/TCP、允许出站域名），即可扩展支持《幻兽帕鲁》《我的世界》《泰拉瑞亚》等。
2. **多节点调度**：Control Plane 根据节点地域标签（电信/联通/移动/BGP）、当前活跃隧道数和健康度自动优选推荐节点。
3. **推拉结合通知**：第一版采用 Relay 定时拉取全量快照（简单稳定、断网自动自愈）；后期可增加 Control Plane 主动通知 Relay 的 Webhook，实现 1 秒内热生效。
