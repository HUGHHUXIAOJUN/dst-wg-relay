# 项目背景与开发接手文档（HANDOFF）

> **致后续继续开发的开发者 / AI 助手**：  
> 本文件完整沉淀了项目立项前的技术调研、网络架构取舍、游戏侧机制（尤其是《饥荒联机版 / DST》），以及当前第一版代码骨架的完成度与后续待办事项，确保更换机器或新建对话后无需历史聊天记录即可直接上手推进。

---

## 1. 为什么做这个项目（核心痛点与选型结论）

### 1.1 问题背景
许多玩家家里没有公网 IP（处于运营商 CGNAT / 家用路由器多层 NAT 后），想自己开《饥荒联机版》等独立服务器：
1. **传统 FRP 的问题**：
   - 普通仅做端口转发的 FRP 无法改变游戏服务器“出站向官方大厅注册”的源 IP。
   - 结果是饥荒大厅（`lobby-v2-*.klei.com`）记录到的依然是玩家家里的 NAT 公网 IP（连不上），或必须手动用 `c_connect("FRP_IP", port)` 直连，**不能在官方大厅直接点击进入**，多世界下洞穴也容易断。
   - Go 用户态转发在高频游戏 UDP 小包场景下相对内核 NAT 有额外开销；而此前社区出现过的“第三方公共接口代报大厅 IP 服务”在 Klei 更新大厅接口鉴权后大多已失效。
2. **为什么不用 Tailscale / ZeroTier / N2N 直接让玩家装？**
   - Tailscale/ZeroTier/N2N 要求**所有联机玩家**也装客户端加入同一虚拟局域网，普通路人玩家几乎不会为了进一个野服去装 VPN/组网软件。
   - Tailscale 默认使用用户态 `wireguard-go` + DERP 调度；当我们需要的是“固定公网中转入口 + 路人零安装直连”，内核态 WireGuard 服务端 + 公网 `nftables` DNAT 是最轻量且延迟最低的数据面。
3. **本方案的定位**：
   - **公益中转服务器（Relay Node）** + **官网控制面（Control Plane）** + **开服端专用客户端（Host Client）**。
   - **普通进服玩家零安装**：直接在游戏官方大厅刷出房间并点击进入（走`公益服IP:分配端口`）。
   - **开服者无需折腾 WireGuard 配置**：客户端内嵌隧道与进程分流，只把游戏服务端流量送进公益服务器，不影响电脑正常看视频/打其他游戏。

---

## 2. 必须牢记的关键游戏机制（《饥荒联机版 / DST》）

后续修改游戏适配器或防火墙规则时，以下机制不可违背：

1. **大厅上报机制**：
   - DST 服务端启动时主动发起出站 HTTPS 请求到 `lobby-v2-*.klei.com`（端口 `443`）以及 `lobby-v2-cdn.klei.com`（443），同时依赖 Steam 后端心跳与认证端口（常见 `27015-27050` 及 `server.ini` 中的 `master_server_port`/`authentication_port`）。
   - Klei 后台记录**发起 HTTPS 注册请求的源公网 IP** 作为房间在大厅展示的连接地址。因此，必须让游戏服务端的出站流量走 WireGuard 隧道从公益中转机出去。
2. **多世界 / 洞穴（Multi-Shard）机制**：
   - 典型存档包含 `Master`（主世界，默认 `10999/udp`）和 `Caves`（洞穴，默认 `11000/udp`），自建多世界还可能有更多 Shard。
   - 主世界与洞穴之间通过本地 `cluster.ini` 的 `[SHARD]`（`master_ip = 127.0.0.1`、`master_port` 默认 `10888`）同步状态。**这部分内网/回环流量绝不能进 WireGuard 隧道**。
   - **只有 Master 会展示在公共大厅列表**，但 Caves 启动时也会连接 Klei 上报自己独立的公网 `IP:server_port`。当玩家在游戏里跳洞穴/进传送门时，Master 会让玩家客户端断开当前连接并直连对应 Shard 的 `公网IP:server_port`。
   - **工程结论**：
     1. 必须按 Shard 数量为一次开服**分配一组连续公网 UDP 端口**（例如 2 个世界分 `20001, 20002`），中转机把这一组端口全部 DNAT 进隧道。
     2. 客户端必须把开服者本地各 Shard 的 `server.ini -> [NETWORK] server_port` **对齐成公益机分配到的公网端口**（`本地端口 == 公网映射端口`），否则游戏上报给大厅的端口与公网映射端口不一致会导致进不去或下洞穴卡死。
3. **关于在 Oracle Cloud (OCI) ARM64 上跑服务端时的附带认知**：
   - 虽然本项目主要解决“无公网 IP 家庭主机/本地电脑开服”，但如果用户后续把免费 OCI 4C24G ARM64 机器作为游戏源站、配合另一台低延迟公网机做 Relay，需注意 DST 服务端只有 x86_64 Linux 二进制（`dontstarve_dedicated_server_nullrenderer_x64`），ARM64 上需要借助 Box64 转译（如设置 `BOX64_NOSIGSEGV=1`）或使用社区 ARM64 Docker 镜像，而 OCI 实例本地仍只需跑本项目的 Linux `netns` 分流模式。

---

## 3. 核心架构与安全防线

1. **为什么客户端必须做“进程级分流”而不是全局 VPN？**
   - 如果客户端把 `0.0.0.0/0` 全系统流量塞进 WireGuard，开服者的 B站/下载/Steam更新 全走公益中转机，公益带宽会瞬间被拖垮。
   - Windows 上通过 **WinDivert（FLOW 层识别 PID + NETWORK 层改写包）+ 内嵌 `wireguard-go`**，只抓取指定游戏进程的非局域网流量进隧道；`127.0.0.1` 和 RFC1918 内网地址直通放行。
   - Linux 开服者更简单，直接用独立网络命名空间（`ip netns`）运行游戏服务端和 `wg0`。
2. **为什么中转机必须做“DNS 联动动态出站白名单”？**
   - 公益服最怕被人逆向/抓出 WireGuard 密钥后，修改 `AllowedIPs = 0.0.0.0/0` 当免费梯子或肉鸡扫段。
   - 解法：
     - 游戏进程的所有 DNS 查询由客户端重定向到中转机内网 `10.66.0.1:53`。
     - Relay Agent 内置轻量 DNS 代理：只允许解析 `gamespec` 中登记的白名单域名后缀（如 `.klei.com`、`.kleientertainment.com`、Steam 域名），其余一律拦截返回 NXDOMAIN/REFUSED。
     - 解析成功瞬间，DNS 代理将真实 IP（按 TTL 超时）动态写入 `nftables` 的 `@egress_whitelist` 集合（解决 CDN IP 频繁轮换导致静态 IP 白名单失效的问题）。
     - 中转机 `forward` 链只放行 `ct state established,related`（玩家连接回包）以及命中 `@egress_whitelist` 的主动出站包，其余主动出站流量全部 `DROP`。

---

## 4. 本仓库当前已完成内容（第一版本地实现）

> ⚠️ **注意本机初始环境限制**：第一版开发所在机器当时**未安装 Go 编译器**（但安装了 Node.js v24 + pnpm + Git），因此所有 Go 代码严格使用 **Go 1.22+ 纯标准库** 编写并经过人工逐行审查，但尚未在本地执行过 `go build` / `go test`；`web/portal` 前端将通过本地 Node/pnpm 验证构建，完整 Go 测试与交叉编译配置已写入 `.github/workflows/ci.yml`。

已完成模块：
- [x] **共享协议与基础工具** (`internal/pkg/wgkey`, `internal/pkg/gamespec`, `internal/pkg/proto`)：Curve25519 密钥对生成、游戏配置模板、统一 DTO。
- [x] **控制面服务端** (`cmd/control-server`, `internal/control/*`)：JSON 持久化存储（原子写）、连续端口块分配与防冲突、内网 IP 池分配、租约过期回收、完整 REST HTTP API（Go 1.22 ServeMux）、预留 `schema.sql`（SQLite/PG）。
- [x] **中转节点守护进程** (`cmd/relay-agent`, `internal/relay/*`)：
  - `wg`：内核态 WireGuard `wg` 命令驱动 + `DryRun` 模拟驱动。
  - `nft`：原子 `nft -f -` 脚本生成（Map DNAT + SNAT + Egress 白名单）+ `DryRun` 驱动。
  - `dnsproxy`：纯 Go UDP DNS 代理，实现白名单后缀过滤、DNS 线协议解析与 A/AAAA 结果提取回调。
  - `qos`：`tc` 单 IP 限速驱动 + `DryRun`。
  - `agent`：控制面注册、心跳、快照全量对账（Reconcile）循环。
- [x] **客户端核心与饥荒适配器** (`cmd/host-client`, `internal/client/*`)：
  - `game/dst`：完整的饥荒存档扫描、`cluster.ini` / `server.ini` 解析、`server_port` 备份/修改对齐/还原。
  - `divert/ipv4.go`：纯 Go 零分配 IPv4 源/目的地址改写、IP/UDP/TCP RFC1071 增量校验和重算、内网/回环旁路判断。
  - `tunnel`：隧道接口抽象 + `DryRunEngine`（可在无特权驱动下验证控制面全流程）。
- [x] **Web 控制台原型** (`web/portal`)：Vue 3 + TypeScript + Vite 界面，对接控制面 API 展示节点状态与活跃隧道。
- [x] **部署基线与 CI** (`deploy/`, `.github/workflows/ci.yml`)。

---

## 5. 回家/后续开发的优先待办清单（Next Steps）

建议按以下顺序接着往下做：

### Milestone 1：编译验证与实机中转验证
1. 在装有 Go 1.22+ 的电脑上执行：
   ```bash
   go test ./...
   ```
   确认全部单元测试通过，如有小编译细节问题立即修复。
2. 找一台测试用 Linux 云服务器（Ubuntu 22.04/24.04 或 Debian 12），运行 `deploy/relay-init/setup-relay.sh` 初始化 `wg0` 与内核参数，启动真实模式（去掉 `--dry-run`）的 `relay-agent` 与 `control-server`。
3. 在一台 Linux 测试机上用 `ip netns`（不急着先搞 Windows WinDivert）实测 DST 双世界挂载：确认官方大厅显示公益服 IP、普通朋友零安装进服、进洞穴切换正常。

### Milestone 2：Windows 客户端真实数据面接入（最核心难点）
1. 在 `internal/client/tunnel/` 中新增 `wireguard_engine.go`（引入 `golang.zx2c4.com/wireguard` 的用户态内存 TUN 引擎，替换 `DryRunEngine`）。
2. 在 `internal/client/divert/` 中新增 `windivert_windows.go`（接入 `github.com/jamesits/go-windivert` 或 `github.com/ddkwork/WinDivert`，配合官方签名版 `WinDivert.dll` + `WinDivert64.sys`）：
   - 开启 `FLOW` 层维护 `PID ↔ 五元组` 与 `UDP bind 本地端口` 映射（识别 `dontstarve_dedicated_server_nullrenderer*.exe`）。
   - 开启 `NETWORK` 层抓取命中进程的非局域网流量，按 `divert/ipv4.go` 改写 IP 并通过 `wireguard-go` 收发。
   - 对目标进程发往本地 DNS（UDP 53）的包做 NAT 重定向到 `10.66.0.1:53`。
3. 用实机 Windows 家庭宽带（NAT 后）+ 公益测试机压测晚高峰跨网丢包、断线重连和自动恢复端口功能。

### Milestone 3：生产安全与体验打磨
1. **DNS/防火墙增强**：
   - 将 Steam 运行时用到的实际 CM / SDR 域名或端口段抓包核实并补充进 `internal/pkg/gamespec/gamespec.go`，避免某地区 Steam 认证超时。
   - 在 `nftables` 和 `tc` 上增加针对单 Peer 的 UDP Flood 速率限制与防僵尸连接主动剔除。
2. **控制面切换真实数据库 & 用户鉴权**：
   - 基于 `internal/control/store/schema.sql` 接入 SQLite（`modernc.org/sqlite`）或 PostgreSQL（`pgx`）。
   - 接入正式账号登录（邮箱/GitHub/QQ 扫码）和单账号最大端口数/房间数配额限制。
3. **客户端打包升级（Wails v2）**：
   - 将 `cmd/host-client` 与 `web/desktop` 用 Wails v2 打包成桌面客户端，加上 Windows UAC 清单或拆成系统服务，做好数字签名或尽量规避杀软误报。
4. **控制面与 Relay 通信升级**：
   - 目前 Relay 默认定期向控制面轮询快照 + 心跳（稳定性极高，即使网络瞬断也能自愈）；后续可加上控制面主动推送 webhook / gRPC 流式通知，做到创建房间秒级生效。
