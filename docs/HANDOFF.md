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

## 4. 关键架构决策与部署问答沉淀（避免踩坑必看）

以下结论均已在设计讨论中反复核验，后续迭代请勿打破对应约束：

### 4.1 为什么“路人零安装进大厅”不能走 P2P NAT 打洞？
* NAT 打洞要求**通信双方都安装协同程序**，提前互相向对方的外网 IP:端口发包“敲开路由器的门”。
* 如果来玩的路人玩家只开原版游戏、不装任何软件，他只会机械地向大厅里的单一固定 `IP:Port` 发包；处于 NAT 后的开服端不可能提前知道陌生路人几分钟后会从哪个随机端口连进来，路由器会直接丢包。
* **相比之下，开服端 ↔ 公益中转机之间不需要打洞**：中转机拥有固定公网 IP，开服端主动向中转机 `IP:51820` 发握手与 `PersistentKeepalive`，即使处于多层 CGNAT / 对称型 NAT 后也能 100% 稳定连通。

### 4.2 授权控制中心与中转节点：数据面不经过控制面、资源估算与合署影响
* **流量走向**：添加第 2、第 3 台公益中转节点只需在新机单装 `relay-agent` 并注册到同一个 `control-server`。客户端从控制面领到目标节点 IP/公钥/端口后，**直接与该节点建立 WireGuard 隧道**；玩家流量也只经过**玩家 ↔ 对应中转节点 ↔ 开服端**，**完全不经过控制中心**。
* **机器配置评估（`1H1G` 是否够用）**：
  * **控制中心（`control-server` + `web/portal`）**：`1H1G` + `1~3M` 小带宽绰绰有余（不碰游戏流量，仅几十 KB 级网页与 JSON 心跳/快照）。
  * **中转节点（`relay-agent` + 内核 WG/`nftables`）**：1G 内存非常充裕；1 核起步可撑多个中小房间（但需避开严重超售 CPU 积分的共享机，防范高 PPS 游戏小包导致软中断排队）；**真正的硬瓶颈是带宽与双向流量**——中转机左手收、右手发，上下行与总流量按双倍消耗估算，推荐选 **30M+ 大口子带宽**并配合 `--rate-mbps` 限速防单房挤爆。
* **控制中心与首台中转节点放在同一台机器上的影响**：
  * 前期只有 1 台服务器时完全可以合署：`relay-agent` 的 `--control` 直接填 `http://127.0.0.1:8080`；`nftables` 仅对分配出去的 UDP 端口段做 DNAT，不会影响 TCP `80/443/8080/22`；若开启 `--dns-proxy`，确保只绑定在 `wg0` 内网 IP（如 `10.66.0.1:53`）以防与宿主机 `systemd-resolved` 冲突。
  * 务必改掉默认 `--admin-token`，对外暴露控制 API 建议前端套 Caddy/Nginx 配 HTTPS。
  * 合署唯一的风险是**连坐效应**（中转被打或带宽打满时，控制面板也会一起卡顿/失联）；只要控制面绑定了独立域名，后期随时可把控制面迁出或直接挂载第 2 台大带宽机器做纯中转。

### 4.3 本地开服端口为什么必须等于公网分配端口？冲突了怎么办？
* 虽然中转机 `nftables` Map（`ipv4_addr . inet_service`）底层支持跨端口映射，但**饥荒服务端在通过 TLS 加密的 HTTPS 请求向 Klei `lobby-v2` 注册时，会把 `server.ini` 里的 `server_port` 写进加密载荷上报给大厅**。如果不对齐，路人在大厅拿到的端口号会和公网映射端口错位。
* **多开场景**：本机多开多个存档时，各自向控制面申请独立的隧道即可，天然分到不冲突的不同端口块。
* **单开遇到本地端口恰好被其他软件占用时**：已实现在客户端写入 `server.ini` 前执行**本地 UDP 端口占用预探测**（`acquireWithPortProbe`），若冲突则自动在申请接口补充 `exclude_ports` 让控制面顺延分配下一组空闲端口（最多重试 4 次）；Linux `ip netns` 方案则拥有独立网络命名空间端口表，天然无冲突。

### 4.4 兼作海外源服加速，以及跨境稳定性 / 合规边界（极其重要）
* **服务端侧加速原理**：当游戏源服本身在海外（例如日本/新加坡 OCI）但国内玩家直连绕路/晚高峰丢包时，可通过中转节点把长链路拆成 `玩家 ↔ 优化中转机` + `中转机 ↔ 海外源服` 两段高稳路径，实现全服玩家零安装加速。
* **防阻断与防风控红线**：
  1. **国内无公网 IP 开服**：建议开服端和中转机都选**国内节点**，全程不出境，无跨境隧道阻断问题，也不会触发云厂商跨境代理风控（注意遵守国内 80/443 网页备案要求，并严格开启 `dnsproxy` + `nftables` 出站白名单）。
  2. **海外源服严禁“国内服务器 ↔ 裸 WireGuard ↔ 海外源服”**：裸 WireGuard 协议特征明显，跨境长期高频 UDP 极易遭遇运营商 QoS 限速/丢包，且极易触犯国内云厂商关于未资质跨境隧道的服务条款红线。
  3. **海外源服的正确加速姿势**：使用 **`国内玩家 ──(正常原生游戏 UDP 包，非 WireGuard)──▶ 香港/日韩优化线路 Relay ══(海外机房内 WireGuard)══▶ 日本/新加坡源服`** —— 跨境段跑纯粹合法的原生游戏包，WireGuard 仅在海外机房之间运行。

### 4.5 权限极简化、私有/公共节点、恶意节点边界与主动释放联动
* **客户端免登录防刷与 3.2 幂等重连**：开服客户端无需注册网页账号；首次运行自动在本地持久化 `client-identity.json`（含固定 X25519 密钥对）并以存档 `session_key` 申请隧道——崩溃重连 3 分钟内自动复用原隧道与原端口；控制面按源公网 IP（`MaxTunnelsPerIP = 2`）兜底防假密钥脚本刷爆端口池。
* **节点私有化与参数不在线改**：参数（如 `--rate-mbps`、`--max-tunnels`、`--private`）在部署启动 `relay-agent` 时确定，网页不做复杂在线编辑。网页账号面向**管理员与贡献节点的注册用户**（提供 `EnrollToken`）；私有节点及私有节点的房间仅对所有者与管理员可见；网页端只保留【释放节点】操作（并在释放前弹窗强警告“会自动停用代理配置、关闭自启并踢掉下面所有房间”）。
* **恶意公共节点信任边界（重要说明）**：任何中转服务器在原理上都经手该节点的明文/解封包游戏 UDP 数据与连入玩家 IP，**技术上无法彻底阻止恶意节点运行方偷窥或丢包**。本项目已做的是通过 `EnrollToken` + 每节点独立 `node_token` 防止未授权乱注册或越权操作他人节点；最终体验信任保障依靠“官方节点 + 信任说明 + 鼓励自建私有节点”。
* **主动释放节点联动（`410 Gone` + 关闭自启 + 客户端 `404` 退出）**：
  * 网页主动释放节点会记住当前运行实例 `instance_id` 并返回 **`410 Gone`**；正在运行的老 `relay-agent` 收到 `410` 后清空本地 `wg0` Peer 和 `nftables` 映射，自动取消 systemd / Windows 开机自启并以退出码 `0` 退出（`systemd` 须配 `Restart=on-failure`）；而开服客户端随后心跳拿到 `404`/`410` 会立刻停止本地分流并还原 `server.ini`。
* **运维友好命令与开机自启**：`relay-agent` 与 `host-client` 均支持 `run` / `status` / `stop` / `restart` / `service install|uninstall|start|stop|restart|status`（Linux systemd + Windows HKCU Run；`relay-agent` 另支持 `release` / `kick`）。

---

## 5. 本仓库当前已完成内容（已接入 SQLite、gRPC 推送、WinDivert/wireguard-go 与安全防线）

> ✅ **CI 与发布说明**：日常 push / PR 由 GitHub Actions（[ci.yml](../.github/workflows/ci.yml)）运行 `go vet`、`go test -v -race ./...` 与前端构建校验；打 `v*` Tag 时由 [release.yml](../.github/workflows/release.yml) 自动编译 Linux `amd64/arm64`、Windows `amd64` 完整角色包（含 WinDivert 2.2.2 与前端产物）发布到 GitHub Releases，并构建推送控制面板多架构 Docker 镜像至 GHCR（`ghcr.io/hughhuxiaojun/dst-wg-relay-panel`）。

已完成模块：
- [x] **共享协议、gRPC 推送与基础工具** (`internal/pkg/wgkey`, `internal/pkg/gamespec`, `internal/pkg/proto`, `internal/pkg/pushrpc`, `internal/pkg/identity`, `internal/pkg/svcctl`)：Curve25519 密钥对生成与本地持久化、可扩展游戏模板（支持 `default_ports` 与 `require_port_align`）、统一 DTO（含 `preferred_ports` 指定公网端口冲突校验）、gRPC Server-Streaming 主动推送通道、systemd/Windows 自启与状态控制。
- [x] **控制面服务端** (`cmd/control-server`, `internal/control/*`)：SQLite WAL 持久化（兼容旧 JSON 自动迁移、`schema.sql` 全表定义）、PBKDF2 账号注册登录与 3 次错误锁定 1 小时保护、同节点冲突与私密权限校验、连续端口块与 `exclude_ports` 避让分配、外网安全组 TCP/UDP 可达性探活、HTTP/2 h2c 单端口复用 gRPC 主动推送、完整 REST API 与 Portal 托管。
- [x] **中转节点守护进程** (`cmd/relay-agent`, `internal/relay/*`)：
  - `wg`：内核态 WireGuard `wg` 命令驱动 + `DryRun` 模拟驱动。
  - `nft`：原子 `nft -f -` 脚本生成（UDP `@port_to_peer` + 可选 `--allow-tcp` `@tcp_port_to_peer` + 可选 `--allow-egress` 全流量受控出口并硬性屏蔽内网/云元数据 CIDR + SNAT + DNS/静态 Egress 白名单 + `peer_udp_egress/ingress_limit` 与 `peer_tcp_syn_limit` 防洪限速）+ `DryRun` 驱动。
  - `dnsproxy`：纯 Go UDP DNS 代理，实现白名单后缀过滤（`--allow-egress` 时放开通用域名解析）、DNS 线协议解析与 A/AAAA 结果提取回调。
  - `probe`：`HostProber` 隧道探活 + `/ping` HTTP 测速限流端点 + UDP/TCP 安全组回显探针（[LATENCY.md](LATENCY.md)）。
  - `qos` & `traffic`：`tc` 对 `wg` 网卡单 IP 出向（中转→房主）限速 + `vnstat/proc` 月流量配额监控与远程重置。
  - `agent`：多实例 `--instance` 隔离、注册/心跳/gRPC 推送秒级对账、僵尸握手清理、CLI `release` / `kick` 指令。
- [x] **客户端核心与双数据面引擎** (`cmd/host-client`, `internal/client/*`)：
  - `game/dst`：完整的饥荒存档扫描、`cluster.ini` / `server.ini` 解析、`server_port` 预探测避让对齐与退出还原（作为饥荒默认行为）。
  - `divert`：IPv4/TCP/UDP 包与端口双向 NAT 改写（`LocalPorts ↔ ServerPorts`）、RFC1624 增量校验和、内网旁路、Windows `WinDivert`（`FLOW`+`SOCKET`+`NETWORK`）进程/端口分流与内存 ICMP Echo 回复；客户端支持 `--local-ports`、`--public-ports`、`--proto`、`--process-names` 自定义覆盖（严格受节点模板、`--allow-tcp` 与公网端口占用校验约束）。
  - `tunnel`：`wireguard-go` + `WinDivert` 游戏进程引擎、`wireguard-go/tun/netstack` 纯用户态 TCP+UDP 本地端口转发引擎（`ForwardEngine`）、`wireguard-go/tun/netstack` RFC 1928 SOCKS5 全流量出口代理引擎（`Socks5Engine`，支持 TCP CONNECT + UDP ASSOCIATE + 隧道内 DNS 解析 + SSRF 内网屏蔽）与 `DryRunEngine`。
- [x] **Web 控制台** (`web/portal`)：Vue 3 + TypeScript + Vite 界面，支持登录/注册/防爆破提示、极简节点列表（含 `--allow-tcp` / `--allow-egress` 能力标签）、安全组可达性检测展示（含 TCP 转发池探测）、节点接入放行文本提示、节点详情/流量监控/房间管理、`relay-agent` 命令生成复制及节点详情内 `host-client` 一键启动命令生成复制。
- [x] **部署基线与 CI** (`deploy/`, `.github/workflows/ci.yml`)。

---

## 6. 后续实机验证与演进清单（Next Steps）

### Milestone 1：实机编译与中转/客户端验证
1. 在装有 Go 1.25+ 的电脑上执行 `go test -v -race ./...`，或在 [GitHub Releases](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest)（打 `v*` tag 后生成）直接下载按角色和架构打好的完整压缩包（详见 [DEPLOYMENT.md](DEPLOYMENT.md)）。
2. 找一台测试用 Linux 云服务器（Ubuntu 22.04/24.04 或 Debian 12），放行 `51820/udp`、`20000-21000/udp`（若启用 `--allow-tcp` 则同时放行 TCP）、`18080/tcp`，直接执行一体化脚本 `deploy/relay-init/setup-relay.sh` 完成 `wg0`、内核参数及 `relay-agent` 安装并上线。
3. 分别用 Linux 测试机（`sudo host-client run` 自动拉起 `dstns` / `wg-dst` 命名空间，或参考独立脚本 `deploy/client-linux/run-dst-in-netns.sh`）与 Windows 家宽主机（`host-client.exe` 同目录放置签名版 `WinDivert.dll` + `WinDivert64.sys`，管理员权限运行）实测 DST 双世界挂载：确认官方大厅显示公益服 IP、路人零安装进服、下洞穴切换、晚高峰丢包重连与端口还原；并可用 `relay-agent --allow-tcp` + `host-client --forward 127.0.0.1:2888` 实测纯用户态 Web 服务公网访问。

### Milestone 2：生态打磨与高可用扩展
1. **Steam 运行域名补齐**：抓包核实各区 Steam CM / SDR 运行域名并按需扩充 `gamespec` 或节点自定义模板。
2. **客户端打包升级（Wails v2）**：将 `cmd/host-client` 封装为带 UAC 提权清单或 Windows 服务化的桌面应用，降低普通开服用户使用门槛与杀软误报风险。
3. **控制面高可用（PostgreSQL）**：当前已具备 SQLite WAL 单机高性能持久化；未来若需控制面多机集群部署，可沿 `schema.sql` 迁移至 PostgreSQL（`pgx`）。
