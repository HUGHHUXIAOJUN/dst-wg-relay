# 系统架构、全量参数与接口参考手册（REFERENCE）

> 本文档面向开发者、运维人员及 AI 助手编写，集中说明 **dst-wg-relay 三层架构、4 种工作模式、全量命令行/环境变量/JSON 配置参数对照、默认直接执行行为、配置加载优先级、游戏规则扩展以及 HTTP/gRPC 接口清单**。Web 控制台内置的命令行与 JSON 配置生成器可直接导出本文档中的标准格式。

---

## 1. 三层架构与核心定位

系统由三个可独立编译、通过 HTTP + gRPC 协作的组件构成，**控制面不经手游戏/转发数据包**：

```text
  [开服主机 / 客户端]                    [公网中转节点]                    [控制面板与调度]
  cmd/host-client       <== WireGuard ==>  cmd/relay-agent    <== HTTP+gRPC ==>  cmd/control-server
  - 进程级分流 / Netns                     - wg0 / nftables                      - SQLite WAL / 账号体系
  - gVisor 用户态协议栈                    - DNS 白名单代理                      - 端口池与内网 IP 分配
  - 游戏存档端口自动对齐                   - tc 单房限速 & 流量配额              - Reachability 探针 / Portal UI
```

| 层级 | 二进制 | 运行平台 | 核心职责 | 备注 |
| --- | --- | --- | --- | --- |
| **控制面 (Layer 1)** | `control-server` | Linux / Windows / macOS | 账号鉴权、节点注册与心跳、端口块调度、租约管理、gRPC 状态推送、托管 Web Portal | 单机低配（1H1G 即可），不转发数据面流量 |
| **中转节点 (Layer 2)** | `relay-agent` | Linux（`--dry-run` 可跨平台联调） | 操作内核 WireGuard (`wg`)、`nftables` DNAT/SNAT 与出站白名单、`dnsproxy`（`10.66.0.1:53`）、`tc` QoS、月流量统计与主动探测 | 可多台横向扩展；支持 `--instance` 同机隔离接入多个控制面板 |
| **宿主客户端 (Layer 3)** | `host-client` | Windows / Linux | 申请/续约隧道、管理设备 WireGuard 密钥、DST 多世界 `server.ini` 备份对齐与还原，以及启动对应模式的数据面引擎 | 进服玩家**零安装**，只需连中转公网 IP:端口 |

---

## 2. 配置加载规则与优先级（三端统一）

自共享配置包 `internal/pkg/jsoncfg` 接入后，`control-server`、`relay-agent` 与 `host-client` 采用完全一致的加载机制与校验约束。

### 2.1 优先级顺序（由高到低）

```text
1. 命令行显式参数（--flag / -flag）   ← 优先级最高（只要命令行写了就会覆盖下文全部）
2. 环境变量（DWR_*）
3. JSON 配置文件（--config 或自动发现）
4. 程序内置默认值                     ← 优先级最低
```

> **切片类参数说明（`host-client` 的 `--forward` / `--local-ports` / `--public-ports` / `--proto` / `--process-names`）**：
> - 命令行若传入任一对应 flag，则**整体覆盖**环境变量与 JSON；
> - JSON 中同时支持字符串数组（`["127.0.0.1:2888"]`）和逗号分隔字符串（`"127.0.0.1:2888,udp:127.0.0.1:7777"`）；端口号数组同时支持数字或字符串（`[20000, "20001"]`）。

### 2.2 严格解析与安全校验
1. **自动剥离 UTF-8 BOM**：兼容 Windows 记事本保存的带 BOM UTF-8 文件。
2. **`DisallowUnknownFields` 严格字段校验**：JSON 里出现未定义的 key（例如把 `forwards` 误拼成 `forword`）或尾部多余 token，会直接报错并以退出码 `2` 终止启动，避免静默失效。
3. **`comment` 注释字段**：三端的 JSON 配置均保留 `"comment"` 字段用于写人类说明；JSON 标准不支持 `//` 注释。
4. **Linux 密钥权限提示**：当 `control-server` 的 `admin_token` 或 `relay-agent` 的 `enroll_token` 写在 JSON 中且 Unix 文件权限对同组/其他用户可读（非 `0600`）时，启动时会打印 `recommend chmod 600` 警告日志。

### 2.3 自动发现顺序（未传 `--config` / `DWR_CONFIG` 时）

若显式传了 `--config <path>`（或环境变量 `DWR_CONFIG`），则文件**必须存在且合法**，否则退出报错；未显式指定时按顺序读取**第一个存在的文件**，都没有则静默回退到环境变量/内置默认值：

| 组件 | 配置文件查找顺序 |
| --- | --- |
| `control-server` | 1. 可执行文件同目录 `control-server.json`<br>2. 当前工作目录 `./control-server.json`<br>3. Linux 系统配置 `/etc/dst-wg-relay/control-server.json` |
| `relay-agent` | 当指定 `--instance <name>`（或 `DWR_INSTANCE`）时先按 1→3 找 `relay-agent-<name>.json`；否则（及回退）：<br>1. 可执行文件同目录 `relay-agent.json`<br>2. 当前工作目录 `./relay-agent.json`<br>3. Linux 系统配置 `/etc/dst-wg-relay/relay-agent.json` |
| `host-client` | 1. 可执行文件同目录 `host-client.json`（Windows 双击友好）<br>2. 当前工作目录 `./host-client.json` |

### 2.4 无参数直接执行（默认行为）

| 执行方式 | 无参数且无自动发现 JSON 时会怎样 | 同目录存在对应 `.json` 预设时 |
| --- | --- | --- |
| 直接运行 `control-server` | 按 `:8080` 监听 HTTP+gRPC、状态存 `./data/control.db`、`--admin-token dev-admin-secret`、尝试托管 `./web/portal/dist` | 自动读取 `control-server.json` 启动（推荐 `systemd` 用 `--config /etc/dst-wg-relay/control-server.json`） |
| 直接运行 `relay-agent` | 等同 `relay-agent run`；向 `http://127.0.0.1:8080` 注册 `node_id=relay-01`、默认 `100` 房间、`10 Mbps`、禁止 TCP/Egress | 自动读取 `relay-agent.json` 并按文件配额、Token 与模式开关上线 |
| 直接运行/双击 `host-client` | 等同 `host-client run`；生成本地设备密钥后按 `--game dst` 连 `http://127.0.0.1:8080`（本机未开控制面时几秒后报错退出，黑框闪退） | 自动读取同目录 `host-client.json`，按预设面板、节点与 4 选 1 模式直接建立隧道并驻留窗口 |

---

## 3. 四大工作模式说明（`host-client` ↔ `relay-agent`）

`host-client` 根据传入参数自动判定模式（`socks5` > `forward` > `game_process`）。**若在 `host-client.json` 中同时写入互斥模式字段（如 `forwards` 与 `socks5` 共存）会直接报冲突错误**；但如果仅从命令行临时切模式（例如 `host-client.json` 写了 `forwards`，命令行临时执行 `host-client --socks5 127.0.0.1:10808`），程序会自动屏蔽 JSON 中冲突模式的旧字段，仅保留公共字段（如 `control`、`node`、`token`），方便临时切模式测试。

| 模式 | 触发参数 / JSON 字段 | 数据面引擎 | 是否改本地 IP 出口 | 节点前提开关 | Windows / Linux 额外依赖 |
| --- | --- | --- | --- | --- | --- |
| **模式 1：游戏默认端口对齐** | 默认（`--game dst` / `--cluster-dir`） | Windows: `wireguard-go + WinDivert`<br>Linux: `ip netns (dstns) + wg-dst` | **是（双向）**：游戏入站与 Klei/Steam 大厅出站均走节点公网 IP | 默认开启（UDP） | **Windows**：同目录需 `WinDivert.dll` + `WinDivert64.sys` 且管理员权限；<br>**Linux**：需 `sudo`（内核 WireGuard + `iproute2`），游戏进程放 `ip netns exec dstns` 中启动 |
| **模式 2：通用游戏免改本地 NAT** | `--game <id>` 配合 `--local-ports`（可选 `--public-ports` `--proto` `--process-names`） | 同模式 1 + 双向端口改写 NAT（本地固定端口 ↔ 公网动态/指定端口） | **是（双向）**：支持原端不改端口直接挂公网 | 若 `--proto` 含 `tcp`/`both`，节点需开 `--allow-tcp`；非内置游戏需节点配模板 | 同模式 1（Linux 下由 `dst_client_nat` nft 表自动完成双向端口重写） |
| **模式 3：TCP/UDP 服务端口穿透** | `--forward <spec>`（JSON: `forwards`） | `wireguard-go/tun/netstack`（gVisor 纯用户态） | **否（仅入站服务穿透）**：不接管宿主出网 | TCP 映射需节点开启 `--allow-tcp`；纯 `udp:` 前缀免 `--allow-tcp` | **零驱动、免管理员权限**，Windows/Linux 均可单文件直接运行 |
| **模式 4：受控全流量 SOCKS5 出口** | `--socks5 <addr>`（可选 `--socks5-auth` `--egress-dns`） | `wireguard-go/tun/netstack` RFC 1928 代理（TCP `CONNECT` + `UDP ASSOCIATE` + 隧道内 DNS） | **是（走 SOCKS5 的应用全部从节点出网）** | 节点必须开启 `--allow-egress`（不占用节点公网 DNAT 端口） | **零驱动、免管理员权限**；内置双端 SSRF 过滤，禁止访问 RFC1918 私网与云元数据 `169.254.169.254` |

---

## 4. 层一：`control-server` 参数全集

启动形式：`control-server [flags]`

| CLI Flag | 环境变量 | JSON Key (`control-server.json`) | 类型 / 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--config` | `DWR_CONFIG` | — | `string` (`""`) | 显式指定 JSON 配置文件路径 |
| `--listen` | `DWR_LISTEN` | `listen` | `string` (`":8080"`) | HTTP + HTTP/2 `h2c`（gRPC Push）监听地址 |
| `--grpc-listen` | `DWR_GRPC_LISTEN` | `grpc_listen` | `string` (`""`) | 可选独立 TCP 端口纯 gRPC 监听地址（例如 `:9090`，用于反向代理剥离 HTTP/2 时直连） |
| `--data` | `DWR_DATA` | `data` | `string` (`"./data/control.db"`) | 存储路径（`.db`/`.sqlite` 启用 SQLite WAL；`.json` 用 JSON 文件；空字符串纯内存） |
| `--migrate-json` | `DWR_MIGRATE_JSON` | `migrate_json` | `string` (`""`) | 当 SQLite 为空库时自动导入的历史 JSON 状态文件（留空则自动尝试同目录 `control-state.json`） |
| `--admin-token` | `DWR_ADMIN_TOKEN` | `admin_token` | `string` (`"dev-admin-secret"`) | 超级管理员 Bearer Token（兼作官方默认节点接入凭证，支持网页账号 `admin` 登录） |
| `--web-dir` | `DWR_WEB_DIR` | `web_dir` | `string` (`"./web/portal/dist"`) | 内置托管的 Web Portal 静态编译产物目录 |
| `--trust-proxy` | `DWR_TRUST_PROXY` | `trust_proxy` | `bool` (`false`) | 是否信任反向代理透传的 `X-Forwarded-For` / `X-Real-IP` 作为来源公网 IP 配额依据 |
| `--reachability-probe` | `DWR_REACHABILITY_PROBE` | `reachability_probe` | `bool` (`true`) | 控制面是否从外网主动探测已注册节点的端口池（TCP+UDP）可达性 |
| `--lease-ttl` | — | `lease_ttl` | `duration` (`3m`) | 客户端失联无心跳后的隧道租约过期时间（JSON 支持 `"3m"` 或秒数） |
| `--node-offline-after` | — | `node_offline_after` | `duration` (`90s`) | 节点失联无心跳后在列表标为离线的超时阈值 |
| `--node-evict-after` | — | `node_evict_after` | `duration` (`10m`) | 节点离线超过该时长后踢除死节点并回收名下孤儿隧道（设为 `<0`如 `"-1s"` 禁用自动踢除） |
| `--max-tunnels-per-user` | — | `max_tunnels_per_user` | `int` (`2`) | 单个 `user_id` 允许同时持有的活跃隧道上限 |
| `--max-tunnels-per-ip` | — | `max_tunnels_per_ip` | `int` (`2`) | 单个源公网 IP 允许同时持有的活跃隧道上限 |

示例参考：[deploy/systemd/control-server.example.json](../deploy/systemd/control-server.example.json)；Docker 部署环境变量模板见 [deploy/docker/.env.example](../deploy/docker/.env.example) 与 [deploy/docker/docker-compose.yml](../deploy/docker/docker-compose.yml)。

---

## 5. 层二：`relay-agent` 参数、子命令与运维接口

### 5.1 子命令概览

| 命令 | 说明 |
| --- | --- |
| `relay-agent [run] [flags]` | 前台运行中继守护进程（默认子命令，自动加载 `relay-agent.json`） |
| `relay-agent status [--state-dir ...] [--instance <name>]` | 通过本地 `127.0.0.1:<随机端口>` HTTP 控制端（地址与凭证记录在 `<state_dir>/<app>.endpoint.json`）查询运行状态、活跃房间与开机自启状态 |
| `relay-agent stop [--state-dir ...] [--instance <name>]` | 优雅停止后台或 `systemd` 中的节点进程 |
| `relay-agent restart [--instance <name>]` | 通过服务管理器重启对应节点实例 |
| `relay-agent release [--instance <name>] [--control URL --node-id ID --enroll-token TOKEN]` | 向控制面发送非优雅销毁指令、踢掉所有房间、停止守护进程并取消开机自启（支持从本地运行态/状态目录自动探测 `control` 与 `node_id`） |
| `relay-agent kick <tunnel_id>... \| --all [--instance <name>]` | 仅踢掉指定房间或当前节点名下全部房间，节点本身保持在线 |
| `relay-agent service install [run-flags...]` | 安装开机自启（Linux 自动写入 `systemd` 单元；`--instance` 会生成隔离服务名 `dst-wg-relay-agent-<inst>`） |
| `relay-agent service start \| stop \| restart \| uninstall \| status [--instance <name>]` | 管理已安装的节点系统服务 |

### 5.2 `relay-agent run` 全量参数对照表

| CLI Flag | 环境变量 | JSON Key (`relay-agent.json`) | 类型 / 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--config` | `DWR_CONFIG` | — | `string` (`""`) | 显式指定 JSON 配置文件路径 |
| `--instance` | `DWR_INSTANCE` | `instance` | `string` (`""`) | 多面板实例隔离标识（自动隔离 `service`、状态键、`nft` 表与配置文件名 `relay-agent-<inst>.json`） |
| `--nft-table` | `DWR_NFT_TABLE` | `nft_table` | `string` (`""`) | 覆盖 `nftables` 表名（默认按 `dst_relay`、`dst_relay_<instance>` 或 `dst_relay_<wg>` 推导） |
| `--control` | `DWR_CONTROL_URL` | `control` | `string` (`"http://127.0.0.1:8080"`) | 控制面基础 URL |
| `--enroll-token` / `--admin-token` | `DWR_ENROLL_TOKEN` / `DWR_ADMIN_TOKEN` | `enroll_token` / `admin_token` | `string` (`"dev-admin-secret"`) | 节点注册接入凭证（从控制面注册登录后获取个人 `EnrollToken`，或管理员 Token） |
| `--state-dir` | `DWR_STATE_DIR` | `state_dir` | `string` (OS 默认) | 持久化节点密钥 `node_token`、流量累计与本地控制端坐标目录（Linux root / `systemd` 默认固定为 `/var/lib/dst-wg-relay`，非 root 用户默认调用 `os.UserConfigDir()` 即 `~/.config/dst-wg-relay`） |
| `--node-id` | `DWR_NODE_ID` | `node_id` | `string` (`"relay-01"`) | 全控制面唯一的节点 ID |
| `--name` | `DWR_NODE_NAME` | `name` | `string` (`"公益测试节点 01"`) | Web 面板展示名称 |
| `--region` | `DWR_REGION` | `region` | `string` (`"auto"`) | 节点地域/运营商标签；`"auto"` 会通过 `ip-api.com` / `ipinfo.io` 多源探测并补测 1 次（单源 5s、总耗时上限 8s，全失败显示 `"超时"`） |
| `--public-ip` | `DWR_PUBLIC_IP` | `public_ip` | `string` (`"203.0.113.10"`) | 中转机公网 IPv4（对外下发客户端连接 Endpoint 及玩家公网地址） |
| `--public-iface` | `DWR_PUBLIC_IFACE` | `public_iface` | `string` (`"eth0"`) | 出公网主网卡名（供 `nftables` NAT & 防火墙放行规则匹配） |
| `--wg-iface` | `DWR_WG_IFACE` | `wg_iface` | `string` (`"wg0"`) | WireGuard 网卡名 |
| `--wg-port` | — | `wg_port` | `uint` (`51820`) | WireGuard UDP 监听端口 |
| `--wg-pubkey` | `DWR_WG_PUBKEY` | `wg_pubkey` | `string` (`""`) | 显式传入 WireGuard 公钥；留空时 Linux 下自动执行 `wg show <iface> public-key` 读取 |
| `--tunnel-cidr` | — | `tunnel_cidr` | `string` (`"10.66.0.0/16"`) | WireGuard 内网子网段（需在 `--instance` 多实例部署时错开） |
| `--port-start` | — | `port_start` | `uint` (`20000`) | 对外可分配公网转发起始端口 |
| `--port-end` | — | `port_end` | `uint` (`21000`) | 对外可分配公网转发结束端口（同时默认用作控制面可达性探针端口） |
| `--max-tunnels` | — | `max_tunnels` | `int` (`100`) | 本节点最大并发房间/隧道数 |
| `--rate-mbps` | — | `rate_mbps` | `int` (`10`) | 单隧道/房间在 `wg` 网卡出向（中转→客户端）的 Linux `tc` HTB 限速上限（Mbps；传 `0` 可关闭 `tc` 限速并清理已有 root 规则） |
| `--peer-udp-pps` | — | `peer_udp_pps` | `int` (`5000`) | 单客户端出向 UDP PPS 上限（入向自动放宽 2 倍；`0` 关闭包速率防洪保护） |
| `--peer-udp-burst` | — | `peer_udp_burst` | `int` (`2000`) | 单客户端出向 UDP 突发包桶大小（入向 2 倍） |
| `--private` | — | `private` | `bool` (`false`) | 是否注册为私有节点（仅节点所有者凭 Token 可见/申请） |
| `--allow-tcp` | `DWR_ALLOW_TCP` | `allow_tcp` | `bool` (`false`) | 是否放行 TCP 转发（模式 3 `--forward` TCP 服务与模式 2 TCP 游戏必需） |
| `--allow-egress` | `DWR_ALLOW_EGRESS` | `allow_egress` | `bool` (`false`) | 是否放行模式 4 `--socks5` 全网出口（仍强制屏蔽私网与云元数据；公共节点不建议长期无认证开启） |
| `--dns-proxy` | — | `dns_proxy` | `bool` (`false`) | 启动白名单 DNS 代理并与 `nftables` `egress_whitelist` 联动 |
| `--dns-listen` | — | `dns_listen` | `string` (`""`) | 覆盖 DNS 监听地址（默认 `<server_wg_ip>:53`，如 `10.66.0.1:53`） |
| `--upstream-dns` | — | `upstream_dns` | `string` (`"1.1.1.1:53"`) | 白名单 DNS 代理使用的上游递归 DNS（国内云服务器建议用 `119.29.29.29:53` 或 `223.5.5.5:53`） |
| `--probe-listen` | `DWR_PROBE_LISTEN` | `probe_listen` | `string` (`":18080"`) | 网页浏览器 HTTP `/ping` TCP 延迟测速监听地址（空字符串关闭） |
| `--probe-url` | `DWR_PROBE_URL` | `probe_url` | `string` (`""`) | 向 Web 面板广播的测速 URL（反向代理 HTTPS 时可填 `https://.../ping`） |
| `--udp-probe` | — | `udp_probe` | `bool` (`true`) | 是否在 `port-end` 启动临时回显探测，供控制面验证云安全组 TCP/UDP 端口池可达性 |
| `--grpc-push` | — | `grpc_push` | `bool` (`true`) | 订阅控制面 gRPC 双向流实现毫秒级配置同步与踢人通知 |
| `--grpc-addr` | `DWR_GRPC_ADDR` | `grpc_addr` | `string` (`""`) | 显式指定 gRPC 推送地址 `host:port`（默认复用 `--control`） |
| `--sync-interval` | — | `sync_interval` | `duration` (`5s`) | 节点定期全量对账兜底间隔 |
| `--idle-timeout` | `DWR_IDLE_TIMEOUT` | `idle_timeout` | `string` (`"never"`) | 房间无数据流量自动断流时间（如 `"10m"`、`"1h"`，`"never"`/`"0"` 表示不断） |
| `--client-offline-ttl` | — | `client_offline_ttl` | `duration` (`3m`) | 基于 WireGuard 最新握手的失联/异常退出客户端自动清理时间（始终启用） |
| `--traffic-mode` | `DWR_TRAFFIC_MODE` | `traffic_mode` | `string` (`"auto"`) | 流量统计源：`auto`（优先 `vnstat`，回退 `proc`）、`proc`、 `vnstat`、`off` |
| `--traffic-iface` | `DWR_TRAFFIC_IFACE` | `traffic_iface` | `string` (`""`) | 指定流量统计网卡（默认使用 `--public-iface`） |
| `--monthly-limit-gb` | — | `monthly_limit_gb` | `float64` (`0`) | 月度入+出总流量上限（GiB，按 `1024^3` 计；超限自动熔断新连接并停放调度，`0` 不限制） |
| `--custom-templates-file` | `DWR_CUSTOM_TEMPLATES_FILE` | `custom_templates_file` | `string` (`""`) | 节点私有/扩展游戏与 IP 模板 JSON 文件路径（每 <=30s 自动检查更新） |
| `--custom-templates-url` | `DWR_CUSTOM_TEMPLATES_URL` | `custom_templates_url` | `string` (`""`) | 定期从 HTTP/HTTPS 拉取节点扩展游戏模板 JSON 的地址 |
| `--custom-templates-refresh` | — | `custom_templates_refresh` | `duration` (`10m`) | `--custom-templates-url` 的拉取刷新周期 |
| `--custom-templates-note` | `DWR_CUSTOM_TEMPLATES_NOTE` | `custom_templates_note` | `string` (`""`) | 在面板节点详情中向玩家展示的自定义模板说明 |
| `--dry-run` | — | `dry_run` | `bool` (`false`) | 模拟 WireGuard / `nftables` / `tc` 输出（无需 root 与 Linux 驱动，用于本地调试） |

**节点云安全组入站放行端口参考**：
- `51820/udp`（或 `--wg-port`）：WireGuard 隧道入口
- `<port-start>-<port-end>/udp`（若开启 `--allow-tcp` 则为 **`udp+tcp`**）：玩家与穿透服务公网端口池
- `18080/tcp`（或反向代理 443）：Web 端延迟测试 `/ping`

示例参考：[deploy/systemd/relay-agent.example.json](../deploy/systemd/relay-agent.example.json)。

---

## 6. 层三：`host-client` 参数、子命令与模式配置

### 6.1 子命令概览

| 命令 | 说明 |
| --- | --- |
| `host-client [run] [flags]` | 前台启动隧道（默认子命令，自动加载 `host-client.json`） |
| `host-client status [--state-dir ...]` | 输出当前隧道状态、分配公网地址、WireGuard 内网 IP 与自启状态 |
| `host-client stop [--state-dir ...]` | 优雅停止已运行的客户端并释放租约、还原 DST 配置 |
| `host-client restart` | 重启已安装的系统自启服务 |
| `host-client service install [run-flags...]` | 安装开机自启（Linux `systemd` / Windows 当前用户注册表 Run 键；若使用同目录 `host-client.json`，直接 `host-client service install` 即可） |
| `host-client service start \| stop \| restart \| uninstall \| status` | 控制系统服务或自启任务 |

### 6.2 `host-client run` 全量参数对照表

| CLI Flag | 环境变量 | JSON Key (`host-client.json`) | 类型 / 默认值 | 说明 |
| --- | --- | --- | --- | --- |
| `--config` | `DWR_CONFIG` | — | `string` (`""`) | 显式指定 JSON 预设文件 |
| `--control` | `DWR_CONTROL_URL` | `control` | `string` (`"http://127.0.0.1:8080"`) | 控制面基础 URL |
| `--token` | `DWR_TOKEN` | `token` | `string` (`""`) | 用户/节点凭证（连接启用 `--private` 的私有节点时必填） |
| `--state-dir` | `DWR_STATE_DIR` | `state_dir` | `string` (OS 默认) | 持久化客户端 X25519 设备密钥对与本地控制端坐标目录（保证 `3.2` 幂等重连复用原端口；Linux root / `systemd` 默认为 `/var/lib/dst-wg-relay`） |
| `--user` | `DWR_USER` | `user` | `string` (`"host-<主机名>"`) | 客户端/开服者标识 ID |
| `--node` | `DWR_NODE` | `node` | `string` (`""`) | 指定目标中转节点 ID（留空则自动选择第一个在线公共节点） |
| `--netns` | `DWR_NETNS` | `netns` | `string` (`"dstns"`) | **仅 Linux 游戏模式使用**：自动创建并挂载 `wg-dst` 网卡的隔离网络命名空间名 |
| `--game` | `DWR_GAME` | `game` | `string` (`"dst"`) | 游戏模板 ID（向控制面匹配内置或节点扩展规则；指定 `--forward`/`--socks5` 时忽略） |
| `--session` | `DWR_SESSION` | `session` | `string` (`""`) | 自定义持久化会话键（不填则自动按游戏/Cluster名/`forwards` 哈希生成） |
| `--shards` | — | `shards` | `int` (`0`) | 申请公网端口数量（`0` 自动读取游戏预设默认分片数或扫描出的 DST 世界数） |
| `--cluster-dir` | `DWR_CLUSTER_DIR` | `cluster_dir` | `string` (`""`) | DST 存档 Cluster 目录路径（如 `.../Cluster_1`），自动扫描世界数并在开服前对齐 `server.ini` |
| `--restore-on-exit` | — | `restore_on_exit` | `bool` (`true`) | 退出时自动用 `.wg-relay.bak` 还原 DST `server.ini` 原始端口 |
| `--forward` | `DWR_FORWARDS` | `forwards` / `forward` | `string[]` (可多次传入或逗号分隔) | **模式 3**：映射本机/局域网服务至节点公网，格式支持 `127.0.0.1:2888`（默认 `tcp`）、`tcp:host:port`、`udp:host:port`、`both:host:port` 或 `8080`（默认 `127.0.0.1:8080`） |
| `--local-ports` | `DWR_LOCAL_PORTS` | `local_ports` | `uint16[]` | **模式 2**：自定义本地游戏真实监听端口（用于免改配置与公网端口双向 NAT 重写） |
| `--public-ports` | `DWR_PUBLIC_PORTS` | `public_ports` | `uint16[]` | 指定希望在节点申请的固定公网端口（数量需与 `--shards`/`--forward` 匹配，严格受节点端口段和并发占用校验） |
| `--proto` | `DWR_PROTO` | `proto` | `string[]` (`udp\|tcp\|both`) | 模式 2 下按分片覆盖协议类型（传 `tcp`/`both` 要求节点开启 `--allow-tcp`） |
| `--process-names` | `DWR_PROCESS_NAMES` | `process_names` | `string[]` | 额外追加允许 WinDivert 拦截的可执行文件名（如 `java.exe,PalServer.exe`） |
| `--socks5` | `DWR_SOCKS5` | `socks5` | `string` (`""`) | **模式 4**：启动本地 RFC 1928 SOCKS5 代理监听地址（如 `127.0.0.1:10808` 或 `:10808`） |
| `--socks5-auth` | `DWR_SOCKS5_AUTH` | `socks5_auth` | `string` (`""`) | SOCKS5 用户名密码认证，格式 `user:password`（留空则免密认证） |
| `--egress-dns` | `DWR_EGRESS_DNS` | `egress_dns` | `string` (`"1.1.1.1,223.5.5.5"`) | 隧道内用于 SOCKS5 域名解析的 IPv4 DNS 服务器列表（逗号分隔） |
| `--dry-run` | — | `dry_run` | `bool` (`false`) | 只走控制面租约、心跳与 DST `server.ini` 端口对齐，不挂载底层驱动或网卡 |

### 6.3 `host-client.json` 四模式极简配置示例

- **模式 1（饥荒 Linux / Windows 开服，自动对齐地面+洞穴端口）**
  ```json
  {
    "control": "http://1.95.127.5:8080",
    "node": "relay-01",
    "game": "dst",
    "cluster_dir": "/home/xiyang/.klei/DoNotStarveTogether/Cluster_1"
  }
  ```
- **模式 2（自定义游戏免改端口 NAT，例如 Minecraft Java 版 `25565` → 指定公网 `20025`）**
  ```json
  {
    "control": "http://1.95.127.5:8080",
    "node": "relay-01",
    "game": "mc",
    "local_ports": [25565],
    "public_ports": [20025],
    "proto": ["tcp"],
    "process_names": ["java.exe"]
  }
  ```
- **模式 3（本地 Web / API / UDP 服务穿透，单文件零驱动直接双击）**
  ```json
  {
    "control": "http://1.95.127.5:8080",
    "node": "relay-01",
    "forwards": ["127.0.0.1:2888", "udp:127.0.0.1:7777"]
  }
  ```
- **模式 4（本地 SOCKS5 出口代理，单文件零驱动直接双击）**
  ```json
  {
    "control": "http://1.95.127.5:8080",
    "node": "relay-01",
    "socks5": "127.0.0.1:10808",
    "socks5_auth": "alice:StrongPass1",
    "egress_dns": "1.1.1.1,223.5.5.5"
  }
  ```

---

## 7. 游戏规则管理机制（内置拆分目录 + 节点热扩展）

### 7.1 内置预设自动发现（`internal/pkg/gamespec/presets/*.json`）
- 仓库内置的基础模板（当前包含 [dst.json](../internal/pkg/gamespec/presets/dst.json) 与 [palworld.json](../internal/pkg/gamespec/presets/palworld.json)）均独立存放在 `internal/pkg/gamespec/presets/`，一游戏一文件。
- 编译期通过 `//go:embed presets/*.json` 打包，程序启动时一次性严格解析并与 `CloneSpec` 缓存绑定，运行时零文件 IO，且内置 ID 受 `MergeWithBuiltins` 保护不可被外部文件覆盖。
- 新增内置游戏只需往该目录增加 `<game_id>.json`（然后重编控制面与节点）。

### 7.2 单个预设 / 自定义游戏完整 Schema
（`internal/pkg/gamespec/presets/*.json` 与节点 `custom_templates_file` 中的 `games[]` 元素通用；自定义文件最外层可为 `{ "note": "...", "games": [ ... ] }` 或纯 `[ ... ]` 数组，请保存为不带 BOM 的 UTF-8 JSON）

| 字段 | 类型 | 必填 | 说明 |
| --- | --- | --- | --- |
| `id` | `string` | 推荐 | 游戏唯一 ID（供 `--game <id>` 使用；内置目录内若省略则自动取文件名） |
| `name` | `string` | 否 | 展示名称（留空则回退 `id`） |
| `description` | `string` | 否 | 规则简介 |
| `process_names` | `string[]` | 推荐 | 目标游戏服务端可执行文件名（Windows WinDivert 按进程名匹配流量） |
| `default_shard_count` | `int` | 否 | 默认分配端口/分片数（未填时若有 `default_ports` 则取其长度，否则为 `1`） |
| `max_shard_count` | `int` | 否 | 单隧道最多允许申请分片数（默认不低于 `default_shard_count`） |
| `default_ports` | `uint16[]` | 否 | 游戏本地默认监听端口列表（`require_port_align=false` 时用于自动 NAT 端口改写） |
| `require_port_align` | `bool` | 否 | `true` 时要求游戏实际端口与分配公网端口一致（如饥荒，配合 `AlignShardPorts`） |
| `protocol` | `string` | 否 | 默认协议：`udp`（默认）/ `tcp` / `both` |
| `allowed_domain_suffixes` | `string[]` | 推荐 | 节点 DNS 白名单放行后缀（如 `.klei.com`、`.steampowered.com`），命中后动态加入 `nft` 集合 |
| `allowed_cidrs` | `string[]` | 否 | 仅当游戏直连纯 IP、不经过域名解析时使用；支持 `1.2.3.4` 或 `43.130.0.0/16`，自动并入节点 `static_egress_cidrs` |
| `built_in` | `bool` | 只读 | 内置加载器强制置 `true`，节点自定义加载器强制置 `false` |

### 7.3 客户端调用规则与覆盖顺序
1. 客户端用 `--game <id>`（默认 `dst`）向控制面请求；
2. 控制面按 `内置预设 + 目标节点自定义模板` 查找，找不到直接返回错误；
3. 客户端收到响应里的 `GameSpec` 后，会用服务端下发模板覆盖本地模板，再叠加 `--process-names` / `--local-ports` / `--proto`；**出站能访问哪些域名/IP 仍完全由节点侧决定**。

---

## 8. 控制面 HTTP / gRPC 接口总览

全部接口与认证逻辑实现于 [internal/control/server/server.go](../internal/control/server/server.go)，`POST`/`DELETE` 请求体与响应详见 [docs/PROTOCOL.md](PROTOCOL.md)。

| 方法与路径 | 鉴权方式 | 主要用途 |
| --- | --- | --- |
| `GET /healthz` | 公开 | 控制面健康检查 |
| `GET /api/v1/games[?node_id=<id>]` | 公开 | 查询内置游戏模板列表；带 `node_id` 时额外返回该节点合并后的模板与自定义说明 |
| `POST /api/v1/auth/register` | 公开 | 注册节点贡献者账号并自动签发 `enroll_token` |
| `POST /api/v1/auth/login` | 账号密码（支持 `admin`） | 登录获取网页会话（PBKDF2-HMAC-SHA256，连续错误 3 次返回 `423` 锁 1 小时） |
| `GET /api/v1/auth/me` | 登录 Bearer Token | 获取当前登录用户信息与 `enroll_token` |
| `GET /api/v1/nodes[?scope=usable\|mine\|public]` | 可选认证 | 列出节点运行态、配额、限速、允许模式开关、实时流量与多维可达性状态 |
| `POST /api/v1/nodes/register` | 管理员 / EnrollToken（刷新已存在节点也接受 `X-Node-Token`） | `relay-agent` 注册或更新节点能力、配额、自定义游戏模板及 `node_token` |
| `POST /api/v1/nodes/{id}/heartbeat` | 节点密钥 / 节点主 / 管理员 | 节点上报当前活跃握手、流量字节、`relay_to_host_ms` 与热加载模板状态 |
| `GET /api/v1/nodes/{id}/snapshot` | 节点密钥 / 节点主 / 管理员 | 节点拉取需同步的 WireGuard Peer、公网端口映射与动态/静态出站白名单快照 |
| `POST /api/v1/nodes/{id}/reset-traffic` | 节点主 / 管理员 / 节点密钥 | 触发节点流量累计归零并在下次心跳递增 `reset_seq`（离线节点则直接清理） |
| `DELETE /api/v1/nodes/{id}` | 节点主 / 管理员 / 节点本身 | 带 `X-Relay-Graceful: 1` 优雅下线；不带则强制下线、踢全部房间并对原实例返回 `410 Gone` |
| `POST /api/v1/nodes/{id}/revoke` | 仅管理员 | 吊销并拉黑节点 ID |
| `POST /api/v1/nodes/{id}/unrevoke` | 仅管理员 | 解除节点吊销限制 |
| `POST /api/v1/tunnels/allocate` | 免登录（私有节点需节点主/管理员 Token） | 按 `user_id`、`node_id`、`mode`、`game_id`、`session_key`、`preferred_ports`、`protocols` 等幂等分配隧道与公网端口块 |
| `POST /api/v1/tunnels/{id}/heartbeat` | `X-Tunnel-Token` / `X-Node-Token` / 节点主 / 管理员 | 续约隧道租约 `expires_at`、刷新来源公网 IP（`X-Tunnel-Token`）并可选补报 `client_rtt_ms` |
| `DELETE /api/v1/tunnels/{id}` | `X-Tunnel-Token` / `X-Node-Token` / 节点主 / 管理员 | 主动退出或由节点/节点主踢掉房间释放端口 |
| `GET /api/v1/tunnels` | 管理员 / 可选 | 查看活跃隧道列表与端到端探测延迟 |
| **gRPC `dwr.push.v1.RelayControlPush/SubscribeNodeEvents` (`h2c` 或 `--grpc-listen`)** | 节点密钥 / 管理员 | 服务端向 `relay-agent` 毫秒级推送隧道变更、流量重置、释放通知与吊销指令（见 [internal/pkg/pushrpc](../internal/pkg/pushrpc)） |
