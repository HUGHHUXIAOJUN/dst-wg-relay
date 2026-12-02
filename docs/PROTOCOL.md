# 通信协议与状态机定义（PROTOCOL）

所有控制面 HTTP 接口均使用 `application/json`，时间字段统一采用 RFC3339 UTC 字符串。

## 1. 鉴权与权限边界

* **管理员（Admin）**：请求头携带 `Authorization: Bearer <admin-token>`（网页端可用用户名 `admin` + `admin-token` 登录），拥有全部节点与房间操作权限。
* **节点贡献者（User / EnrollToken）**：通过 `/api/v1/auth/register` 注册后获发持久 `enroll_token`。使用 `--enroll-token` 启动 `relay-agent` 即可把节点绑定到自己账号名下（支持 `--private` 设为私有节点）；网页端登录后可在“我的列表”查看自己名下的私有节点与公共节点，并仅允许**释放**自己提交的节点。
* **中转节点实例密钥（`X-Node-Token` + `X-Relay-Instance`）**：`relay-agent` 启动后本地自动持久化一把全网唯一的 `node_token`，并每次启动生成随机 `instance_id`；后续心跳与拉取快照只允许对应 `node_token`/节点主/管理员操作，节点间互相隔离。
* **开服客户端（免登录）**：基于本地持久化设备公钥 + `session_key`（3.2 幂等重连防重复建房）及**控制面源 IP 并发限制（默认同 IP 最多 2 个活跃隧道）**防刷；创建时返回一次性的 `control_token`，后续仅持有人、对应节点主或管理员可释放房间。
* **⚠️ 公共节点信任说明**：中转节点在架构上处于游戏流量转发终点（能观测经过该节点的游戏数据包与连入 IP）。因此虽然可校验节点接入密码，但仍无法从技术上杜绝恶意节点运行方偷窥或篡改包；建议玩家优先使用官方信任的公共节点，或自行注册账号部署**私有节点（`--private`）**仅自己使用。

---

## 2. 接口清单

### 2.1 健康检查、游戏模板与账号管理
* `GET /healthz` → 返回 `{"status":"ok","time":"..."}`
* `GET /api/v1/games[?node_id=<id>]` → 返回内置游戏配置模板列表（如 `dst`、`palworld`）；传 `node_id` 时额外返回合并后的该节点自定义游戏列表、启用状态与说明文本。
* `POST /api/v1/auth/register` / `POST /api/v1/auth/login` / `GET /api/v1/auth/me` → 节点提交者注册、登录（亦支持 `admin` 登录）与获取个人 `enroll_token`。密码采用加盐 PBKDF2-HMAC-SHA256 存储并校验复杂度（6~128 位且至少含字母/数字/符号中两种）；连续输错 3 次返回 `423 Locked` 并锁定该账号网页登录 1 小时（不影响已运行节点与服务端 CLI 操作）。

### 2.2 节点注册、心跳、快照对账、流量重置与释放（Control Plane ↔ Relay Agent / Portal）
* `GET /api/v1/nodes?scope=usable|mine|public` → 未登录仅返回公开节点；登录后 `usable` 返回“公共+我的私有”，`mine` 返回“仅我提交的节点”。
* `POST /api/v1/nodes/register`（新注册需管理员 / `EnrollToken`；刷新已存在节点也接受 `X-Node-Token`）
  ```json
  {
    "node_id": "hk-free-01",
    "instance_id": "inst_...",
    "name": "香港公益节点 01",
    "region": "HK-BGP",
    "public_ip": "203.0.113.10",
    "wg_port": 51820,
    "wg_public_key": "<base64-x25519-pub>",
    "tunnel_cidr": "10.66.0.0/16",
    "port_range_start": 20000,
    "port_range_end": 21000,
    "max_tunnels": 100,
    "rate_limit_mbps": 10,
    "allow_tcp": false,
    "allow_egress": false,
    "is_private": false,
    "node_token": "ntk_...",
    "idle_timeout_sec": 0,
    "client_offline_ttl_sec": 180,
    "traffic_mode": "auto",
    "monthly_traffic_limit_bytes": 0,
    "custom_templates_enabled": false,
    "custom_templates_note": "",
    "custom_games": [],
    "probe_url": "https://hk1.example.com/ping",
    "udp_probe_port": 21000
  }
  ```
* `POST /api/v1/nodes/{id}/heartbeat`（需认证：管理员 / 节点主 / `X-Node-Token`）
* `GET /api/v1/nodes/{id}/snapshot`（需认证：管理员 / 节点主 / `X-Node-Token`）
* `POST /api/v1/nodes/{id}/reset-traffic`（需认证：管理员 / 节点主 / `X-Node-Token`）：
  - 在线节点：递增 `traffic_reset_seq`、置 `traffic_reset_pending=true` 并通过 gRPC 推送 `traffic_reset`（`action="reset_scheduled"`），待节点心跳确认 `applied_traffic_reset_seq` 后恢复可调度状态；
  - 离线节点：直接清理该节点与名下残留隧道（`action="cleaned_offline_node"`）。
* `DELETE /api/v1/nodes/{id}`（节点主/管理员/带 `X-Relay-Graceful: 1` 的节点自身）：
  - **带 `X-Relay-Graceful: 1`**：中转进程计划关机主动告别，秒清节点与房间，下次启动可随时重连。
  - **网页主动释放（不带 Graceful 头）**：立刻删除节点并**踢掉名下所有房间**，同时把该节点当前 `instance_id` 标为 `410 Gone`；运行中的 `relay-agent` 收到 `410 Gone` 后立即清空 `wg0`/`nftables` 并自动取消开机自启退出；正在开服的客户端心跳拿到 `404` / `410` 后自动关闭隧道并还原 `server.ini`。
* `POST /api/v1/nodes/{id}/revoke` / `unrevoke`（需管理员认证）：拉黑/解封到期废弃节点（返回 `403`）。

### 2.3 隧道申请、续约与释放（Control Plane ↔ Host Client）
* `POST /api/v1/tunnels/allocate`
  ```json
  // Request (mode 省略默认 game_process；可选 session_key 用于幂等重连；
  // 可选 preferred_ports 指定期望公网端口，exclude_ports 避让本地被占用端口；
  // mode=port_forward 时可配合 protocols=["tcp","both"] 穿透本地 Web/服务)
  {
    "user_id": "player-alice",
    "node_id": "hk-free-01",
    "game_id": "dst",
    "mode": "game_process",
    "session_key": "dst:Cluster_1",
    "shard_count": 2,
    "protocols": ["udp", "udp"],
    "preferred_ports": [],
    "exclude_ports": [],
    "client_public_key": "<base64-x25519-pub>"
  }

  // Response (200 OK)
  {
    "tunnel": {
      "id": "tun_...",
      "node_id": "hk-free-01",
      "game_id": "dst",
      "mode": "game_process",
      "session_key": "dst:Cluster_1",
      "client_public_key": "<base64-x25519-pub>",
      "client_wg_ip": "10.66.0.2",
      "server_wg_ip": "10.66.0.1",
      "tunnel_cidr": "10.66.0.0/16",
      "ports": [20000, 20001],
      "port_protocols": ["udp", "udp"],
      "node_public_ip": "203.0.113.10",
      "node_wg_port": 51820,
      "node_public_key": "<base64-x25519-pub>",
      "dns_server": "10.66.0.1:53",
      "status": "active",
      "expires_at": "2026-12-01T03:00:00Z"
    },
    "game_spec": { "id": "dst", "require_port_align": true },
    "control_token": "ctk_...",
    "heartbeat_interval_sec": 30
  }
  ```
  > 注：1) 当 `protocols` 含 `tcp` 或 `both` 时，目标中转节点必须已通过 `--allow-tcp` 开启 `allow_tcp=true`；2) `mode=game_process` 下请求未知自定义 `game_id` 时仅在目标节点配置了对应 `custom_games` 模板才会放行，否则返回 `400 bad_request`（`mode=port_forward` 允许自由标识）；3) 若传入 `preferred_ports`，超出节点 `port_range_start..port_range_end` 或与 `wg_port`/`udp_probe_port` 冲突时返回 `400 bad_request`，被 `exclude_ports` 排除或其他租约占用时返回 `409 port_conflict`；4) 当 `mode=socks5_gateway` 时，要求目标节点 `allow_egress=true`（`--allow-egress`），分配隧道内网 IP 但不消耗节点公网 DNAT 端口（`ports=[]`）。
* `POST /api/v1/tunnels/{id}/heartbeat`（支持 `X-Tunnel-Token`、`X-Node-Token`、节点主或管理员 Bearer Token）：续期 `expires_at`（可选携带 `{"client_rtt_ms": 30}` 补报客户端自测隧道 RTT；当客户端通过 `X-Tunnel-Token` 续约时同时刷新 `source_ip`）。
* `DELETE /api/v1/tunnels/{id}`（支持 `X-Tunnel-Token`、`X-Node-Token`、节点主或管理员 Bearer Token）：主动停止穿透或踢出房间，立即释放端口段与内网 IP。
* `GET /api/v1/tunnels`：查询隧道列表（支持 `?node_id=`、`?user_id=`，含 `relay_to_host_ms` 房主段实测延迟；私有节点隧道对外部访客隐藏）。

### 2.4 gRPC 主动推送实时同步（Control Plane ↔ Relay Agent，与 HTTP 同端口复用或 `--grpc-listen`）
* 流式接口：`/dwr.push.v1.RelayControlPush/SubscribeNodeEvents`（Server-Streaming，JSON Codec + Keepalive）。
* 控制面通过同一端口 HTTP/2 `h2c`（或 TLS HTTPS / 独立 `--grpc-listen`）向在线节点即时下推以下事件，避免等待 5s 轮询周期：
  * `sync`：新房间创建/端口复用后毫秒级通知节点刷入 WG peer 与 `nftables` 映射；
  * `tunnel_stopped`：房间被踢出、客户端停止或租约到期时立即清理对应 peer 与端口；
  * `traffic_reset`：管理员点击重置流量后立即恢复节点转发与计数器；
  * `node_released`：节点被网页或 `relay-agent release` 释放时立刻触发清空规则、停用自启并以退出码 `0` 退出；
  * `node_revoked` / `node_stopped`：节点被拉黑停用（`403`）或超时淘汰时通知节点清理规则。

---

## 3. 端口与 IP 分配状态机

1. **占用保护**：同一用户的同一个活跃隧道重新申请前需限制最大配额（默认每用户最多 2 条并发隧道，防恶意占坑）。
2. **连续端口分配**：假设节点端口范围 `20000-21000`，请求 `shard_count = 2` 时，扫描查找最小的连续 2 个空闲端口；找不到则返回 `409 Conflict`（节点端口已满）。
3. **双保险与节点清理**：
   - **Control Plane 定时清理（房间）**：默认租约 TTL 为 `3m`，到期未收到客户端心跳即标为过期并移除。
   - **Relay Agent 离线与闲置兜底（房间）**：
     - 离线握手清理（`--client-offline-ttl`，默认 **`3m`**，始终启用）：若某个 Peer 在 WireGuard 中超过 3 分钟无最新握手（`LatestHandshake` 超时或自创建起始终无握手），Relay 在心跳 `stale_tunnel_ids` 中上报清理。
     - 可选无数据断流（`--idle-timeout`，默认 **`never`** 不启用）：若配置为如 `10m`，当某个 Peer 连续超过阈值且 `rx+tx` 字节增量低于 `512 B` 时，上报 `stale_tunnel_ids` 断开。
   - **节点两段式淘汰（Node Lifecycle）**：
     - 超过 `NodeOfflineAfter`（默认 `90s`）无心跳：节点标为离线（禁止开新服），且其名下未过期的孤儿房间立即从 `GET /api/v1/tunnels` 隐藏。
     - 超过 `NodeEvictAfter`（默认 `10m`）无心跳：**自动从活跃节点表弹出删除并清光残留隧道**；若是临时关机维护，几小时后再开机时 `relay-agent` 可直接重注册恢复。
     - 若是已到期废弃且仍在异常刷注册的机器，管理员可调用 `/revoke` 拉黑（控制面返回 `403`，`relay-agent` 识别 `401/403` 后停止退避重试并直接退出；常规网络报错则按 `3s → 60s` 指数退避）。
