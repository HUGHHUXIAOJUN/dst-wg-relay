# 通信协议与状态机定义（PROTOCOL）

所有控制面 HTTP 接口均使用 `application/json`，时间字段统一采用 RFC3339 UTC 字符串。

## 1. 鉴权方式

* **管理员 / Relay Agent 接口**：请求头携带 `Authorization: Bearer <admin-or-relay-token>`。
* **客户端接口**：第一版为便于联调，允许配置开发模式免注册或通过 `X-User-ID` / `Authorization: Bearer <user-token>` 标识用户；后续接入正式账号体系时复用同一接口。

---

## 2. 接口清单

### 2.1 健康检查与游戏模板
* `GET /healthz` → 返回 `{"status":"ok","time":"..."}`
* `GET /api/v1/games` → 返回支持的游戏配置模板列表（如 `dst`、`palworld` 的进程名与白名单域名）。

### 2.2 节点注册、心跳与快照对账（Control Plane ↔ Relay Agent）
* `GET /api/v1/nodes`（公开/客户端查询可用公益节点列表，隐藏敏感字段）
* `POST /api/v1/nodes/register`（需认证）
  ```json
  {
    "node_id": "hk-free-01",
    "name": "香港公益节点 01",
    "region": "HK-BGP",
    "public_ip": "203.0.113.10",
    "wg_port": 51820,
    "wg_public_key": "<base64-x25519-pub>",
    "tunnel_cidr": "10.66.0.0/16",
    "port_range_start": 20000,
    "port_range_end": 21000,
    "max_tunnels": 100,
    "probe_url": "https://hk1.example.com/ping"
  }
  ```
  *(注：`probe_url` 可选；供浏览器直接测算“用户→中转节点”TCP 参考延迟，详见 [LATENCY.md](LATENCY.md)。)*
* `POST /api/v1/nodes/{id}/heartbeat`（需认证）：Relay 上报当前在线 Peer 数、各隧道 `tunnel_latencies`（`{"tun_xxx": 28}`，中转↔房主毫秒 RTT）及待清理的僵尸 Tunnel ID。
* `GET /api/v1/nodes/{id}/snapshot`（需认证）：Relay 拉取本节点当前全量 `active` 隧道，执行本地 `wg0 + nftables + tc` 对账。
* `DELETE /api/v1/nodes/{id}`（需认证）：管理员手动移除节点，或 `relay-agent` 优雅关机时主动自注销（立即清零节点及名下房间）。
* `POST /api/v1/nodes/{id}/revoke` / `unrevoke`（需认证）：吊销/解封已到期废弃节点；被吊销节点再调 `/register` 或 `/heartbeat` 时返回 `403 Forbidden`，促使失控旧节点立即熔断退出。

### 2.3 隧道申请、续约与释放（Control Plane ↔ Host Client）
* `POST /api/v1/tunnels/allocate`
  ```json
  // Request
  {
    "user_id": "player-alice",
    "node_id": "hk-free-01",
    "game_id": "dst",
    "shard_count": 2,
    "client_public_key": "<base64-x25519-pub>"
  }

  // Response (200 OK)
  {
    "tunnel": {
      "id": "tun_...",
      "node_id": "hk-free-01",
      "game_id": "dst",
      "client_wg_ip": "10.66.0.2",
      "server_wg_ip": "10.66.0.1",
      "tunnel_cidr": "10.66.0.0/16",
      "ports": [20000, 20001],
      "node_public_ip": "203.0.113.10",
      "node_wg_port": 51820,
      "node_public_key": "<base64-x25519-pub>",
      "dns_server": "10.66.0.1:53",
      "expires_at": "2026-12-01T03:00:00Z"
    },
    "heartbeat_interval_sec": 30
  }
  ```
* `POST /api/v1/tunnels/{id}/heartbeat`：续期 `expires_at`（可选携带 `{"client_rtt_ms": 30}` 补报客户端自测隧道 RTT）。
* `DELETE /api/v1/tunnels/{id}`：开服者主动停止穿透，立即释放端口段与内网 IP。
* `GET /api/v1/tunnels`：查询隧道列表（支持 `?node_id=`、`?user_id=`，含 `relay_to_host_ms` 房主段实测延迟）。

---

## 3. 端口与 IP 分配状态机

1. **占用保护**：同一用户的同一个活跃隧道重新申请前需限制最大配额（默认每用户最多 2 条并发隧道，防恶意占坑）。
2. **连续端口分配**：假设节点端口范围 `20000-21000`，请求 `shard_count = 2` 时，扫描查找最小的连续 2 个空闲端口；找不到则返回 `409 Conflict`（节点端口已满）。
3. **双保险与节点清理**：
   - **Control Plane 定时清理（房间）**：默认租约 TTL 为 `3m`，到期未收到客户端心跳即标为过期并移除。
   - **Relay Agent 握手兜底（房间）**：若某个 Peer 在 WireGuard 中持续 5 分钟无握手包且无收发字节，Relay 在心跳中上报待清理清单。
   - **节点两段式淘汰（Node Lifecycle）**：
     - 超过 `NodeOfflineAfter`（默认 `90s`）无心跳：节点标为离线（禁止开新服），且其名下未过期的孤儿房间立即从 `GET /api/v1/tunnels` 隐藏。
     - 超过 `NodeEvictAfter`（默认 `10m`）无心跳：**自动从活跃节点表弹出删除并清光残留隧道**；若是临时关机维护，几小时后再开机时 `relay-agent` 可直接重注册恢复。
     - 若是已到期废弃且仍在异常刷注册的机器，管理员可调用 `/revoke` 拉黑（控制面返回 `403`，`relay-agent` 识别 `401/403` 后停止退避重试并直接退出；常规网络报错则按 `3s → 60s` 指数退避）。
