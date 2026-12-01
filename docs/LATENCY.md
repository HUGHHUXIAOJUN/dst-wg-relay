# 延迟探测与分段展示设计（LATENCY）

> **核心定位**：当前控制台展示的延迟定位为**理论参考值**，核心设计原则是**把两段物理链路明确拆分展示，避免把“中转机健康度”与“房主自身网速”混淆**。

---

## 1. 为什么必须拆成两段延迟？

一条完整联机链路实际包含两截独立网络路径：

```text
[当前访问网页的玩家/用户] ──(段①: 你 → 中转)──▶ [公益中转节点] ──(段②: 中转 ↔ 房主)──▶ [开服端房间]
```

| 展示场景 | 展示字段 | 含义与测量方式 | 为什么不混着展示 |
| :--- | :--- | :--- | :--- |
| **节点卡片**<br>（还未绑定具体房间 / 准备选节点开服） | **`你 → 节点延迟`** | 当前浏览器到该中转节点 `probe_url` 的 HTTP/TCP RTT | 此时没有“另一头的房间”；如果网页后台代测只能测到机房内延迟，必须由用户浏览器自己发起才反映用户真实接入情况 |
| **房间列表**<br>（已连入开服端） | **`中转 ↔ 房主`** | `relay-agent` 在隧道内测量中转机到 `10.66.0.x` 的 RTT 并通过心跳上报 | 这是对所有人都一样的客观指标：房主自己能据此判断家里宽带/源服连中转机稳不稳 |
| **房间列表**<br>（面向来玩的玩家） | **`预估总延迟（拆分）`** | `你 → 中转` + `中转 ↔ 房主` | 如果只展示节点 `20ms` 却不加房主段 `150ms`，北京玩家点进美西家宽开的房就会误以为中转机卡 |

---

## 2. 当前第一版的最简实现方式

为了保持零兼容坑与极简代码量，目前前后端采用如下最简实现：

1. **段①（用户浏览器 → 中转节点，TCP 参考值）**
   * **服务端**：[internal/relay/probe/probe.go](../internal/relay/probe/probe.go) 中的 `ServeHTTPPing` 在每个中转节点监听一个极简 CORS `GET /ping` 接口（默认 `:18080`，`cmd/relay-agent` 支持 `--probe-listen` / `--probe-url`）。
   * **浏览器端**：[web/portal/src/api.ts](../web/portal/src/api.ts) 中的 `probeRelayTCP` 先做 1 次连接预热（吃掉初次 TCP/TLS 握手开销），再连测 2 次取较小 RTT 作为参考。
   * **已知局限**：浏览器沙盒不能发原生态 UDP Socket，因此走 HTTP/TCP 仅能代表物理距离与基础绕路，无法体现“运营商只针对 UDP 限速丢包”的情况。

2. **段②（中转节点 ↔ 开服端房间，隧道内实测）**
   * **接口抽象**：`probe.HostProber`（位于 [probe.go](../internal/relay/probe/probe.go)）。
   * **当前实现**：
     * Linux 实机模式使用 `ICMPPingProber`（`ping -n -c 1 -W 1 <client_wg_ip>`），每隔 `15s` 并发探测在线隧道并通过节点心跳 `tunnel_latencies` 上报给 `control-server`。
     * `--dry-run` 联调模式使用 `DryRunProber` 生成模拟参考值，便于本地开发直观看 UI 分段效果。
   * **控制面接口兼容**：[proto.go](../internal/pkg/proto/proto.go) 中的 `TunnelHeartbeatRequest` 同样预留了 `client_rtt_ms` 字段，支持客户端将来反向补报。

---

## 3. 后续如何无痛升级 / 替换（扩展点指引）

由于职责边界与接口已经拆好，以后按需替换某一段不会牵扯整体架构：

1. **升级段②以支持 Windows WinDivert 无虚拟网卡客户端（Milestone 2）**：
   * 当 Windows 客户端通过 `WinDivert` 只拦截游戏进程包而不给系统挂 `Wintun` 网卡时，宿主机 Windows 不会响应针对 `10.66.0.x` 的 ICMP Ping。
   * **改法**：在 [probe.go](../internal/relay/probe/probe.go) 新增 `UDPProber` 实现 `HostProber` 接口，在 `host-client` 隧道栈内暴露一个小 UDP Echo 端口响应探测包（或由客户端定时发 UDP Ping 给 `10.66.0.1` 并在 `/heartbeat` 带 `client_rtt_ms` 上报），`control-server` 与前端无需改动即可直接生效。
2. **升级段①为真实 UDP 测速（可选）**：
   * **面向开服端客户端**：直接在 `cmd/host-client` 里用 Go 原生 `net.Dial("udp", ...)` 测中转机 UDP 延迟+丢包率，准度最高。
   * **面向纯网页访客**：如未来确实需要纯网页测 UDP 丢包，只需把前端的 `probeRelayTCP` 替换成 WebRTC `DataChannel`（非可靠 UDP 模式）并在中转端加挂轻量 ICE-Lite 服务即可，界面展示和 `control-server` 接口完全不变。
3. **HTTPS 生产部署注意**：
   * 如果线上官网走 `https://`，浏览器的 `Mixed Content` 策略会拦截 `http://<ip>:18080/ping`。上线时给每个中转节点的 `/ping` 配上 Caddy/Nginx HTTPS 域名并传入 `--probe-url https://node1.example.com/ping` 即可。
