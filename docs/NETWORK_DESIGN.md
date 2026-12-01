# 网络数据包流转与安全设计（NETWORK_DESIGN）

## 1. 核心数据流拆解

假设：
* 公益中转机公网网卡：`eth0`（公网 IP：`203.0.113.10`），WireGuard 网卡：`wg0`（`10.66.0.1/16`，监听 UDP `51820`）
* 开服者 A 分配到：`10.66.0.2/32`，公网端口：`20001`（主世界）、`20002`（洞穴）
* 普通玩家 P IP：`198.51.100.77`

### 路径一：开服端向官方大厅注册（出站 HTTPS / Steam）
1. 本地 DST 主世界进程发起 `HTTPS -> lobby-v2-us.klei.com:443` 的 DNS 查询（默认发往本机系统 DNS 如 `192.168.1.1:53`）。
2. 客户端分流器识别到该包来自 DST 进程且目的端口为 `53`，将其目的地址改写为 `10.66.0.1:53`、源地址改为 `10.66.0.2`，送入 WireGuard 隧道。
3. Relay 上的 `dnsproxy` 收到请求，校验域名 `.klei.com` 在白名单内，向上游 DNS 解析获得真实 IP（假设 `54.x.x.x`，TTL 300s），立即把 `54.x.x.x` 以 300 秒超时时间写入 `nftables` 集合 `@egress_whitelist`，并返回 DNS 结果给客户端。
4. 客户端将 DNS 回包的源地址改回原始系统 DNS IP，交还给 DST 进程。
5. DST 进程向 `54.x.x.x:443` 发起 TCP/HTTPS 注册请求：
   - 客户端拦截后改写源 IP 为 `10.66.0.2`，经隧道到达 Relay。
   - Relay `forward` 链命中 `@egress_whitelist`，放行并经 `eth0` `masquerade` 改为 `203.0.113.10` 发出。
6. Klei 后台记录下该房间的公网连接地址为 **`203.0.113.10:20001`**，并在公共大厅展示。

### 路径二：普通路人玩家进服与下洞穴（入站 UDP）
1. 玩家 P 在官方大厅点击房间，直接向 `203.0.113.10:20001` 发送 UDP 游戏包。
2. Relay `eth0` `prerouting` 链匹配 Map `@port_to_peer` 中的 `20001 -> 10.66.0.2 . 20001`，执行 DNAT。
3. Relay `wg0` `postrouting` 链执行 `ct status dnat masquerade`（把源 IP 伪装成 `10.66.0.1`），通过加密隧道发给开服者 A。
   - **说明**：开服者收到包的源 IP 是 `10.66.0.1`，因此回包天然按 `10.66.0.0/16` 路由进隧道（无需在主机搞复杂源地址策略路由），对饥荒而言玩家封禁/识别依赖 `KU_xxx` ID，不受源 IP 伪装影响。
4. 当玩家进入洞穴时，主世界指示玩家客户端直连 `203.0.113.10:20002`，Relay 命中 `20002 -> 10.66.0.2 . 20002` 无缝送达本地洞穴进程。

### 路径三：主世界与洞穴本地同步（旁路）
* 本地 `Master` 与 `Caves` 之间通常通过 `127.0.0.1:10888` 同步世界状态。
* 客户端分流器对 `127.0.0.0/8`、`10.0.0.0/8`（**除 `10.66.0.1` 等隧道网关服务外**）、`172.16.0.0/12`、`192.168.0.0/16` 与组播/广播地址完全旁路放行，不进入隧道。

---

## 2. Relay 节点 nftables 表设计原型

由 `internal/relay/nft` 原子生成，表结构如下（`nft -f -` 全表刷新保证一致性）：

```nft
table ip dst_relay {
    map port_to_peer {
        type inet_service : ipv4_addr . inet_service
        elements = {
            20001 : 10.66.0.2 . 20001,
            20002 : 10.66.0.2 . 20002
        }
    }

    set egress_whitelist {
        type ipv4_addr
        flags timeout
        timeout 10m
    }

    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth0" udp dport != 51820 dnat ip to udp dport map @port_to_peer
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wg0" ct status dnat masquerade
        iifname "wg0" oifname "eth0" masquerade
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        ct state established,related accept
        iifname "eth0" oifname "wg0" ct status dnat accept
        iifname "wg0" oifname "eth0" ip daddr @egress_whitelist accept
        iifname "wg0" oifname "eth0" drop
    }
}
```

> **安全效果**：即使有人提取了 WireGuard 私钥并将客户端改成 `AllowedIPs = 0.0.0.0/0`：
> 1. 无法访问非白名单域名/IP，彻底不能当代理梯子。
> 2. 无法利用你的公网 IP 发起 UDP Flood 攻击他人（因为主动出站非白名单全被 `drop`）。

---

## 3. Linux Relay 宿主机 `sysctl` 基线

`deploy/relay-init/sysctl.conf` 必须确保开启：
* `net.ipv4.ip_forward = 1`：开启内核转发。
* `net.ipv4.conf.all.rp_filter = 2` 与 `net.ipv4.conf.default.rp_filter = 2`：使用松散模式反向路径过滤，防止多网卡/隧道包被内核静默抛弃。
* `net.core.rmem_max = 26214400` / `net.core.wmem_max = 26214400`：扩大 UDP 接收与发送缓存上限，减轻突发游戏数据包丢包。
