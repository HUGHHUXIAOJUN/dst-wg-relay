# 网络数据包流转与安全设计（NETWORK_DESIGN）

## 1. 核心数据流拆解

假设：
* 公益中转机公网网卡：`eth0`（公网 IP：`203.0.113.10`），WireGuard 网卡：`wg0`（`10.66.0.1/16`，监听 UDP `51820`）
* 开服者 A 分配到：`10.66.0.2/32`，公网端口：`20001`（主世界）、`20002`（洞穴）
* 普通玩家 P IP：`198.51.100.77`

### 路径一：开服端向官方大厅注册（出站 HTTPS / Steam）
1. 本地 DST 主世界进程发起 `HTTPS -> lobby-v2-us.klei.com:443` 的 DNS 查询（默认发往本机系统 DNS 如 `192.168.1.1:53`）。
2. 客户端分流器识别到白名单域名对应的 UDP:53 DNS 查询（含目标游戏进程与 Windows `Dnscache` 系统查询），将其目的地址改写为 `10.66.0.1:53`、源地址改为 `10.66.0.2`，送入 WireGuard 隧道。
3. Relay 上的 `dnsproxy` 收到请求，校验域名 `.klei.com` 在白名单内，向上游 DNS 解析获得真实 IPv4 `A` 记录（假设 `54.x.x.x`，TTL 按 `[60s, 3600s]` 钳位，此处为 `300s`），立即把 `54.x.x.x` 以 300 秒超时时间写入 `nftables` 集合 `@egress_whitelist`，并返回 DNS 结果给客户端。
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
* 客户端分流器对 `127.0.0.0/8`、`10.0.0.0/8`（**除 `10.66.0.1` 等 `ServerWGIP` 隧道网关服务外**）、`169.254.0.0/16`、`172.16.0.0/12`、`192.168.0.0/16`、`224.0.0.0/4`、`255.255.255.255` 以及非 IPv4 流量完全旁路放行，不进入隧道。

> **其他运行模式补充说明**：
> * **免改本地端口 NAT 模式**（如 `--game palworld` 或 `--local-ports`）：Windows `divert.Router` 与 Linux `dst_client_nat` nftables 表会在隧道边界自动完成 `LocalPort ↔ PublicPort` 双向端口重写，Relay 侧保持统一按公网端口映射即可。
> * **用户态 `--forward` / `--socks5` 模式**：运行于 `wireguard-go/tun/netstack`（gVisor 协议栈）内，不经过宿主 `WinDivert` 包改写；其中 `--socks5` 模式在客户端本地和 Relay `nftables` 侧双重拦截私网与云元数据网段，防止 SSRF。

---

## 2. Relay 节点 nftables 表实际生成规则

由 `internal/relay/nft`（`RenderBaseRuleset`）在启动时通过 `nft -f -` 原子建立整张 `ip` 表（默认 `dst_relay`，启用 `--instance` 或非 `wg0` 网卡时按 `dst_relay_<instance>` / `dst_relay_<wg>` 自动隔离；后续同步仅原子刷新映射表，不打断 `@egress_whitelist`）：

```nft
add table ip dst_relay
flush table ip dst_relay

table ip dst_relay {
    map port_to_peer {
        type inet_service : ipv4_addr . inet_service
    }
    # 若开启 --allow-tcp，还会额外生成：
    # map tcp_port_to_peer { type inet_service : ipv4_addr . inet_service }

    set egress_whitelist {
        type ipv4_addr
        flags timeout
        timeout 10m
    }

    set static_egress_cidrs {
        type ipv4_addr
        flags interval
    }

    # 默认 --peer-udp-pps=5000 --peer-udp-burst=2000（>0 时生成）
    set peer_udp_egress_limit {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 5m
    }

    set peer_udp_ingress_limit {
        type ipv4_addr
        size 65535
        flags dynamic,timeout
        timeout 5m
    }
    # 若开启 --allow-tcp，还会生成 set peer_tcp_syn_limit（500/second burst 500）

    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "eth0" udp dport 20000-21000 dnat ip to udp dport map @port_to_peer
        # 若 wg_port 落入端口池内，自动附加 udp dport != <wg_port>
        # 若开启 --allow-tcp，还会附加：
        # iifname "eth0" tcp dport 20000-21000 dnat ip to tcp dport map @tcp_port_to_peer
    }

    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        oifname "wg0" ct status dnat masquerade
        iifname "wg0" oifname "eth0" masquerade
    }

    chain forward {
        type filter hook forward priority filter; policy accept;
        iifname "wg0" oifname "eth0" meta l4proto udp update @peer_udp_egress_limit { ip saddr limit rate over 5000/second burst 2000 packets } counter drop
        iifname "eth0" oifname "wg0" ct status dnat meta l4proto udp update @peer_udp_ingress_limit { ip daddr limit rate over 10000/second burst 4000 packets } counter drop
        ct state established,related accept
        # 若开启 --allow-tcp，还会执行 TCP SYN 限速（500/second burst 500）
        iifname "eth0" oifname "wg0" ct status dnat accept
        # 常规白名单模式（默认）：
        iifname "wg0" oifname "eth0" ip daddr @egress_whitelist accept
        iifname "wg0" oifname "eth0" ip daddr @static_egress_cidrs accept
        iifname "wg0" oifname "eth0" drop
        # 若开启 --allow-egress（SOCKS5 受控全流量出口），则替换为：
        # iifname "wg0" oifname "eth0" ip daddr { 10.0.0.0/8, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16, 172.16.0.0/12, 192.168.0.0/16, 224.0.0.0/4 } drop
        # iifname "wg0" oifname "eth0" accept
        iifname "wg0" oifname != "eth0" drop
    }
}
```

> **安全效果**：即使有人提取了 WireGuard 私钥并将客户端改成 `AllowedIPs = 0.0.0.0/0`：
> 1. 默认模式下无法访问非白名单域名/IP，彻底不能当代理梯子；即便开启 `--allow-egress` 也强制拦截 RFC1918/CGNAT/回环/云元数据（`169.254.0.0/16`）与同节点 `wg0` 横向互访。
> 2. 无法利用公网 IP 发起无限制 UDP Flood / TCP SYN Flood 攻击他人（非白名单出站全部 `drop`，且单 Peer 受到 PPS 与 SYN 限速保护）。

---

## 3. Linux Relay 宿主机 `sysctl` 基线

`deploy/relay-init/sysctl.conf` 确保开启：
* `net.ipv4.ip_forward = 1`：开启内核转发。
* `net.ipv4.conf.all.rp_filter = 2` 与 `net.ipv4.conf.default.rp_filter = 2`：使用松散模式反向路径过滤，防止多网卡/隧道包被内核静默抛弃。
* `net.core.rmem_max = 26214400` / `net.core.wmem_max = 26214400`：扩大 UDP 接收与发送缓存上限，减轻突发游戏数据包丢包。
* `net.core.netdev_max_backlog = 5000`：提高网卡入队列积压上限，吸收游戏小包突发流量。
