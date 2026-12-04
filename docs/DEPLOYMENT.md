# 从零安装与分角色使用指南（新手保姆版）

> **开源仓库**：[https://github.com/HUGHHUXIAOJUN/dst-wg-relay](https://github.com/HUGHHUXIAOJUN/dst-wg-relay)
> **预编译包下载（GitHub Releases）**：[https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest](https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest)

本教程专为**初次接触的新手**编写，按系统三层架构将安装流程彻底拆成三个独立场景——**你想干哪一块，就只看对应的那一节**：
- **如果你只想用别人的控制面和节点来本地开服** → 直接跳去 **[场景三：我只需要开服端](#场景三我只需要开服端layer-3host-client)**。
- **如果你有一台空闲公网 Linux 服务器，想贡献/自建一个中转节点接入现有面板** → 直接跳去 **[场景二：我只做中转节点](#场景二我只做中转节点layer-2relay-agent)**。
- **如果你想自己搭整套网站控制面板给朋友用** → 从 **[场景一：我只安装控制面板](#场景一我只安装控制面板layer-1control-server)** 开始。
- **只想进朋友房间玩的普通玩家** → **什么都不用下载和安装**，直接打开原版游戏在官方大厅搜房间名，或直连中转节点 `公网IP:端口` 即可。

---

## 一、先确认架构与下载包对应关系

### 1. 怎么看自己的服务器 / 电脑是什么架构？

* **Linux 服务器**：登录终端执行：
  ```bash
  uname -m
  ```
  * 输出 `x86_64` → 请选 **`linux-amd64`** 包（绝大多数腾讯云/阿里云/搬瓦工等 x86 VPS 都是这个）。
  * 输出 `aarch64` 或 `arm64` → 请选 **`linux-arm64`** 包（如 Oracle Cloud ARM、树莓派、国产 ARM 云主机）。
* **Windows 电脑**：绝大多数 64 位 Windows 10/11 均选择 **`windows-amd64`** 包。

### 2. GitHub Releases 构建产物与架构全表

本仓库**仅在打版本 Tag（如 `v1.0.0`）时触发完整构建并发布到 GitHub Releases**（日常代码提交只跑自动化测试，不会重复上传杂乱产物）。每个正式 Release 都按角色打包好了**直接可用**的完整压缩包：

| 压缩包文件名 | 对应角色 / 层级 | 适用系统与 CPU 架构 | 包内已包含内容（无需另外零散下载） |
| --- | --- | --- | --- |
| `dst-wg-relay-panel-linux-amd64.tar.gz` | **控制面板**（Layer 1） | Linux `x86_64` (`amd64`) | `control-server` + 已编译前端 `web/portal/dist/` + 示例 JSON + systemd 模板 |
| `dst-wg-relay-panel-linux-arm64.tar.gz` | **控制面板**（Layer 1） | Linux `ARM64` (`aarch64`) | 同上 |
| `dst-wg-relay-node-linux-amd64.tar.gz` | **中转节点**（Layer 2） | Linux `x86_64` (`amd64`) | `relay-agent` + 一体化安装脚本 `setup-relay.sh` + `sysctl.conf` + 示例配置 |
| `dst-wg-relay-node-linux-arm64.tar.gz` | **中转节点**（Layer 2） | Linux `ARM64` (`aarch64`) | 同上 |
| `dst-wg-relay-client-windows-amd64.zip` | **开服客户端**（Layer 3） | Windows 64位 (`amd64`) | `host-client.exe` + 官方 `WinDivert.dll` + `WinDivert64.sys` + 示例 `host-client.example.json` |
| `dst-wg-relay-client-linux-amd64.tar.gz` | **开服客户端**（Layer 3） | Linux `x86_64` (`amd64`) | `host-client` + `run-dst-in-netns.sh` + 示例 `host-client.example.json` |
| `dst-wg-relay-client-linux-arm64.tar.gz` | **开服客户端**（Layer 3） | Linux `ARM64` (`aarch64`) | 同上 |
| `SHA256SUMS.txt` | 校验文件 | 所有平台 | 上述所有压缩包的 SHA-256 校验值 |

> **仓库维护者如何触发自动构建新安装包与面板镜像？**
> 只需推送带 `v` 前缀的 Git Tag，GitHub Actions（[release.yml](../.github/workflows/release.yml)）就会自动跑完整测试、编译全架构压缩包并推送控制面板多架构 Docker 镜像（`linux/amd64` + `linux/arm64`）到 GitHub Container Registry（`ghcr.io/hughhuxiaojun/dst-wg-relay-panel`）：
> ```bash
> git tag v1.0.0
> git push origin v1.0.0
> ```
> *（首次推送 Tag 自动创建 GHCR Package 后，请在 GitHub 仓库右侧 **Packages -> Package settings** 确认一次可见性为 **Public**，即可免登录直接 `docker pull`；不需要注册 Docker Hub 账号。）*

---

## 场景一：我只安装控制面板（Layer 1：`control-server`）

**适用情况**：你想自己部署一台网站管理面板 + 调度中心，供自己或朋友挂载中转节点和开服。

* **机器要求**：1 核 1G 内存的 Linux 服务器即可（**控制面不转发任何游戏流量**，流量耗费极低）。
* **系统依赖**：几乎零系统依赖，不需要安装 WireGuard、nftables 或 Node.js（压缩包和容器镜像里都已经内置了编译好的 Web 前端页面）。
* *（如果打算用 **Docker Compose** 部署，放行第 1 步中的端口后，可直接跳转下方 **[第 3 步 -> 方式 C（Docker / Docker Compose 一键运行）](#第-3-步设置管理员密码并启动)**，无需下载 `.tar.gz`。）*

### 第 1 步：放行控制面端口（云厂商安全组 + 系统防火墙）
在云服务器控制台安全组入站规则里放行：
* **`8080/tcp`**：网页控制台 + API + gRPC 主动推送端口（如果前面配 Nginx/Caddy 反代 HTTPS，则放行 `80/tcp` 和 `443/tcp`）。
* *（可选）* 如果反向代理剥离了 HTTP/2 并启用了 `--grpc-listen :9090`，额外放行 `9090/tcp`。

### 第 2 步：下载面板完整包并解压

登录你的 Linux 服务器，按你的架构下载（以 `linux-amd64` 为例，ARM 机器把 `amd64` 换成 `arm64`）：

```bash
mkdir -p /opt/dst-wg-relay-panel && cd /opt/dst-wg-relay-panel

# 下载最新面板完整包（内置了 control-server 二进制与前端网页文件）
curl -fL -o panel.tar.gz \
  https://github.com/HUGHHUXIAOJUN/dst-wg-relay/releases/latest/download/dst-wg-relay-panel-linux-amd64.tar.gz

tar -xzf panel.tar.gz --strip-components=1
rm -f panel.tar.gz
```

解压后目录下应该能直接看到 `control-server`、`web/portal/dist/`、`control-server.example.json`。

### 第 3 步：设置管理员密码并启动

1. **创建配置文件**（也可以不用文件，直接用命令行参数）：
   ```bash
   cp control-server.example.json control-server.json
   ```
   编辑 `control-server.json`，**务必把 `"admin_token"` 改成你自己的复杂管理员密钥**：
   ```json
   {
     "listen": ":8080",
     "data": "./data/control.db",
     "web_dir": "./web/portal/dist",
     "admin_token": "换成你自己的强密码_至少12位",
     "reachability_probe": true
   }
   ```
   保护权限：
   ```bash
   chmod 600 control-server.json
   ```

2. **先测试启动**（放前台确认能正常打开网页）：
   ```bash
   ./control-server
   ```
   看到监听 `:8080` 日志后，用浏览器访问 `http://你的面板服务器IP:8080`：
   * 能看到 **DST-WG-Relay 控制台** 且右上角显示 **控制面在线** 即成功。
   * 点击右上角 **节点管理登录 / 注册** → 用户名填 `admin`，密码填你设置的 `admin_token` 即可登录管理员账号（右上角还支持 **白色主题 / 黑色主题** 切换）。

3. **后台常驻运行（三选一）**：
   * **方式 A（不用 systemd，放在 tmux/screen 里直接跑）**：
     ```bash
     tmux new -s dwr-panel
     cd /opt/dst-wg-relay-panel && ./control-server
     # 按 Ctrl+B 再按 D 放到后台
     ```
   * **方式 B（用 systemd 托管并开机自启）**：
     ```bash
     sudo tee /etc/systemd/system/dst-wg-relay-panel.service >/dev/null <<'EOF'
     [Unit]
     Description=dst-wg-relay Control Plane Server
     After=network-online.target
     Wants=network-online.target

     [Service]
     Type=simple
     WorkingDirectory=/opt/dst-wg-relay-panel
     ExecStart=/opt/dst-wg-relay-panel/control-server --config /opt/dst-wg-relay-panel/control-server.json
     Restart=always
     RestartSec=3

     [Install]
     WantedBy=multi-user.target
     EOF

     sudo systemctl daemon-reload
     sudo systemctl enable --now dst-wg-relay-panel
     ```
   * **方式 C（Docker / Docker Compose 一键运行控制面板）**：
     无需手动下载压缩包或写 systemd unit，可直接使用仓库提供的 [deploy/docker/docker-compose.yml](../deploy/docker/docker-compose.yml)（内置编译好的前端页面与 `control-server`，支持 `amd64` 与 `arm64`；环境变量模板见 [deploy/docker/.env.example](../deploy/docker/.env.example)）：
     ```bash
     mkdir -p /opt/dst-wg-relay-panel && cd /opt/dst-wg-relay-panel
     curl -fL -o docker-compose.yml \
       https://raw.githubusercontent.com/HUGHHUXIAOJUN/dst-wg-relay/main/deploy/docker/docker-compose.yml

     # 务必改成你自己的强密码后启动（数据库将持久化在 ./data/control.db）
     DWR_ADMIN_TOKEN="换成你的强密码_至少12位" docker compose up -d
     ```
     * 如果在控制面前面挂了 Nginx / Caddy 反代 HTTPS，可传入 `DWR_TRUST_PROXY=true`。
     * 默认镜像 `ghcr.io/hughhuxiaojun/dst-wg-relay-panel:latest` 需仓库发布过带 `publish-panel-image` 的版本 Tag 后才可直接拉取；若暂未推送对应版本 Tag 或想直接从源码本地构建，可在仓库根目录执行：
       ```bash
       docker compose -f deploy/docker/docker-compose.yml -f deploy/docker/docker-compose.build.yml up -d --build
       ```

*(可选提示：如果你在控制面前面挂了 Nginx/Caddy 反向代理 HTTPS，记得传 `--trust-proxy`（Docker 版可设 `DWR_TRUST_PROXY=true`）让限流按真实玩家 IP 统计，并让 Nginx 对 `/dwr.push.v1.RelayControlPush/` 使用 `grpc_pass` 或开启 `--grpc-listen :9090`。)*

---

## 场景二：我只做中转节点（Layer 2：`relay-agent`）

**适用情况**：你有一台公网 Linux 服务器（Ubuntu / Debian 推荐，国内外 VPS 均可），想把它接入到某个控制面板作为游戏联机中转节点。

* **不需要部署 `control-server`**，也不用手动分别下载 `sysctl.conf`、`relay-agent`、配置 WireGuard——仓库提供的一体化脚本 **`setup-relay.sh`** 会用一个命令自动搞定全部系统环境、内核转发、WireGuard 网卡与程序安装。

### 第 1 步：去控制面板拿凭证（EnrollToken）
1. 在浏览器打开你要接入的控制面板网址，点击右上角 **节点管理登录 / 注册**。
2. 注册一个新账号（或用管理员登录）后，顶部横幅会显示你的专属 **`EnrollToken`**（可点击 **复制 Token**）。

### 第 2 步：去云厂商安全组 / 防火墙放行入站端口
在你的中转服务器后台安全组（以及本机 `ufw` / `firewalld`）放行以下入站规则：
* **`51820/udp`**：WireGuard 隧道通信入口（必需）
* **`20000-21000/udp`**：默认对外分配的玩家游戏端口池（必需；如果后续开启了 `--allow-tcp` 穿透 Web/MC 等 TCP 服务，这里请选 **`UDP + TCP`**）
* **`18080/tcp`**：网页端“测节点延迟”使用的 HTTP `/ping` 端口（建议放行）

### 第 3 步：一键安装并启动节点（已整合，一个 `.sh` 跑完）

登录到中转节点的 Linux 终端（需有 `sudo` 或 `root` 权限），下面 **方式 A** 与 **方式 B** 任选其一即可：

#### 方式 A：一条命令在线自动安装 + 注册启动（最省事）

1. 下载并运行一体化脚本（会把依赖、`sysctl`、`wg0` 网卡、`relay-agent` 全部装完并自动启动）：
   ```bash
   curl -fsSL https://raw.githubusercontent.com/HUGHHUXIAOJUN/dst-wg-relay/main/deploy/relay-init/setup-relay.sh -o setup-relay.sh
   sudo bash setup-relay.sh \
     --control http://你的控制面板地址:8080 \
     --enroll-token 你的EnrollToken \
     --node-id node-01 \
     --name "我的中转节点01" \
     --public-ip 你的节点公网IP \
     --dns-proxy
   ```
   > **国内服务器提示**：
   > - 如果下载 GitHub 慢，可在命令里追加 `--mirror https://ghproxy.net/`（或使用你自己的 GitHub 下载加速前缀）。
   > - 如果服务器在国内，建议加上 `--upstream-dns 119.29.29.29:53` 加快玩家/大厅域名解析。
   > - 如果只想自己用、不给陌生人使用，务必保留 `--private` 参数（**私有节点**）。
   > - 如果不想安装成 `systemd` 后台服务（例如容器里或自己习惯放 `tmux`），追加 `--no-service` 就会直接前台运行，不创建任何 systemd 服务。

#### 方式 B：手动下载节点包（离线/本地一键运行）

如果中转机网络无法直接拉取 GitHub，先从 GitHub Releases 下载与你架构对应的单个节点压缩包（包内已经带齐 `relay-agent`、`setup-relay.sh`、`sysctl.conf`），上传到中转机后同样只需运行这**一个脚本**：

```bash
mkdir -p /tmp/dwr-node && cd /tmp/dwr-node
tar -xzf dst-wg-relay-node-linux-amd64.tar.gz --strip-components=1

sudo bash ./setup-relay.sh \
  --control http://你的控制面板地址:8080 \
  --enroll-token 你的EnrollToken \
  --node-id node-01 \
  --name "我的中转节点01" \
  --public-ip 你的节点公网IP \
  --dns-proxy
```
*(脚本检测到当前目录下已有 `relay-agent`，会自动跳过联网下载并直接安装。)*

### 第 4 步：检查节点是否真的在线可用
1. 本机查看节点运行状态：
   ```bash
   relay-agent status
   sudo wg show wg0
   ```
2. 回到控制面板网页刷新页面：
   * 看到节点状态为 **在线**（绿色），等待约十秒内看到 **端口可达** 绿色徽章，说明公网端口与安全组全部放通正常！
   * 如果提示 **安全组异常**，点开节点查看详情，里面会明确标出是 `TCP测速`、`UDP端口池` 还是 `TCP转发池` 没放行。

*(提示：如果你想先运行完环境初始化再自己慢慢配参数，也可以只跑不带参数的一句 `sudo bash setup-relay.sh`，它会自动装好系统组件、`wg0`、`relay-agent` 并直接把下一步启动命令打印在屏幕上供你复制。)*

---

## 场景三：我只需要开服端（Layer 3：`host-client`）

**适用情况**：你自己本地电脑 / 家用机器 / 内网小主机没有公网 IP，想借用已有控制面板和中转节点把游戏房间或本地服务暴露出去，让朋友零安装连入。

---

### A. Windows 电脑开服（最常见）

1. **下载完整开服端包**：
   到 Releases 下载 **`dst-wg-relay-client-windows-amd64.zip`** 并完整解压到一个固定英文目录（例如 `D:\dst-wg-relay\`）。
   > **非常重要**：
   > - **不要只下载单个 `.exe`！** 游戏进程分流模式需要 `host-client.exe` 与同目录下的 `WinDivert.dll`、`WinDivert64.sys` 放在一起才能工作。

2. **生成 `host-client.json` 配置文件（不用背命令）**：
   * 打开你要使用的控制面板网页 → 点击你要连接的节点行弹出详情 → 在 **「连接此节点的客户端配置」** 区域选择你要用的模式并填好路径/端口 → 点击 **`下载 host-client.json`**（如果连接私有节点，记得先登录获取自己的 Token 填到 `token` 里）。
   * 把下载到的 `host-client.json` **放到与 `host-client.exe` 同一个文件夹内**。
   * *(也可以把压缩包里自带的 `host-client.example.json` 改名为 `host-client.json` 手动编辑。)*

3. **按你的使用模式启动**：
   * **玩法 1：《饥荒联机版》本地开服（最常用）**
     1. 找到你的存档目录（通常在 `文档\Klei\DoNotStarveTogether\你的ID\Cluster_1`，或专用服目录里的 `Cluster_1`），填入 `host-client.json` 的 `"cluster_dir"`，`"game": "dst"`。
     2. **先右键 `host-client.exe` →「以管理员身份运行」**（加载 WinDivert 驱动需要管理员权限）。
     3. 看到黑框输出 `relay tunnel allocated` 和 `aligned DST shard port` 后，**不要关闭这个窗口**，去正常启动你的饥荒服务端（或游戏内建房）。退出 `host-client.exe`（按 `Ctrl+C` 或 `host-client stop`）时会自动帮你还原存档里的 `server.ini` 原始端口。
   * **玩法 2：其他联机游戏免改本地端口（如幻兽帕鲁 / 我的世界）**
     * 在网页端选 **其他/自定义游戏 (免改NAT)** 生成 `host-client.json`（如 `"game": "palworld"`, `"local_ports": [8211]`），如果是我的世界 TCP 服务注意勾选允许 TCP 的节点并设 `"proto": ["tcp"]`、`"process_names": ["java.exe"]`。
     * 同样 **以管理员身份运行 `host-client.exe`**，看到 `game port-rewrite NAT ready` 后再启动游戏开服。
   * **玩法 3：本地 Web / API / 远程桌面 / 任意端口暴露到公网（`--forward`）**
     * `host-client.json` 里配置 `"forwards": ["127.0.0.1:2888"]`（纯 UDP 服务写 `"udp:127.0.0.1:7777"`；穿透 TCP 需目标节点开启了 `--allow-tcp`）。
     * **此模式纯用户态，不需要 WinDivert 驱动，也不需要管理员权限**，直接双击 `host-client.exe` 就能把本地端口映射到节点公网端口！
   * **玩法 4：作为本地 SOCKS5 代理通过节点出口上网（`--socks5`）**
     * `host-client.json` 里配置 `"socks5": "127.0.0.1:10808"`（目标节点需已开启 `--allow-egress`）。
     * **同样免驱动、免管理员权限**，双击 `host-client.exe` 后，把浏览器的 SOCKS5 代理设为 `127.0.0.1:10808` 即可。

---

### B. Linux 机器开服

1. **下载开服端包**：
   根据 `uname -m` 下载 `dst-wg-relay-client-linux-amd64.tar.gz` 或 `dst-wg-relay-client-linux-arm64.tar.gz` 并解压。

2. **按你的模式运行**：
   * **玩法 3 / 4（`--forward` 端口映射 或 `--socks5` 出口）**：
     无需 root，无需 WireGuard 内核模块，放好 `host-client.json` 直接执行 `./host-client` 即可。
   * **玩法 1 / 2（游戏开服，走隔离命名空间）**：
     1. 确保开服 Linux 机装有基础网络工具（`sudo apt-get install -y wireguard-tools iproute2 nftables`）。
     2. **以 `sudo` 权限启动 `host-client`**（会自动创建 `dstns` 网络命名空间并建立 `wg-dst` 虚拟网卡，不会篡改你宿主机本身的 SSH 路由）：
        ```bash
        sudo ./host-client --control http://面板IP:8080 --node node-01 \
          --cluster-dir "/home/ubuntu/.klei/DoNotStarveTogether/Cluster_1"
        ```
     3. **最关键一步——游戏进程必须放进 `dstns` 里启动**（否则游戏流量还是走的本机默认网卡而不是隧道）：
        另开一个终端窗口，在游戏启动命令前面加上 `sudo ip netns exec dstns`：
        ```bash
        sudo ip netns exec dstns ./dontstarve_dedicated_server_nullrenderer_x64 -cluster Cluster_1 -shard Master
        sudo ip netns exec dstns ./dontstarve_dedicated_server_nullrenderer_x64 -cluster Cluster_1 -shard Caves
        ```

---

### C. 开好以后，进服的朋友怎么连接？

1. **进服玩家不需要安装任何软件。**
2. 观察 `host-client` 窗口打印的 `public_connect_addr`（或打开控制面板网页点开节点查看“活跃房间”），你会看到类似 **`1.2.3.4:20000`** 的公网地址：
   * **饥荒联机版**：因为大厅上报流量已走节点出口，朋友直接打开原版游戏，在**浏览游戏大厅**里搜你的房间名即可进服，也能下洞穴；或在游戏主界面按 `~` 键输入控制台指令直连：
     ```lua
     c_connect("1.2.3.4", 20000)
     ```
   * **幻兽帕鲁 / 我的世界 / 本地 Web 服务**：让朋友在游戏或浏览器里直接填 `1.2.3.4:20000` 连接即可。

---

## 四、新手常见踩坑排查清单

| 现象 | 常见原因 | 解决办法 |
| --- | --- | --- |
| Windows 双击 `host-client.exe` 黑框一闪而过 | 1. 同目录没有 `host-client.json`<br>2. 没用管理员权限打开导致 WinDivert 加载失败 | 不要直接双击看结果，在目录打开**管理员 PowerShell / CMD** 运行 `.\host-client.exe` 看具体红色报错信息；确认已放好 `host-client.json` 且同目录有 `WinDivert.dll` 和 `WinDivert64.sys`。 |
| 节点上线了，但面板显示 `安全组异常` 或 `不可达` | 云服务器安全组 / 本机 `ufw` 没放行端口 | 去云后台和本机防火墙确认入站放行：`51820/udp`、`20000-21000/udp`（若开 `--allow-tcp` 含 TCP）和 `18080/tcp`。 |
| `relay-agent` 启动成功但玩家死活连不上 | 公网网卡名不是默认的 `eth0`（常见 `ens3`、`enp0s3`、`ens5`） | 用 `ip route show default` 查看实际公网网卡名，通过 `--public-iface <网卡名>` 传入（用最新版 `setup-relay.sh` 会自动识别）。 |
| 控制面板打开网页一片空白或 404 | 只下载了单个 `control-server` 文件，没放前端静态目录 | 下载使用 Release 里打包好的 `dst-wg-relay-panel-linux-*.tar.gz`，或确保同级存在 `web/portal/dist/` 目录（或用 `--web-dir` 指定）。 |
| Linux 开服端显示隧道已通，但大厅看不到房间或连不上 | 启动游戏时忘了加 `ip netns exec dstns` | 游戏服务端必须通过 `sudo ip netns exec dstns <游戏启动命令>` 启动，才能走 `wg-dst` 出站。 |
| 开启 `--forward` 暴露 HTTP 服务报被节点拒绝 | 节点默认只放行游戏 UDP，未开启 TCP 转发 | 在节点 `relay-agent` 启动参数里加上 `--allow-tcp`（如只转 UDP 服务可写 `udp:127.0.0.1:7777`）。 |
