#!/usr/bin/env bash
set -euo pipefail

# Unified one-step Linux relay bootstrap & installer for dst-wg-relay.
# Handles OS dependencies, sysctl baseline, WireGuard interface (wg0), and relay-agent installation.
#
# Usage (backward-compatible positional init):
#   sudo ./setup-relay.sh [WG_PORT=51820] [WG_ADDR=10.66.0.1/16] [WG_IFACE=wg0]
#
# Usage (all-in-one setup + auto-install/start relay-agent):
#   sudo ./setup-relay.sh \
#     --control http://1.2.3.4:8080 \
#     --enroll-token <TOKEN> \
#     --node-id hk-01 \
#     --public-ip <PUBLIC_IP> \
#     --dns-proxy

REPO="HUGHHUXIAOJUN/dst-wg-relay"
WG_PORT="51820"
WG_ADDR="10.66.0.1/16"
WG_IFACE="wg0"
VERSION="${DWR_VERSION:-latest}"
GITHUB_MIRROR="${DWR_GITHUB_MIRROR:-}"
INSTALL_DIR="/opt/dst-wg-relay"
BIN_LINK="/usr/local/bin/relay-agent"
INIT_ONLY=0
SKIP_DOWNLOAD=0
UPGRADE=0
VERSION_EXPLICIT=0
NO_SERVICE=0

AGENT_ARGS=()
POSITIONALS=()

print_help() {
  cat <<'EOF'
dst-wg-relay Linux 中转节点一键初始化与安装脚本

用法 1（仅完成系统依赖 + sysctl + WireGuard 网卡 + 安装 relay-agent 程序）：
  sudo bash setup-relay.sh

用法 2（向后兼容多实例位置参数初始化）：
  sudo bash setup-relay.sh [WG_PORT=51820] [WG_ADDR=10.66.0.1/16] [WG_IFACE=wg0]

用法 3（一条命令完成初始化 + 安装 + 注册开机自启）：
  sudo bash setup-relay.sh \
    --control https://你的控制面板地址 \
    --enroll-token 你的EnrollToken \
    --node-id hk-01 \
    --public-ip 节点公网IP \
    --dns-proxy

脚本专属选项：
  --wg-port <port>       WireGuard 监听端口（默认 51820）
  --wg-addr <cidr>       WireGuard 网卡内网地址（默认 10.66.0.1/16）
  --wg-iface <name>      WireGuard 网卡名（默认 wg0）
  --version <ver>        指定下载 Release 版本 tag，如 v1.0.0（默认 latest）
  --mirror <prefix>      GitHub 下载加速前缀，例如 https://ghproxy.net/
  --install-dir <dir>    relay-agent 安装目录（默认 /opt/dst-wg-relay）
  --init-only            只做系统依赖/sysctl/wg0 初始化，不下载或安装 relay-agent
  --skip-download        不联网下载，只使用脚本同目录或本机已有的 relay-agent
  --upgrade              若 /opt/dst-wg-relay/relay-agent 已存在，强制重新下载覆盖
  --no-service           传入 --control 等参数时直接前台运行，不安装 systemd 服务
  -h, --help             显示帮助

其余所有参数（如 --control、--enroll-token、--node-id、--name、--public-ip、
--port-start、--port-end、--rate-mbps、--private、--allow-tcp、--allow-egress、
--dns-proxy、--upstream-dns、--monthly-limit-gb、--config、--instance 等）
都会自动透传给 relay-agent。
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help)
      print_help
      exit 0
      ;;
    --wg-port)
      WG_PORT="${2:?--wg-port requires a value}"
      shift 2
      ;;
    --wg-port=*)
      WG_PORT="${1#*=}"
      shift
      ;;
    --wg-addr)
      WG_ADDR="${2:?--wg-addr requires a value}"
      shift 2
      ;;
    --wg-addr=*)
      WG_ADDR="${1#*=}"
      shift
      ;;
    --wg-iface)
      WG_IFACE="${2:?--wg-iface requires a value}"
      shift 2
      ;;
    --wg-iface=*)
      WG_IFACE="${1#*=}"
      shift
      ;;
    --version)
      VERSION="${2:?--version requires a value}"
      VERSION_EXPLICIT=1
      shift 2
      ;;
    --version=*)
      VERSION="${1#*=}"
      VERSION_EXPLICIT=1
      shift
      ;;
    --mirror)
      GITHUB_MIRROR="${2:?--mirror requires a value}"
      shift 2
      ;;
    --mirror=*)
      GITHUB_MIRROR="${1#*=}"
      shift
      ;;
    --install-dir)
      INSTALL_DIR="${2:?--install-dir requires a value}"
      shift 2
      ;;
    --install-dir=*)
      INSTALL_DIR="${1#*=}"
      shift
      ;;
    --init-only)
      INIT_ONLY=1
      shift
      ;;
    --skip-download)
      SKIP_DOWNLOAD=1
      shift
      ;;
    --upgrade)
      UPGRADE=1
      shift
      ;;
    --no-service)
      NO_SERVICE=1
      shift
      ;;
    -*)
      AGENT_ARGS+=("$1")
      if [[ "$1" != *=* && $# -ge 2 && "$2" != -* ]]; then
        AGENT_ARGS+=("$2")
        shift 2
      else
        shift
      fi
      ;;
    *)
      POSITIONALS+=("$1")
      shift
      ;;
  esac
done

if [[ ${#POSITIONALS[@]} -ge 1 ]]; then WG_PORT="${POSITIONALS[0]}"; fi
if [[ ${#POSITIONALS[@]} -ge 2 ]]; then WG_ADDR="${POSITIONALS[1]}"; fi
if [[ ${#POSITIONALS[@]} -ge 3 ]]; then WG_IFACE="${POSITIONALS[2]}"; fi

if [[ ${EUID} -ne 0 ]]; then
  echo "请使用 root 权限执行（例如在命令前加 sudo）。" >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *)
      echo "不支持的 CPU 架构: $(uname -m)（目前支持 x86_64/amd64 与 aarch64/arm64）" >&2
      exit 1
      ;;
  esac
}

install_os_packages() {
  echo "[1/5] 检查并安装系统基础网络组件 (wireguard-tools / nftables / iproute2)..."
  if command -v apt-get >/dev/null 2>&1; then
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y wireguard-tools nftables iproute2 curl ca-certificates tar iputils-ping
    apt-get install -y wireguard >/dev/null 2>&1 || true
  elif command -v dnf >/dev/null 2>&1; then
    dnf install -y wireguard-tools nftables iproute curl ca-certificates tar iputils
  elif command -v yum >/dev/null 2>&1; then
    yum install -y wireguard-tools nftables iproute curl ca-certificates tar iputils
  elif command -v pacman >/dev/null 2>&1; then
    pacman -Sy --noconfirm wireguard-tools nftables iproute2 curl ca-certificates tar iputils
  else
    echo "未识别到 apt/dnf/yum/pacman；请手动安装 wg、wg-quick、nft、tc、ip、curl、tar、ping 后重试。" >&2
    for cmd in wg nft tc ip curl tar ping; do
      if ! command -v "$cmd" >/dev/null 2>&1; then
        echo "缺少必要命令: $cmd" >&2
        exit 1
      fi
    done
  fi
}

apply_sysctl() {
  echo "[2/5] 配置 Linux 内核转发与 UDP 优化参数..."
  mkdir -p /etc/sysctl.d
  if [[ -f "${SCRIPT_DIR}/sysctl.conf" ]]; then
    install -m 0644 "${SCRIPT_DIR}/sysctl.conf" /etc/sysctl.d/99-dst-wg-relay.conf
  else
    cat > /etc/sysctl.d/99-dst-wg-relay.conf <<'EOF'
# Kernel sysctl baseline for dst-wg-relay Linux relay servers.
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 2
net.ipv4.conf.default.rp_filter = 2

# Increase UDP socket buffers to absorb bursty game traffic across peers.
net.core.rmem_max = 26214400
net.core.wmem_max = 26214400
net.core.netdev_max_backlog = 5000
EOF
    chmod 0644 /etc/sysctl.d/99-dst-wg-relay.conf
  fi
  sysctl --system >/dev/null 2>&1 || sysctl -p /etc/sysctl.d/99-dst-wg-relay.conf >/dev/null
}

has_systemd() {
  [[ -d /run/systemd/system ]] && command -v systemctl >/dev/null 2>&1
}

setup_wireguard_iface() {
  echo "[3/5] 初始化并拉起 WireGuard 接口 ${WG_IFACE} (${WG_ADDR}, UDP/${WG_PORT})..."
  mkdir -p /etc/wireguard
  chmod 700 /etc/wireguard

  if [[ ! -f "/etc/wireguard/${WG_IFACE}.key" ]]; then
    wg genkey | tee "/etc/wireguard/${WG_IFACE}.key" | wg pubkey > "/etc/wireguard/${WG_IFACE}.pub"
    chmod 600 "/etc/wireguard/${WG_IFACE}.key"
  elif [[ ! -f "/etc/wireguard/${WG_IFACE}.pub" ]]; then
    wg pubkey < "/etc/wireguard/${WG_IFACE}.key" > "/etc/wireguard/${WG_IFACE}.pub"
  fi

  PRIV_KEY="$(cat "/etc/wireguard/${WG_IFACE}.key")"
  PUB_KEY="$(cat "/etc/wireguard/${WG_IFACE}.pub")"

  cat > "/etc/wireguard/${WG_IFACE}.conf" <<EOF
[Interface]
PrivateKey = ${PRIV_KEY}
Address = ${WG_ADDR}
ListenPort = ${WG_PORT}
Table = off
EOF
  chmod 600 "/etc/wireguard/${WG_IFACE}.conf"

  if has_systemd; then
    systemctl enable "wg-quick@${WG_IFACE}" >/dev/null 2>&1 || true
    systemctl restart "wg-quick@${WG_IFACE}"
  else
    if command -v wg-quick >/dev/null 2>&1; then
      wg-quick down "${WG_IFACE}" >/dev/null 2>&1 || true
      wg-quick up "/etc/wireguard/${WG_IFACE}.conf"
    else
      ip link del "${WG_IFACE}" >/dev/null 2>&1 || true
      ip link add dev "${WG_IFACE}" type wireguard
      wg set "${WG_IFACE}" listen-port "${WG_PORT}" private-key "/etc/wireguard/${WG_IFACE}.key"
      ip addr replace "${WG_ADDR}" dev "${WG_IFACE}"
      ip link set up dev "${WG_IFACE}"
    fi
  fi
}

install_relay_agent() {
  local arch="$1"
  echo "[4/5] 安装 relay-agent 到 ${INSTALL_DIR}..."
  mkdir -p "${INSTALL_DIR}"

  local local_bin=""
  if [[ -x "${SCRIPT_DIR}/relay-agent" ]]; then
    local_bin="${SCRIPT_DIR}/relay-agent"
  elif [[ -x "${SCRIPT_DIR}/relay-agent-linux-${arch}" ]]; then
    local_bin="${SCRIPT_DIR}/relay-agent-linux-${arch}"
  fi

  if [[ -n "${local_bin}" ]]; then
    install -m 0755 "${local_bin}" "${INSTALL_DIR}/relay-agent"
    if [[ -f "${SCRIPT_DIR}/relay-agent.example.json" && ! -f "${INSTALL_DIR}/relay-agent.example.json" ]]; then
      install -m 0644 "${SCRIPT_DIR}/relay-agent.example.json" "${INSTALL_DIR}/relay-agent.example.json"
    fi
    ln -sf "${INSTALL_DIR}/relay-agent" "${BIN_LINK}"
    echo "    已从本地压缩包安装: ${local_bin} -> ${INSTALL_DIR}/relay-agent"
    return 0
  fi

  if [[ -x "${INSTALL_DIR}/relay-agent" && "${UPGRADE}" -eq 0 && "${VERSION_EXPLICIT}" -eq 0 ]]; then
    ln -sf "${INSTALL_DIR}/relay-agent" "${BIN_LINK}"
    echo "    检测到已存在 ${INSTALL_DIR}/relay-agent，直接复用（如需更新请传 --upgrade）"
    return 0
  fi

  if [[ "${SKIP_DOWNLOAD}" -eq 1 ]]; then
    echo "错误: 未在本地找到 relay-agent，且指定了 --skip-download。" >&2
    exit 1
  fi

  local asset="dst-wg-relay-node-linux-${arch}.tar.gz"
  local raw_url
  if [[ "${VERSION}" == "latest" ]]; then
    raw_url="https://github.com/${REPO}/releases/latest/download/${asset}"
  else
    raw_url="https://github.com/${REPO}/releases/download/${VERSION}/${asset}"
  fi
  local url="${GITHUB_MIRROR}${raw_url}"

  local tmpdir
  tmpdir="$(mktemp -d)"

  echo "    正在下载 ${url} ..."
  if ! curl -fL --retry 3 --connect-timeout 10 -o "${tmpdir}/${asset}" "${url}"; then
    rm -rf "${tmpdir}"
    echo "" >&2
    echo "下载失败: ${url}" >&2
    echo "排查建议：" >&2
    echo "  1. 确认仓库 Releases 已打 tag 发布对应包（${asset}）；" >&2
    echo "  2. 若国内服务器访问 GitHub 较慢，可加参数：--mirror https://ghproxy.net/ 或手动下载 Release 包解压后运行里面的 ./setup-relay.sh；" >&2
    echo "  3. 若本机已有旧二进制且只想重配 WireGuard，可传 --init-only 或 --skip-download。" >&2
    exit 1
  fi

  tar -xzf "${tmpdir}/${asset}" -C "${tmpdir}"
  local unpacked_bin
  unpacked_bin="$(find "${tmpdir}" -maxdepth 3 -type f -name 'relay-agent' | head -n 1 || true)"
  if [[ -z "${unpacked_bin}" ]]; then
    rm -rf "${tmpdir}"
    echo "压缩包内未找到 relay-agent 可执行文件。" >&2
    exit 1
  fi

  install -m 0755 "${unpacked_bin}" "${INSTALL_DIR}/relay-agent"
  local unpacked_example
  unpacked_example="$(find "${tmpdir}" -maxdepth 3 -type f -name 'relay-agent.example.json' | head -n 1 || true)"
  if [[ -n "${unpacked_example}" && ! -f "${INSTALL_DIR}/relay-agent.example.json" ]]; then
    install -m 0644 "${unpacked_example}" "${INSTALL_DIR}/relay-agent.example.json"
  fi
  rm -rf "${tmpdir}"
  ln -sf "${INSTALL_DIR}/relay-agent" "${BIN_LINK}"
  echo "    已安装 ${INSTALL_DIR}/relay-agent (并创建软链 ${BIN_LINK})"
}

args_has_flag() {
  local target="$1"
  shift
  for item in "$@"; do
    if [[ "$item" == "$target" || "$item" == "${target}="* ]]; then
      return 0
    fi
  done
  return 1
}

cidr_network() {
  local cidr="$1"
  local ip="${cidr%/*}"
  local prefix="${cidr#*/}"
  if [[ -z "$ip" || "$ip" == "$prefix" ]]; then
    echo ""
    return
  fi
  awk -v ip="$ip" -v p="$prefix" 'BEGIN {
    split(ip, a, ".");
    if (length(a) != 4 || p < 0 || p > 32) exit 1;
    val = ((a[1] * 256 + a[2]) * 256 + a[3]) * 256 + a[4];
    mask = (p == 0) ? 0 : (4294967296 - (2 ^ (32 - p)));
    net = int(val / (2 ^ (32 - p))) * (2 ^ (32 - p));
    o1 = int(net / 16777216) % 256;
    o2 = int(net / 65536) % 256;
    o3 = int(net / 256) % 256;
    o4 = net % 256;
    printf "%d.%d.%d.%d/%d\n", o1, o2, o3, o4, p;
  }'
}

detect_public_iface() {
  local ifc
  ifc="$(ip -4 route show default 2>/dev/null | awk '/default/ {print $5; exit}' || true)"
  if [[ -n "${ifc}" ]]; then
    echo "${ifc}"
  else
    echo "eth0"
  fi
}

extract_agent_flag() {
  local flag="$1"
  local fallback="${2:-}"
  local i=0
  while [[ $i -lt ${#AGENT_ARGS[@]} ]]; do
    local cur="${AGENT_ARGS[$i]}"
    if [[ "${cur}" == "${flag}" && $((i + 1)) -lt ${#AGENT_ARGS[@]} ]]; then
      echo "${AGENT_ARGS[$((i + 1))]}"
      return 0
    elif [[ "${cur}" == "${flag}="* ]]; then
      echo "${cur#*=}"
      return 0
    fi
    i=$((i + 1))
  done
  echo "${fallback}"
}

sanitize_instance_suffix() {
  local raw="$1"
  raw="$(printf '%s' "$raw" | tr -c 'a-zA-Z0-9_-' '-' | sed -E 's/^-+//; s/-+$//')"
  echo "$raw"
}

configure_host_firewall() {
  local pub_iface wg_if wg_p port_start port_end probe_listen probe_port allow_tcp inst_raw inst_san svc_name dropin_dir
  pub_iface="$(extract_agent_flag "--public-iface" "${DEFAULT_IFACE}")"
  if [[ -z "${pub_iface}" || "${pub_iface}" == "auto" ]]; then
    pub_iface="${DEFAULT_IFACE}"
  fi
  wg_if="${WG_IFACE}"
  wg_p="${WG_PORT}"
  port_start="$(extract_agent_flag "--port-start" "20000")"
  port_end="$(extract_agent_flag "--port-end" "21000")"
  probe_listen="$(extract_agent_flag "--probe-listen" ":18080")"
  probe_port="${probe_listen##*:}"
  allow_tcp=0
  if args_has_flag "--allow-tcp" "${AGENT_ARGS[@]}"; then
    allow_tcp=1
  fi
  inst_raw="$(extract_agent_flag "--instance" "${DWR_INSTANCE:-}")"
  inst_san="$(sanitize_instance_suffix "${inst_raw}")"
  svc_name="dst-wg-relay-agent"
  if [[ -n "${inst_san}" ]]; then
    svc_name="dst-wg-relay-agent-${inst_san}"
  fi

  # 1. Docker compatibility: allow wg <-> public interface in DOCKER-USER + systemd drop-in.
  if command -v iptables >/dev/null 2>&1 && iptables -nL DOCKER-USER >/dev/null 2>&1; then
    echo "    检测到 Docker DOCKER-USER 链，自动配置 ${wg_if} <-> ${pub_iface} 转发放行..."
    iptables -C DOCKER-USER -i "${wg_if}" -o "${pub_iface}" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i "${wg_if}" -o "${pub_iface}" -j ACCEPT || true
    iptables -C DOCKER-USER -i "${pub_iface}" -o "${wg_if}" -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i "${pub_iface}" -o "${wg_if}" -j ACCEPT || true
    if has_systemd; then
      dropin_dir="/etc/systemd/system/${svc_name}.service.d"
      mkdir -p "${dropin_dir}"
      cat > "${dropin_dir}/docker-forward.conf" <<EOF
[Unit]
After=docker.service

[Service]
ExecStartPre=/bin/sh -c 'iptables -C DOCKER-USER -i ${wg_if} -o ${pub_iface} -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i ${wg_if} -o ${pub_iface} -j ACCEPT || true'
ExecStartPre=/bin/sh -c 'iptables -C DOCKER-USER -i ${pub_iface} -o ${wg_if} -j ACCEPT 2>/dev/null || iptables -I DOCKER-USER 1 -i ${pub_iface} -o ${wg_if} -j ACCEPT || true'
EOF
    fi
  fi

  # 2. Adapt host inbound firewall (ufw / firewalld / restrictive iptables).
  if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -qi "^Status: active"; then
    echo "    检测到已启用 ufw，自动放行节点入站及转发规则..."
    ufw allow "${wg_p}/udp" >/dev/null 2>&1 || true
    ufw allow "${port_start}:${port_end}/udp" >/dev/null 2>&1 || true
    if [[ "${allow_tcp}" -eq 1 ]]; then
      ufw allow "${port_start}:${port_end}/tcp" >/dev/null 2>&1 || true
    fi
    if [[ "${probe_port}" =~ ^[0-9]+$ ]]; then
      ufw allow "${probe_port}/tcp" >/dev/null 2>&1 || true
    fi
    ufw route allow in on "${wg_if}" out on "${pub_iface}" >/dev/null 2>&1 || true
    ufw route allow in on "${pub_iface}" out on "${wg_if}" >/dev/null 2>&1 || true
  elif command -v firewall-cmd >/dev/null 2>&1 && firewall-cmd --state >/dev/null 2>&1; then
    echo "    检测到已启用 firewalld，自动放行节点端口..."
    firewall-cmd --permanent --add-port="${wg_p}/udp" >/dev/null 2>&1 || true
    firewall-cmd --permanent --add-port="${port_start}-${port_end}/udp" >/dev/null 2>&1 || true
    if [[ "${allow_tcp}" -eq 1 ]]; then
      firewall-cmd --permanent --add-port="${port_start}-${port_end}/tcp" >/dev/null 2>&1 || true
    fi
    if [[ "${probe_port}" =~ ^[0-9]+$ ]]; then
      firewall-cmd --permanent --add-port="${probe_port}/tcp" >/dev/null 2>&1 || true
    fi
    firewall-cmd --reload >/dev/null 2>&1 || true
  elif command -v iptables >/dev/null 2>&1; then
    local input_dump forward_dump
    input_dump="$(iptables -S INPUT 2>/dev/null || true)"
    if printf '%s\n' "${input_dump}" | grep -Eq '^-P INPUT DROP$|^-A INPUT .*-j (DROP|REJECT)$'; then
      echo "    检测到宿主机 iptables INPUT 含拦截规则，自动前置放行节点端口..."
      iptables -C INPUT -i "${pub_iface}" -p udp --dport "${wg_p}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i "${pub_iface}" -p udp --dport "${wg_p}" -j ACCEPT || true
      iptables -C INPUT -i "${pub_iface}" -p udp --dport "${port_start}:${port_end}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i "${pub_iface}" -p udp --dport "${port_start}:${port_end}" -j ACCEPT || true
      if [[ "${allow_tcp}" -eq 1 ]]; then
        iptables -C INPUT -i "${pub_iface}" -p tcp --dport "${port_start}:${port_end}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i "${pub_iface}" -p tcp --dport "${port_start}:${port_end}" -j ACCEPT || true
      fi
      if [[ "${probe_port}" =~ ^[0-9]+$ ]]; then
        iptables -C INPUT -i "${pub_iface}" -p tcp --dport "${probe_port}" -j ACCEPT 2>/dev/null || iptables -I INPUT 1 -i "${pub_iface}" -p tcp --dport "${probe_port}" -j ACCEPT || true
      fi
    fi
    forward_dump="$(iptables -S FORWARD 2>/dev/null || true)"
    if printf '%s\n' "${forward_dump}" | grep -q '^-P FORWARD DROP$' && ! printf '%s\n' "${forward_dump}" | grep -q 'DOCKER-USER'; then
      echo "    检测到宿主机 iptables FORWARD 为 DROP，自动前置放行 ${wg_if} <-> ${pub_iface}..."
      iptables -C FORWARD -i "${wg_if}" -o "${pub_iface}" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "${wg_if}" -o "${pub_iface}" -j ACCEPT || true
      iptables -C FORWARD -i "${pub_iface}" -o "${wg_if}" -j ACCEPT 2>/dev/null || iptables -I FORWARD 1 -i "${pub_iface}" -o "${wg_if}" -j ACCEPT || true
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then
      netfilter-persistent save >/dev/null 2>&1 || true
    fi
  fi
}

ARCH="$(detect_arch)"
install_os_packages
apply_sysctl
setup_wireguard_iface

if [[ "${INIT_ONLY}" -eq 0 ]]; then
  install_relay_agent "${ARCH}"
else
  echo "[4/5] 已跳过 relay-agent 安装 (--init-only)"
fi

DEFAULT_IFACE="$(detect_public_iface)"
TUNNEL_CIDR="$(cidr_network "${WG_ADDR}" || true)"
PUBLIC_IP_HINT="$(curl -4fsSL --max-time 3 https://api.ipify.org 2>/dev/null || true)"

echo "[5/5] 适配本机防火墙与转发状态..."
configure_host_firewall
echo ""
echo "========================================"
echo "Linux 中转节点基础初始化完成！"
echo "  CPU 架构      : linux/${ARCH}"
echo "  WG 网卡/端口  : ${WG_IFACE} (${WG_ADDR}, UDP/${WG_PORT})"
echo "  WG 公钥       : ${PUB_KEY}"
echo "  默认公网网卡  : ${DEFAULT_IFACE}"
if [[ -n "${PUBLIC_IP_HINT}" ]]; then
  echo "  探测公网 IP   : ${PUBLIC_IP_HINT}"
fi
echo "========================================"

if [[ "${INIT_ONLY}" -eq 0 && ${#AGENT_ARGS[@]} -gt 0 ]] && (args_has_flag "--control" "${AGENT_ARGS[@]}" || args_has_flag "--config" "${AGENT_ARGS[@]}" || args_has_flag "--public-ip" "${AGENT_ARGS[@]}"); then
  RUN_ARGS=("${AGENT_ARGS[@]}")
  if ! args_has_flag "--config" "${RUN_ARGS[@]}"; then
    if ! args_has_flag "--wg-iface" "${RUN_ARGS[@]}"; then
      RUN_ARGS+=(--wg-iface "${WG_IFACE}")
    fi
    if ! args_has_flag "--wg-port" "${RUN_ARGS[@]}"; then
      RUN_ARGS+=(--wg-port "${WG_PORT}")
    fi
    if ! args_has_flag "--public-iface" "${RUN_ARGS[@]}"; then
      RUN_ARGS+=(--public-iface "${DEFAULT_IFACE}")
    fi
    if [[ -n "${TUNNEL_CIDR}" ]] && ! args_has_flag "--tunnel-cidr" "${RUN_ARGS[@]}"; then
      RUN_ARGS+=(--tunnel-cidr "${TUNNEL_CIDR}")
    fi
  fi

  if [[ "${NO_SERVICE}" -eq 0 ]] && has_systemd; then
    echo "正在注册并启动 systemd 服务..."
    "${INSTALL_DIR}/relay-agent" service install "${RUN_ARGS[@]}"
    echo ""
    echo "常用管理命令："
    echo "  sudo relay-agent status"
    echo "  sudo relay-agent kick --all"
    echo "  sudo relay-agent service restart"
  else
    echo "正在前台直接运行 relay-agent run..."
    exec "${INSTALL_DIR}/relay-agent" run "${RUN_ARGS[@]}"
  fi
else
  echo ""
  echo "【下一步 1】请确保云服务器安全组（以及本机 ufw/firewalld）已放行入站端口："
  echo "  - ${WG_PORT}/udp           (WireGuard 隧道)"
  echo "  - 20000-21000/udp     (玩家公网端口池；如启用 --allow-tcp 请同时放行 TCP)"
  echo "  - 18080/tcp           (Web 控制台延迟测试 /ping)"
  echo ""
  echo "【下一步 2】请按需选择一种方式启动节点："
  if [[ "${INIT_ONLY}" -eq 0 ]]; then
    IP_SHOW="${PUBLIC_IP_HINT:-<节点公网IP>}"
    echo "  方式 A（安装 systemd 开机自启并在后台常驻，推荐）："
    echo "    sudo relay-agent service install --control <控制面URL> --enroll-token <你的EnrollToken> --node-id relay-01 --public-ip ${IP_SHOW} --public-iface ${DEFAULT_IFACE} --wg-iface ${WG_IFACE} --wg-port ${WG_PORT} --dns-proxy"
    echo ""
    echo "  方式 B（不用 systemd，直接在当前终端/tmux 前台启动）："
    echo "    sudo relay-agent run --control <控制面URL> --enroll-token <你的EnrollToken> --node-id relay-01 --public-ip ${IP_SHOW} --public-iface ${DEFAULT_IFACE} --wg-iface ${WG_IFACE} --wg-port ${WG_PORT} --dns-proxy"
  else
    echo "  当前使用了 --init-only；后续运行你自己的 relay-agent 时注意传 --public-iface ${DEFAULT_IFACE} --wg-iface ${WG_IFACE} --wg-port ${WG_PORT}"
  fi
fi
