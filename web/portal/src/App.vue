<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import {
  authLogin,
  authRegister,
  fetchGames,
  fetchMe,
  fetchNodes,
  fetchTunnels,
  probeRelayTCP,
  releaseNode,
  releaseTunnel,
  resetNodeTraffic,
  setStoredToken,
  type AuthUser,
  type GameProfile,
  type RelayNode,
  type TunnelLease,
} from './api'

const GITHUB_REPO_URL = 'https://github.com/HUGHHUXIAOJUN/dst-wg-relay'
const THEME_STORAGE_KEY = 'dwr_theme'

function detectInitialTheme(): 'dark' | 'light' {
  try {
    const attr = document.documentElement.getAttribute('data-theme')
    if (attr === 'light' || attr === 'dark') return attr
    const saved = window.localStorage.getItem(THEME_STORAGE_KEY)
    if (saved === 'light' || saved === 'dark') return saved
    if (window.matchMedia?.('(prefers-color-scheme: light)').matches) return 'light'
  } catch {
    // ignore storage errors
  }
  return 'dark'
}

const theme = ref<'dark' | 'light'>(detectInitialTheme())

function applyTheme(next: 'dark' | 'light') {
  theme.value = next
  document.documentElement.setAttribute('data-theme', next)
  try {
    window.localStorage.setItem(THEME_STORAGE_KEY, next)
  } catch {
    // ignore storage errors
  }
}

function toggleTheme() {
  applyTheme(theme.value === 'dark' ? 'light' : 'dark')
}

const currentUser = ref<AuthUser | null>(null)
const controlVersion = ref('')
const nodeScope = ref<'usable' | 'mine' | 'public'>('usable')
const nodes = ref<RelayNode[]>([])

const releaseTagURL = computed(() => {
  const ver = controlVersion.value.trim()
  if (ver && ver.toLowerCase() !== 'dev') {
    return `${GITHUB_REPO_URL}/releases/tag/${encodeURIComponent(ver)}`
  }
  return `${GITHUB_REPO_URL}/releases/latest`
})
const games = ref<GameProfile[]>([])
const tunnels = ref<TunnelLease[]>([])

/** 各中转节点的“当前用户浏览器 -> 中转节点”TCP参考延迟(ms)：undefined=测速中，null=不可达或未配置 */
const userToRelayMs = ref<Record<string, number | null | undefined>>({})
const loading = ref(false)
const probing = ref(false)
const backendOnline = ref(false)
const errorMsg = ref('')
const noticeMsg = ref('')

const REFRESH_COOLDOWN_SEC = 5
const PROBE_COOLDOWN_SEC = 15
const MAX_PROBE_CONCURRENCY = 4

const refreshCooldown = ref(0)
const probeCooldown = ref(0)
const knownOnlineNodeIds = ref<Record<string, true>>({})
let refreshCooldownTimer: number | undefined
let probeCooldownTimer: number | undefined

function startCooldown(kind: 'refresh' | 'probe', seconds: number) {
  const isRefresh = kind === 'refresh'
  const prevTimer = isRefresh ? refreshCooldownTimer : probeCooldownTimer
  if (prevTimer !== undefined) {
    window.clearInterval(prevTimer)
  }
  const target = isRefresh ? refreshCooldown : probeCooldown
  target.value = seconds
  const id = window.setInterval(() => {
    if (target.value <= 1) {
      target.value = 0
      window.clearInterval(id)
      if (isRefresh && refreshCooldownTimer === id) {
        refreshCooldownTimer = undefined
      } else if (!isRefresh && probeCooldownTimer === id) {
        probeCooldownTimer = undefined
      }
      return
    }
    target.value -= 1
  }, 1000)
  if (isRefresh) {
    refreshCooldownTimer = id
  } else {
    probeCooldownTimer = id
  }
}

// 登录 / 注册弹窗状态
const showAuthModal = ref(false)
const authMode = ref<'login' | 'register'>('login')
const authUsername = ref('')
const authPassword = ref('')
const authError = ref('')
const authBusy = ref(false)

// 节点详情弹窗 & 释放确认弹窗
const selectedNodeId = ref<string | null>(null)
const selectedNode = computed<RelayNode | null>(() => {
  if (!selectedNodeId.value) return null
  return nodes.value.find((n) => n.node_id === selectedNodeId.value) ?? null
})
const selectedNodeTunnels = computed<TunnelLease[]>(() => {
  if (!selectedNode.value) return []
  return tunnels.value.filter((t) => t.node_id === selectedNode.value!.node_id)
})

const confirmReleaseTarget = ref<RelayNode | null>(null)
const releasingNode = ref(false)
const resettingTraffic = ref(false)

// 启动命令生成器状态（折叠展示）
const showCmdBuilder = ref(false)
const cmdOutputTab = ref<'cli' | 'json'>('cli')
const cmdControlURL = ref(window.location.origin)
const cmdNodeID = ref('')
const cmdNodeName = ref('')
const cmdRegion = ref('auto')
const cmdPublicIP = ref('')
const cmdPortStart = ref(20000)
const cmdPortEnd = ref(21000)
const cmdMaxTunnels = ref(100)
const cmdRateMbps = ref(10)
const cmdIdleTimeout = ref('never')
const cmdTrafficMode = ref('auto')
const cmdMonthlyLimitGB = ref(0)
const cmdPrivate = ref(true)
const cmdAllowTCP = ref(false)
const cmdAllowEgress = ref(false)
const cmdCustomTemplates = ref(false)
const cmdCustomNote = ref('')

// 节点详情内的客户端启动命令 & JSON 预设生成器
const clientOutputTab = ref<'cli' | 'json'>('cli')
const clientMode = ref<'game_dst' | 'game_custom' | 'port_forward' | 'socks5_gateway'>('game_dst')
const clientDstClusterDir = ref('')
const clientGameId = ref('palworld')
const clientLocalPorts = ref('8211')
const clientPublicPorts = ref('')
const clientProto = ref('udp')
const clientProcessNames = ref('')
const clientForwardTarget = ref('127.0.0.1:2888')
const clientSocksAddr = ref('127.0.0.1:10808')
const clientSocksAuth = ref('')

function splitCommaTokens(raw: string): string[] {
  return raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
}

function parsePortConfigList(raw: string): Array<number | string> {
  return splitCommaTokens(raw).map((tok) => (/^\d+$/.test(tok) ? Number(tok) : tok))
}

const selectedNodeAvailableGames = computed<GameProfile[]>(() => {
  const merged = new Map<string, GameProfile>()
  for (const g of games.value) {
    merged.set(g.id, g)
  }
  if (selectedNode.value?.custom_games) {
    for (const cg of selectedNode.value.custom_games) {
      merged.set(cg.id, cg)
    }
  }
  return Array.from(merged.values())
})

const generatedClientCommand = computed(() => {
  const node = selectedNode.value
  if (!node) return ''
  const ctrl = window.location.origin
  const parts = [
    'host-client run',
    `--control ${quoteArg(ctrl)}`,
    `--node ${quoteArg(node.node_id)}`,
  ]
  if (node.is_private) {
    const tok = currentUser.value?.enroll_token || '<你的EnrollToken>'
    parts.push(`--token ${quoteArg(tok)}`)
  }
  switch (clientMode.value) {
    case 'game_dst':
      parts.push('--game dst')
      parts.push(`--cluster-dir ${quoteArg(clientDstClusterDir.value.trim() || '~/Documents/Klei/DoNotStarveTogether/Cluster_1')}`)
      break
    case 'game_custom': {
      parts.push(`--game ${quoteArg(clientGameId.value.trim() || 'palworld')}`)
      if (clientLocalPorts.value.trim()) {
        parts.push(`--local-ports ${quoteArg(clientLocalPorts.value.trim())}`)
      }
      if (clientPublicPorts.value.trim()) {
        parts.push(`--public-ports ${quoteArg(clientPublicPorts.value.trim())}`)
      }
      if (clientProto.value && clientProto.value !== 'udp') {
        parts.push(`--proto ${quoteArg(clientProto.value)}`)
      }
      if (clientProcessNames.value.trim()) {
        parts.push(`--process-names ${quoteArg(clientProcessNames.value.trim())}`)
      }
      break
    }
    case 'port_forward':
      parts.push(`--forward ${quoteArg(clientForwardTarget.value.trim() || '127.0.0.1:2888')}`)
      if (clientPublicPorts.value.trim()) {
        parts.push(`--public-ports ${quoteArg(clientPublicPorts.value.trim())}`)
      }
      break
    case 'socks5_gateway':
      parts.push(`--socks5 ${quoteArg(clientSocksAddr.value.trim() || '127.0.0.1:10808')}`)
      if (clientSocksAuth.value.trim()) {
        parts.push(`--socks5-auth ${quoteArg(clientSocksAuth.value.trim())}`)
      }
      break
  }
  return parts.join(' \\\n  ')
})

const generatedClientConfigJSON = computed(() => {
  const node = selectedNode.value
  if (!node) return ''
  const cfg: Record<string, unknown> = {
    control: window.location.origin,
    node: node.node_id,
  }
  if (node.is_private) {
    cfg.token = currentUser.value?.enroll_token || '<你的EnrollToken>'
  }
  switch (clientMode.value) {
    case 'game_dst':
      cfg.game = 'dst'
      cfg.cluster_dir = clientDstClusterDir.value.trim() || '~/Documents/Klei/DoNotStarveTogether/Cluster_1'
      break
    case 'game_custom': {
      cfg.game = clientGameId.value.trim() || 'palworld'
      const lp = parsePortConfigList(clientLocalPorts.value)
      if (lp.length > 0) cfg.local_ports = lp
      const pp = parsePortConfigList(clientPublicPorts.value)
      if (pp.length > 0) cfg.public_ports = pp
      if (clientProto.value && clientProto.value !== 'udp') {
        cfg.proto = [clientProto.value]
      }
      const pn = splitCommaTokens(clientProcessNames.value)
      if (pn.length > 0) cfg.process_names = pn
      break
    }
    case 'port_forward': {
      const fwds = splitCommaTokens(clientForwardTarget.value.trim() || '127.0.0.1:2888')
      cfg.forwards = fwds
      const pp = parsePortConfigList(clientPublicPorts.value)
      if (pp.length > 0) cfg.public_ports = pp
      break
    }
    case 'socks5_gateway':
      cfg.socks5 = clientSocksAddr.value.trim() || '127.0.0.1:10808'
      if (clientSocksAuth.value.trim()) {
        cfg.socks5_auth = clientSocksAuth.value.trim()
      }
      break
  }
  return JSON.stringify(cfg, null, 2)
})

const generatedRunCommand = computed(() => {
  const token = currentUser.value?.enroll_token || '<你的EnrollToken>'
  const ctrl = (cmdControlURL.value || '').trim() || '<控制面URL>'
  const nid = (cmdNodeID.value || '').trim() || '<唯一节点ID，如 node-01，多节点不可重复>'
  const name = (cmdNodeName.value || '').trim() || '<网页展示名称，如 广州BGP节点01>'
  const region = (cmdRegion.value || '').trim() || 'auto'
  const pubIP = (cmdPublicIP.value || '').trim() || '<中转机公网IP>'

  const parsedRate =
    typeof cmdRateMbps.value === 'number' && Number.isFinite(cmdRateMbps.value) && cmdRateMbps.value >= 0
      ? cmdRateMbps.value
      : 10

  const parts = [
    'relay-agent run',
    `--control ${quoteArg(ctrl)}`,
    `--enroll-token ${quoteArg(token)}`,
    `--node-id ${quoteArg(nid)}`,
    `--name ${quoteArg(name)}`,
    `--region ${quoteArg(region)}`,
    `--public-ip ${quoteArg(pubIP)}`,
    `--port-start ${cmdPortStart.value || 20000}`,
    `--port-end ${cmdPortEnd.value || 21000}`,
    `--max-tunnels ${cmdMaxTunnels.value || 100}`,
    `--rate-mbps ${parsedRate}`,
    `--idle-timeout ${quoteArg((cmdIdleTimeout.value || 'never').trim() || 'never')}`,
    `--traffic-mode ${quoteArg(cmdTrafficMode.value || 'auto')}`,
  ]
  if (Number(cmdMonthlyLimitGB.value) > 0) {
    parts.push(`--monthly-limit-gb ${Number(cmdMonthlyLimitGB.value)}`)
  }
  if (cmdPrivate.value) {
    parts.push('--private')
  }
  if (cmdAllowTCP.value) {
    parts.push('--allow-tcp')
  }
  if (cmdAllowEgress.value) {
    parts.push('--allow-egress')
  }
  if (cmdCustomTemplates.value) {
    parts.push('--custom-templates-file /etc/dst-wg-relay/custom-games.json')
    if (cmdCustomNote.value.trim()) {
      parts.push(`--custom-templates-note ${quoteArg(cmdCustomNote.value.trim())}`)
    }
  }
  parts.push('--dns-proxy')
  return parts.join(' \\\n  ')
})

const generatedRelayConfigJSON = computed(() => {
  const token = currentUser.value?.enroll_token || '<你的EnrollToken>'
  const ctrl = (cmdControlURL.value || '').trim() || '<控制面URL>'
  const nid = (cmdNodeID.value || '').trim() || 'node-01'
  const name = (cmdNodeName.value || '').trim() || '我的中继节点'
  const region = (cmdRegion.value || '').trim() || 'auto'
  const pubIP = (cmdPublicIP.value || '').trim() || '<中转机公网IP>'

  const parsedRate =
    typeof cmdRateMbps.value === 'number' && Number.isFinite(cmdRateMbps.value) && cmdRateMbps.value >= 0
      ? cmdRateMbps.value
      : 10

  const cfg: Record<string, unknown> = {
    control: ctrl,
    enroll_token: token,
    node_id: nid,
    name,
    region,
    public_ip: pubIP,
    port_start: cmdPortStart.value || 20000,
    port_end: cmdPortEnd.value || 21000,
    max_tunnels: cmdMaxTunnels.value || 100,
    rate_mbps: parsedRate,
    idle_timeout: (cmdIdleTimeout.value || 'never').trim() || 'never',
    traffic_mode: cmdTrafficMode.value || 'auto',
    private: cmdPrivate.value,
    allow_tcp: cmdAllowTCP.value,
    allow_egress: cmdAllowEgress.value,
    dns_proxy: true,
  }
  if (Number(cmdMonthlyLimitGB.value) > 0) {
    cfg.monthly_limit_gb = Number(cmdMonthlyLimitGB.value)
  }
  if (cmdCustomTemplates.value) {
    cfg.custom_templates_file = '/etc/dst-wg-relay/custom-games.json'
    if (cmdCustomNote.value.trim()) {
      cfg.custom_templates_note = cmdCustomNote.value.trim()
    }
  }
  return JSON.stringify(cfg, null, 2)
})

function quoteArg(v: string): string {
  if (/^[a-zA-Z0-9._:/-]+$/.test(v)) {
    return v
  }
  return `"${v.replace(/"/g, '\\"')}"`
}

async function copyText(text: string, label: string) {
  try {
    if (navigator.clipboard && window.isSecureContext) {
      await navigator.clipboard.writeText(text)
      noticeMsg.value = `已复制${label}`
      return
    }
  } catch {
    // fallback below for HTTP (non-HTTPS) portal hosts
  }
  try {
    const ta = document.createElement('textarea')
    ta.value = text
    ta.setAttribute('readonly', '')
    ta.style.position = 'fixed'
    ta.style.opacity = '0'
    document.body.appendChild(ta)
    ta.select()
    const ok = document.execCommand('copy')
    document.body.removeChild(ta)
    noticeMsg.value = ok ? `已复制${label}` : `请手动全选复制${label}`
  } catch {
    noticeMsg.value = `请手动全选复制${label}`
  }
}

function downloadTextFile(filename: string, content: string, hint = '') {
  const blob = new Blob([content + '\n'], { type: 'application/json;charset=utf-8' })
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = filename
  document.body.appendChild(a)
  a.click()
  document.body.removeChild(a)
  URL.revokeObjectURL(url)
  noticeMsg.value = `已下载 ${filename}${hint ? `（${hint}）` : ''}`
}

const manageableNodeIds = computed(() => {
  const set = new Set<string>()
  for (const n of nodes.value) {
    if (n.can_manage) {
      set.add(n.node_id)
    }
  }
  return set
})

function canKickTunnel(t: TunnelLease): boolean {
  if (!currentUser.value) return false
  if (currentUser.value.role === 'admin') return true
  return manageableNodeIds.value.has(t.node_id)
}

async function probeAllNodes(onlyUnmeasured = false) {
  if (probing.value) {
    return
  }
  for (const node of nodes.value) {
    if (!node.online || !node.probe_url) {
      userToRelayMs.value[node.node_id] = null
    }
  }
  const targets = nodes.value.filter(
    (node) =>
      node.online &&
      Boolean(node.probe_url) &&
      (!onlyUnmeasured || userToRelayMs.value[node.node_id] === undefined),
  )
  if (targets.length === 0) {
    return
  }

  probing.value = true
  try {
    let cursor = 0
    const workerCount = Math.min(MAX_PROBE_CONCURRENCY, targets.length)
    const workers = Array.from({ length: workerCount }, async () => {
      while (cursor < targets.length) {
        const node = targets[cursor++]
        const probeURL = node.probe_url
        if (!probeURL) {
          userToRelayMs.value[node.node_id] = null
          continue
        }
        userToRelayMs.value[node.node_id] = undefined
        userToRelayMs.value[node.node_id] = await probeRelayTCP(probeURL)
      }
    })
    await Promise.all(workers)
  } finally {
    probing.value = false
  }
}

async function manualProbeAll() {
  if (probing.value || loading.value || !backendOnline.value || probeCooldown.value > 0) {
    return
  }
  try {
    await probeAllNodes(false)
  } finally {
    if (backendOnline.value) {
      startCooldown('probe', PROBE_COOLDOWN_SEC)
    }
  }
}

async function refreshAll() {
  loading.value = true
  errorMsg.value = ''
  try {
    const me = await fetchMe()
    currentUser.value = me
    const scope = me ? nodeScope.value : 'public'
    const [nodeResult, gameList, tunnelList] = await Promise.all([
      fetchNodes(scope),
      games.value.length === 0 ? fetchGames() : Promise.resolve(games.value),
      fetchTunnels(),
    ])
    const nodeList = nodeResult.nodes
    controlVersion.value = nodeResult.controlVersion
    const activeIds = new Set(nodeList.map((n) => n.node_id))
    for (const id of Object.keys(userToRelayMs.value)) {
      if (!activeIds.has(id)) {
        delete userToRelayMs.value[id]
      }
    }
    const nextOnline: Record<string, true> = {}
    for (const node of nodeList) {
      if (node.online) {
        nextOnline[node.node_id] = true
        if (!knownOnlineNodeIds.value[node.node_id] && userToRelayMs.value[node.node_id] === null) {
          userToRelayMs.value[node.node_id] = undefined
        }
      }
    }
    knownOnlineNodeIds.value = nextOnline
    nodes.value = nodeList
    games.value = gameList
    tunnels.value = tunnelList
    if (selectedNodeId.value && !activeIds.has(selectedNodeId.value)) {
      selectedNodeId.value = null
    }
    backendOnline.value = true
    void probeAllNodes(true)
  } catch (err) {
    backendOnline.value = false
    errorMsg.value = err instanceof Error ? err.message : String(err)
  } finally {
    loading.value = false
  }
}

async function manualRefresh() {
  if (loading.value || refreshCooldown.value > 0) {
    return
  }
  try {
    await refreshAll()
  } finally {
    startCooldown('refresh', backendOnline.value ? REFRESH_COOLDOWN_SEC : 2)
  }
}

async function switchScope(scope: 'usable' | 'mine' | 'public') {
  nodeScope.value = scope
  await refreshAll()
}

async function submitAuth() {
  authBusy.value = true
  authError.value = ''
  try {
    const resp =
      authMode.value === 'register'
        ? await authRegister(authUsername.value, authPassword.value)
        : await authLogin(authUsername.value, authPassword.value)
    setStoredToken(resp.token)
    currentUser.value = resp.user
    showAuthModal.value = false
    authPassword.value = ''
    noticeMsg.value = `已登录为 ${resp.user.username}`
    await refreshAll()
  } catch (err) {
    authError.value = err instanceof Error ? err.message : String(err)
  } finally {
    authBusy.value = false
  }
}

async function logout() {
  setStoredToken('')
  currentUser.value = null
  nodeScope.value = 'public'
  noticeMsg.value = ''
  await refreshAll()
}

async function confirmReleaseNode() {
  const target = confirmReleaseTarget.value
  if (!target) return
  releasingNode.value = true
  try {
    const res = await releaseNode(target.node_id)
    if (selectedNodeId.value === target.node_id) {
      selectedNodeId.value = null
    }
    confirmReleaseTarget.value = null
    noticeMsg.value = `已释放节点 ${res.deleted_node}，并踢掉其名下 ${res.kicked_tunnels} 个房间；运行中的中转进程将自动停止转发并关闭开机自启。`
    await refreshAll()
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err)
    confirmReleaseTarget.value = null
  } finally {
    releasingNode.value = false
  }
}

async function handleResetTraffic(node: RelayNode) {
  if (resettingTraffic.value) return
  if (!node.online) {
    const ok = window.confirm(
      `节点 ${node.name}（${node.node_id}）当前处于离线/无法连接状态，无法下发重置指令。确认直接清理该离线节点及其残留房间吗？`,
    )
    if (!ok) return
  }
  resettingTraffic.value = true
  try {
    const res = await resetNodeTraffic(node.node_id)
    noticeMsg.value = res.message
    if (res.action === 'cleaned_offline_node' && selectedNodeId.value === node.node_id) {
      selectedNodeId.value = null
    }
    await refreshAll()
    if (res.action === 'reset_scheduled') {
      window.setTimeout(() => {
        void refreshAll()
      }, 5500)
    }
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err)
  } finally {
    resettingTraffic.value = false
  }
}

async function handleReleaseTunnel(id: string) {
  try {
    await releaseTunnel(id)
    noticeMsg.value = `已释放房间 ${id}`
    await refreshAll()
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err)
  }
}

function formatUserToRelay(nodeId: string): string {
  const val = userToRelayMs.value[nodeId]
  if (val === undefined) return '测速中...'
  if (val === null) return '未配置或不可达'
  return `${val} ms`
}

function estimatedTotalMs(t: TunnelLease): number | null {
  const userHop = userToRelayMs.value[t.node_id]
  const hostHop = t.relay_to_host_ms
  if (typeof userHop !== 'number' || typeof hostHop !== 'number') {
    return null
  }
  return userHop + hostHop
}

function nodeStatusBadge(node: RelayNode): { label: string; cls: string } {
  if (!node.online || node.status === 'offline') {
    return { label: '离线', cls: 'badge-off' }
  }
  if (node.traffic_reset_pending) {
    return { label: '流量重置中', cls: 'badge-warn' }
  }
  if (node.traffic_exceeded || node.status === 'traffic_exceeded') {
    return { label: '流量超限暂停', cls: 'badge-warn' }
  }
  return { label: '在线', cls: 'badge-ok' }
}

function canonicalVersion(v?: string): string {
  return (v || '').trim().replace(/^v/i, '').toLowerCase()
}

function isSameReleaseVersion(a?: string, b?: string): boolean {
  const na = canonicalVersion(a)
  const nb = canonicalVersion(b)
  return Boolean(na && nb && na === nb)
}

function nodeVersionBadge(node: RelayNode): { label: string; cls: string; title: string; mismatch: boolean } {
  const agentVer = (node.agent_version || '').trim()
  const ctrlVer = controlVersion.value.trim()
  if (!agentVer) {
    const suspectLegacy = Boolean(ctrlVer && ctrlVer.toLowerCase() !== 'dev')
    return {
      label: '未上报版本',
      cls: suspectLegacy ? 'badge-warn' : 'badge-public',
      title: suspectLegacy
        ? `该节点未上报版本号（可能是旧版 relay-agent），建议同步升级到 ${ctrlVer}`
        : '该节点未上报版本号',
      mismatch: suspectLegacy,
    }
  }
  if (!ctrlVer || isSameReleaseVersion(agentVer, ctrlVer)) {
    return {
      label: ctrlVer ? `${agentVer} (与面板一致)` : agentVer,
      cls: 'badge-ok',
      title: ctrlVer ? `节点版本 ${agentVer} 与当前控制面 ${ctrlVer} 一致` : `节点版本 ${agentVer}`,
      mismatch: false,
    }
  }
  return {
    label: `${agentVer} (面板 ${ctrlVer})`,
    cls: 'badge-warn',
    title: `节点当前运行 ${agentVer}，与控制面 ${ctrlVer} 不一致，建议节点端同步升级`,
    mismatch: true,
  }
}

function nodeReachabilityBadge(node: RelayNode): { label: string; cls: string; title: string } | null {
  if (!node.online || node.status === 'offline') {
    return null
  }
  const r = node.reachability
  const browserBlocked = Boolean(node.probe_url) && userToRelayMs.value[node.node_id] === null
  if (r?.status === 'warning') {
    const hasHostWarn = Boolean(r.host_warnings && r.host_warnings.length > 0)
    const hasExtWarn =
      r.tcp_probe_ok === false ||
      r.udp_port_ok === false ||
      r.tcp_port_ok === false ||
      r.wg_handshake_ok === false
    let label = '安全组异常'
    if (hasHostWarn && !hasExtWarn) {
      label = '本机防火墙异常'
    } else if (hasHostWarn && hasExtWarn) {
      label = '安全组/本机异常'
    }
    return {
      label,
      cls: 'badge-warn',
      title: r.summary || '部分端口外部不可达，请检查云服务器安全组与本机防火墙',
    }
  }
  if (browserBlocked && r?.tcp_probe_ok !== true) {
    return {
      label: '测速端口不通',
      cls: 'badge-warn',
      title: r?.summary || '当前浏览器无法连通测速端口，请检查 18080/tcp 或 HTTPS 反代',
    }
  }
  if (r?.status === 'ok') {
    return {
      label: '端口可达',
      cls: 'badge-ok',
      title: r.summary || '端口放行正常',
    }
  }
  return {
    label: '待检测',
    cls: 'badge-public',
    title: r?.summary || '等待外部安全组端口检测',
  }
}

function formatPortCheckState(ok: boolean | undefined, pendingText: string): { label: string; cls: string } {
  if (ok === true) {
    return { label: '已放行', cls: 'badge-ok' }
  }
  if (ok === false) {
    return { label: '不可达', cls: 'badge-off' }
  }
  return { label: pendingText, cls: 'badge-public' }
}

function formatBytes(bytes?: number): string {
  const b = bytes ?? 0
  if (b < 1024) return `${b} B`
  const kb = b / 1024
  if (kb < 1024) return `${kb.toFixed(1)} KiB`
  const mb = kb / 1024
  if (mb < 1024) return `${mb.toFixed(1)} MiB`
  const gb = mb / 1024
  if (gb < 1024) return `${gb.toFixed(2)} GiB`
  return `${(gb / 1024).toFixed(2)} TiB`
}

function formatRate(bps?: number): string {
  const val = bps ?? 0
  if (val < 1024) return `${val} B/s`
  const kb = val / 1024
  if (kb < 1024) return `${kb.toFixed(1)} KiB/s`
  return `${(kb / 1024).toFixed(2)} MiB/s`
}

function formatIdleTimeout(sec?: number): string {
  if (!sec || sec <= 0) {
    return '永远不断开（支持 24h 挂机）'
  }
  if (sec < 60) return `${sec} 秒`
  if (sec % 3600 === 0) return `${sec / 3600} 小时`
  if (sec % 60 === 0) return `${sec / 60} 分钟`
  return `${(sec / 60).toFixed(1)} 分钟`
}

function nodeMonthUsedBytes(node: RelayNode): number {
  const st = node.traffic_stats
  if (!st) return 0
  return (st.month_rx_bytes ?? 0) + (st.month_tx_bytes ?? 0)
}

function nodeDayUsedBytes(node: RelayNode): number {
  const st = node.traffic_stats
  if (!st) return 0
  return (st.day_rx_bytes ?? 0) + (st.day_tx_bytes ?? 0)
}

function nodeTrafficLimitBytes(node: RelayNode): number {
  return node.traffic_stats?.limit_bytes || node.monthly_traffic_limit_bytes || 0
}

function nodeTrafficPercent(node: RelayNode): number {
  const limit = nodeTrafficLimitBytes(node)
  if (limit <= 0) return 0
  return Math.min(100, Math.round((nodeMonthUsedBytes(node) / limit) * 1000) / 10)
}

onMounted(() => {
  applyTheme(theme.value)
  void refreshAll()
})
</script>

<template>
  <main class="container">
    <header class="header">
      <div>
        <h1 class="title">DST-WG-Relay 公益游戏联机控制台</h1>
        <p class="subtitle">
          无公网 IP 开服穿透 · 进服玩家零安装走官方大厅直连 · 点击任意节点查看详细信息与旗下房间
        </p>
      </div>
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span :class="['badge', backendOnline ? 'badge-ok' : 'badge-off']">
          {{ backendOnline ? '控制面在线' : '未连接控制面 (本地预览)' }}
        </span>
        <a
          v-if="backendOnline && controlVersion"
          :href="releaseTagURL"
          target="_blank"
          rel="noopener noreferrer"
          class="badge badge-public mono"
          style="text-decoration: none"
          :title="`当前控制面板版本：${controlVersion}；建议节点端与客户端下载同版本安装包`"
        >
          版本 {{ controlVersion }}
        </a>
        <a
          class="btn"
          :href="GITHUB_REPO_URL"
          target="_blank"
          rel="noopener noreferrer"
          title="查看 GitHub 开源仓库、下载安装包与使用说明"
        >
          <svg viewBox="0 0 16 16" width="15" height="15" fill="currentColor" aria-hidden="true">
            <path
              d="M8 0C3.58 0 0 3.58 0 8c0 3.54 2.29 6.53 5.47 7.59.4.07.55-.17.55-.38 0-.19-.01-.82-.01-1.49-2.01.37-2.53-.49-2.69-.94-.09-.23-.48-.94-.82-1.13-.28-.15-.68-.52-.01-.53.63-.01 1.08.58 1.23.82.72 1.21 1.87.87 2.33.66.07-.52.28-.87.51-1.07-1.78-.2-3.64-.89-3.64-3.95 0-.87.31-1.59.82-2.15-.08-.2-.36-1.02.08-2.12 0 0 .67-.21 2.2.82.64-.18 1.32-.27 2-.27s1.36.09 2 .27c1.53-1.04 2.2-.82 2.2-.82.44 1.1.16 1.92.08 2.12.51.56.82 1.27.82 2.15 0 3.07-1.87 3.75-3.65 3.95.29.25.54.73.54 1.48 0 1.07-.01 1.93-.01 2.2 0 .21.15.46.55.38A8.01 8.01 0 0 0 16 8c0-4.42-3.58-8-8-8"
            />
          </svg>
          GitHub 仓库
        </a>
        <button
          class="btn"
          :title="theme === 'dark' ? '切换到白色（浅色）主题' : '切换到黑色（深色）主题'"
          @click="toggleTheme"
        >
          {{ theme === 'dark' ? '☀ 白色主题' : '🌙 黑色主题' }}
        </button>
        <button
          class="btn"
          :disabled="probing || loading || !backendOnline || probeCooldown > 0"
          @click="manualProbeAll"
        >
          {{ probing ? '测速中...' : probeCooldown > 0 ? `重测节点延迟 (${probeCooldown}s)` : '重测节点延迟' }}
        </button>
        <button class="btn" :disabled="loading || refreshCooldown > 0" @click="manualRefresh">
          {{ loading ? '刷新中...' : refreshCooldown > 0 ? `刷新状态 (${refreshCooldown}s)` : '刷新状态' }}
        </button>
        <template v-if="currentUser">
          <span class="badge badge-private">
            {{ currentUser.username }} ({{ currentUser.role === 'admin' ? '管理员' : '注册用户' }})
          </span>
          <button class="btn" @click="logout">退出登录</button>
        </template>
        <button v-else class="btn btn-primary" @click="showAuthModal = true">
          节点管理登录 / 注册
        </button>
      </div>
    </header>

    <div v-if="!backendOnline" class="alert">
      当前未能连接 Control Plane（{{ errorMsg || '接口无响应' }}）。请先启动后端控制面与节点进行联调：
      <pre class="code-block">go run ./cmd/control-server --listen :8080 --admin-token dev-admin-secret
go run ./cmd/relay-agent run --control http://127.0.0.1:8080 --enroll-token dev-admin-secret --dry-run</pre>
    </div>

    <div v-if="noticeMsg" class="info-banner">
      {{ noticeMsg }}
    </div>

    <!-- 已登录用户展示个人 EnrollToken 与可折叠启动参数生成器 -->
    <section v-if="currentUser" class="info-banner">
      <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px">
        <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
          <strong>节点接入凭证（EnrollToken）：</strong>
          <span class="mono">{{ currentUser.enroll_token }}</span>
          <button
            v-if="currentUser.enroll_token"
            class="btn"
            style="padding: 3px 8px; font-size: 12px"
            @click="copyText(currentUser.enroll_token, '节点凭证 EnrollToken')"
          >
            复制 Token
          </button>
        </div>
        <div style="display: flex; flex-wrap: wrap; gap: 8px">
          <button v-if="cmdOutputTab === 'cli'" class="btn" @click="copyText(generatedRunCommand, '节点启动命令')">复制节点命令</button>
          <template v-else>
            <button class="btn" @click="copyText(generatedRelayConfigJSON, 'relay-agent.json 配置')">复制节点 JSON</button>
            <button class="btn btn-primary" @click="downloadTextFile('relay-agent.json', generatedRelayConfigJSON, '放到 /etc/dst-wg-relay/ 且 chmod 600')">
              下载 relay-agent.json
            </button>
          </template>
          <button class="btn" @click="showCmdBuilder = !showCmdBuilder">
            {{ showCmdBuilder ? '收起接入命令与参数设置' : '展开接入命令与参数设置' }}
          </button>
        </div>
      </div>

      <div style="margin-top: 8px; font-size: 12px; line-height: 1.6">
        <strong>安全组 / 防火墙放行提示：</strong>
        接入前请在云服务器安全组及系统防火墙（ufw/firewalld）放行入站端口：
        <span class="mono">51820/udp</span>（WireGuard 隧道）、
        <span class="mono">{{ cmdPortStart || 20000 }}-{{ cmdPortEnd || 21000 }}/{{ cmdAllowTCP ? 'udp+tcp' : 'udp' }}</span>（{{ cmdAllowTCP ? '游戏与TCP/Web公网端口池' : '游戏公网端口池' }}）、
        <span class="mono">18080/tcp</span>（或反向代理 <span class="mono">443/tcp</span>，用于延迟探测）；并保持默认出站放行。
        <span v-if="controlVersion">
          · 建议使用与当前控制面一致的节点端版本 <span class="mono">{{ controlVersion }}</span>。
        </span>
      </div>

      <div v-if="showCmdBuilder" class="info-divider" style="margin-top: 12px; padding-top: 12px">
        <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 6px">
          <div style="font-size: 12px; opacity: 0.9">
            修改下方参数会实时更新配置（去掉 <span class="mono">--private</span> 即公共节点；含 Token 的 JSON 建议 <span class="mono">chmod 600</span>）：
          </div>
          <div style="display: flex; gap: 6px">
            <button :class="['btn', cmdOutputTab === 'cli' ? 'btn-active' : '']" @click="cmdOutputTab = 'cli'">
              CLI 命令行
            </button>
            <button :class="['btn', cmdOutputTab === 'json' ? 'btn-active' : '']" @click="cmdOutputTab = 'json'">
              relay-agent.json 配置
            </button>
          </div>
        </div>
        <pre class="code-block" style="margin-bottom: 12px">{{ cmdOutputTab === 'cli' ? generatedRunCommand : generatedRelayConfigJSON }}</pre>

        <div class="form-grid">
          <label class="form-label">
            <span>控制面地址 (--control)</span>
            <input v-model="cmdControlURL" class="input" placeholder="http://1.95.127.5:8080" />
          </label>
          <label class="form-label">
            <span>唯一节点 ID (--node-id)</span>
            <input v-model="cmdNodeID" class="input" placeholder="如 node-01，多节点须唯一" />
          </label>
          <label class="form-label">
            <span>节点名称 (--name)</span>
            <input v-model="cmdNodeName" class="input" placeholder="如 广州电信节点01" />
          </label>
          <label class="form-label">
            <span>节点区域 (--region)</span>
            <input v-model="cmdRegion" class="input" placeholder="auto 自动识别或手填" />
          </label>
          <label class="form-label">
            <span>公网 IP (--public-ip)</span>
            <input v-model="cmdPublicIP" class="input" placeholder="如 1.2.3.4" />
          </label>
          <label class="form-label">
            <span>起始端口 (--port-start)</span>
            <input v-model.number="cmdPortStart" type="number" class="input" />
          </label>
          <label class="form-label">
            <span>结束端口 (--port-end)</span>
            <input v-model.number="cmdPortEnd" type="number" class="input" />
          </label>
          <label class="form-label">
            <span>最大房间数 (--max-tunnels)</span>
            <input v-model.number="cmdMaxTunnels" type="number" class="input" />
          </label>
          <label class="form-label">
            <span>单房限速 Mbps (--rate-mbps)</span>
            <input v-model.number="cmdRateMbps" type="number" class="input" placeholder="0 为不限速" />
          </label>
          <label class="form-label">
            <span>无数据断流 (--idle-timeout)</span>
            <select v-model="cmdIdleTimeout" class="input">
              <option value="never">never（永远不断，支持24h挂机）</option>
              <option value="10m">10m（10分钟无数据断流）</option>
              <option value="30m">30m（30分钟无数据断流）</option>
              <option value="1h">1h（1小时无数据断流）</option>
            </select>
          </label>
          <label class="form-label">
            <span>流量统计 (--traffic-mode)</span>
            <select v-model="cmdTrafficMode" class="input">
              <option value="auto">auto（优先 vnstat，否则 proc）</option>
              <option value="proc">proc（零依赖读取网卡）</option>
              <option value="vnstat">vnstat（调用 vnstat --json）</option>
              <option value="off">off（关闭监控）</option>
            </select>
          </label>
          <label class="form-label">
            <span>月流量上限 GiB (--monthly-limit-gb)</span>
            <input v-model.number="cmdMonthlyLimitGB" type="number" step="0.5" min="0" class="input" placeholder="0 表示不限制" />
          </label>
        </div>

        <div style="display: flex; flex-wrap: wrap; gap: 16px; margin-top: 12px; font-size: 13px">
          <label style="display: flex; align-items: center; gap: 6px; cursor: pointer">
            <input v-model="cmdPrivate" type="checkbox" />
            设为私有节点（--private，取消勾选即为公共节点）
          </label>
          <label style="display: flex; align-items: center; gap: 6px; cursor: pointer" title="开启后允许客户端使用 --forward 暴露本地 Web/TCP 服务；建议搭配 --private 使用以控制安全合规风险">
            <input v-model="cmdAllowTCP" type="checkbox" />
            允许 TCP/Web 端口转发（--allow-tcp，默认关闭仅走游戏 UDP）
          </label>
          <label style="display: flex; align-items: center; gap: 6px; cursor: pointer" title="开启后允许客户端启用 --socks5 全流量出口代理（强烈建议搭配 --private 与限速使用）">
            <input v-model="cmdAllowEgress" type="checkbox" />
            允许 SOCKS5 全流量出口（--allow-egress，默认关闭仅走白名单）
          </label>
          <label style="display: flex; align-items: center; gap: 6px; cursor: pointer">
            <input v-model="cmdCustomTemplates" type="checkbox" />
            开启自定义游戏/IP分流模板（--custom-templates-file）
          </label>
        </div>

        <label v-if="cmdCustomTemplates" class="form-label" style="margin-top: 8px; max-width: 520px">
          自定义放行说明（--custom-templates-note，展示在节点详情里）
          <input v-model="cmdCustomNote" class="input" placeholder="如：额外支持泰拉瑞亚/我的世界、放行某联机API IP" />
        </label>

        <div class="info-subtext" style="margin-top: 10px">
          <strong>常用补充参数：</strong>
          <span class="mono">--custom-templates-url &lt;在线JSON地址&gt;</span>（在线拉取额外游戏/IP配置，按节点隔离）、
          <span class="mono">--client-offline-ttl 3m</span>（开服客户端退出/失联后自动回收名额时间，始终生效）。
        </div>
      </div>
    </section>

    <!-- 节点列表视图切换 -->
    <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px">
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
        <strong style="font-size: 16px">中转节点列表</strong>
        <template v-if="currentUser">
          <button :class="['btn', nodeScope === 'usable' ? 'btn-active' : '']" @click="switchScope('usable')">
            我的列表（含私有+公共）
          </button>
          <button :class="['btn', nodeScope === 'mine' ? 'btn-active' : '']" @click="switchScope('mine')">
            仅我提交的节点
          </button>
          <button :class="['btn', nodeScope === 'public' ? 'btn-active' : '']" @click="switchScope('public')">
            仅公共节点
          </button>
        </template>
        <span v-else style="font-size: 12px; color: var(--muted)">
          当前为游客只读视图（仅展示公共节点；登录后可查看与管理自己的私有节点）
        </span>
      </div>
      <span style="font-size: 12px; color: var(--muted)">提示：点击任意节点行可展开详情、流量监控与该节点下的房间</span>
    </div>

    <!-- 精简节点列表（仅展示名称 / 当前延迟 / 是否公共 / 是否在线状态 / 最右边释放） -->
    <section class="card" style="margin-bottom: 24px">
      <div style="overflow-x: auto">
        <table>
          <thead>
            <tr>
              <th>节点名称</th>
              <th>当前延迟</th>
              <th>节点类型</th>
              <th>运行状态</th>
              <th style="text-align: center; width: 96px">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="node in nodes"
              :key="node.node_id"
              class="node-row"
              @click="selectedNodeId = node.node_id"
            >
              <td>
                <strong>{{ node.name }}</strong>
              </td>
              <td class="mono">
                {{ node.online ? formatUserToRelay(node.node_id) : '离线' }}
              </td>
              <td>
                <div style="display: flex; flex-wrap: wrap; gap: 4px">
                  <span :class="['badge', node.is_private ? 'badge-private' : 'badge-public']">
                    {{ node.is_private ? '私有节点' : '公共节点' }}
                  </span>
                  <span v-if="node.allow_tcp" class="badge badge-ok">
                    支持TCP转发
                  </span>
                  <span v-if="node.allow_egress" class="badge badge-private">
                    支持SOCKS5出口
                  </span>
                </div>
              </td>
              <td>
                <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 6px">
                  <span :class="['badge', nodeStatusBadge(node).cls]">
                    {{ nodeStatusBadge(node).label }}
                  </span>
                  <span
                    v-if="nodeReachabilityBadge(node)"
                    :class="['badge', nodeReachabilityBadge(node)!.cls]"
                    :title="nodeReachabilityBadge(node)!.title"
                  >
                    {{ nodeReachabilityBadge(node)!.label }}
                  </span>
                  <span
                    v-if="node.online && nodeVersionBadge(node).mismatch"
                    class="badge badge-warn"
                    :title="nodeVersionBadge(node).title"
                  >
                    {{ node.agent_version ? `版本 ${node.agent_version}` : '版本未上报' }}
                  </span>
                </div>
              </td>
              <td style="text-align: center; width: 96px; white-space: nowrap">
                <button
                  v-if="node.can_manage"
                  class="btn btn-danger"
                  @click.stop="confirmReleaseTarget = node"
                >
                  释放
                </button>
                <span v-else style="font-size: 12px; color: var(--muted)">详情</span>
              </td>
            </tr>
            <tr v-if="nodes.length === 0">
              <td colspan="5" style="color: var(--muted); text-align: center; padding: 20px">
                当前列表暂无节点。启动 <span class="mono">relay-agent run</span> 后会自动上线；私有节点仅对所属登录账号可见。
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <!-- 页面最底部：默认内置游戏分流模板 -->
    <section class="card">
      <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px; margin-bottom: 12px">
        <h2 style="margin: 0">默认内置游戏分流模板</h2>
        <span style="font-size: 12px; color: var(--muted)">
          全平台所有节点默认自带且不可覆盖；单个节点如额外配置了自定义模板与放行 IP，请点击对应节点查看详情
        </span>
      </div>
      <div class="grid" style="margin-bottom: 0">
        <div v-for="g in games" :key="g.id" style="border: 1px solid var(--panel-border); border-radius: 8px; padding: 14px">
          <div style="font-weight: 600; margin-bottom: 6px">
            {{ g.name }} <span class="mono" style="font-size: 12px; color: var(--muted)">({{ g.id }})</span>
          </div>
          <div style="font-size: 13px; color: var(--muted); margin-bottom: 10px">{{ g.description }}</div>
          <div style="font-size: 12px; color: var(--muted)">
            <div>
              默认端口数：{{ g.default_shard_count }}（最多 {{ g.max_shard_count }}）·
              模式：<strong>{{ g.require_port_align ? '自动对齐存档端口' : (g.default_ports?.length ? `免改配置改写 NAT (${g.default_ports.join(', ')})` : '通用/自适应') }}</strong>
            </div>
            <div>放行域名后缀：<span class="mono">{{ g.allowed_domain_suffixes.join(', ') }}</span></div>
          </div>
        </div>
      </div>
    </section>

    <!-- 节点详情弹窗（完整信息 + 流量监控与重置 + 断流策略 + 自定义模板 + 旗下房间） -->
    <div v-if="selectedNode" class="modal-backdrop" @click.self="selectedNodeId = null">
      <div class="modal modal-wide">
        <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px">
          <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 8px">
            <h3 style="margin: 0">{{ selectedNode.name }}</h3>
            <span :class="['badge', selectedNode.is_private ? 'badge-private' : 'badge-public']">
              {{ selectedNode.is_private ? '私有节点' : '公共节点' }}
            </span>
            <span :class="['badge', nodeStatusBadge(selectedNode).cls]">
              {{ nodeStatusBadge(selectedNode).label }}
            </span>
          </div>
          <button class="btn" @click="selectedNodeId = null">关闭</button>
        </div>

        <div class="detail-grid">
          <div class="detail-box">
            <div style="font-weight: 600; margin-bottom: 4px">基础与容量信息</div>
            <div>节点 ID：<span class="mono">{{ selectedNode.node_id }}</span></div>
            <div>
              节点版本：
              <span :class="['badge', nodeVersionBadge(selectedNode).cls]" :title="nodeVersionBadge(selectedNode).title">
                {{ nodeVersionBadge(selectedNode).label }}
              </span>
            </div>
            <div>区域位置：<strong>{{ selectedNode.region || '未设置' }}</strong></div>
            <div>公网入口：<span class="mono">{{ selectedNode.public_ip }}</span></div>
            <div>开放端口池：<span class="mono">{{ selectedNode.port_range_start }}-{{ selectedNode.port_range_end }}</span></div>
            <div>
              房间容量：<strong>{{ selectedNode.active_tunnels }}</strong> / {{ selectedNode.max_tunnels }} ·
              单房上限 <strong>{{ selectedNode.rate_limit_mbps === 0 ? '不限速' : `${selectedNode.rate_limit_mbps ?? 10} Mbps` }}</strong>
            </div>
            <div>你 → 节点延迟：<strong class="mono">{{ selectedNode.online ? formatUserToRelay(selectedNode.node_id) : '离线' }}</strong></div>
            <div style="margin-top: 6px; padding-top: 6px; border-top: 1px solid var(--panel-border)">
              安全组与端口可达性：
              <span
                v-if="nodeReachabilityBadge(selectedNode)"
                :class="['badge', nodeReachabilityBadge(selectedNode)!.cls]"
                style="margin-left: 4px"
              >
                {{ nodeReachabilityBadge(selectedNode)!.label }}
              </span>
              <div style="font-size: 12px; color: var(--muted); margin-top: 4px">
                {{ selectedNode.reachability?.summary || '待外部检测' }}
              </div>
              <div style="display: flex; flex-wrap: wrap; gap: 6px; margin-top: 6px">
                <span :class="['badge', formatPortCheckState(selectedNode.reachability?.tcp_probe_ok, '待测').cls]">
                  TCP测速: {{ formatPortCheckState(selectedNode.reachability?.tcp_probe_ok, '待测').label }}
                </span>
                <span :class="['badge', formatPortCheckState(selectedNode.reachability?.udp_port_ok, '未测').cls]">
                  UDP端口池: {{ formatPortCheckState(selectedNode.reachability?.udp_port_ok, '未测').label }}
                </span>
                <span
                  v-if="selectedNode.allow_tcp"
                  :class="['badge', formatPortCheckState(selectedNode.reachability?.tcp_port_ok, '待测').cls]"
                >
                  TCP转发池: {{ formatPortCheckState(selectedNode.reachability?.tcp_port_ok, '待测').label }}
                </span>
                <span :class="['badge', formatPortCheckState(selectedNode.reachability?.wg_handshake_ok, '待首房').cls]">
                  WG握手(51820/udp): {{ formatPortCheckState(selectedNode.reachability?.wg_handshake_ok, '待首房').label }}
                </span>
              </div>
              <div
                v-if="selectedNode.reachability?.host_warnings && selectedNode.reachability.host_warnings.length > 0"
                class="warn-text"
                style="margin-top: 6px; font-size: 12px"
              >
                <div style="font-weight: 600">节点本机防火墙 / 转发自检告警：</div>
                <div v-for="(hw, idx) in selectedNode.reachability.host_warnings" :key="idx">
                  • {{ hw }}
                </div>
              </div>
              <div style="margin-top: 6px; font-size: 12px">
                端口转发策略：
                <strong>{{ selectedNode.allow_tcp ? 'UDP + TCP 通用穿透 (--allow-tcp)' : '仅游戏 UDP（公共节点安全默认）' }}</strong>
              </div>
              <div style="margin-top: 2px; font-size: 12px">
                出口网关策略：
                <strong>{{ selectedNode.allow_egress ? '允许 SOCKS5 全流量出口 (--allow-egress)' : '仅游戏/模板白名单域名与 IP' }}</strong>
              </div>
            </div>
          </div>

          <div class="detail-box">
            <div style="font-weight: 600; margin-bottom: 4px">断流策略与自定义模板</div>
            <div>
              无数据自动断开：<strong>{{ formatIdleTimeout(selectedNode.idle_timeout_sec) }}</strong>
            </div>
            <div>
              客户端退出清理：<strong>{{ formatIdleTimeout(selectedNode.client_offline_ttl_sec || 180) }}</strong>（始终生效）
            </div>
            <div style="margin-top: 6px; padding-top: 6px; border-top: 1px solid var(--panel-border)">
              自定义分流模板：
              <span :class="['badge', selectedNode.custom_templates_enabled ? 'badge-ok' : 'badge-public']">
                {{ selectedNode.custom_templates_enabled ? '已开启' : '未开启（默认模板）' }}
              </span>
            </div>
            <div v-if="selectedNode.custom_templates_note" class="info-subtext" style="margin-top: 4px">
              放行说明：{{ selectedNode.custom_templates_note }}
            </div>
          </div>

          <div class="detail-box">
            <div style="font-weight: 600; margin-bottom: 4px">
              节点流量监控
              <span class="mono" style="font-size: 11px; color: var(--muted)">
                ({{ selectedNode.traffic_stats?.source || selectedNode.traffic_mode || 'auto' }})
              </span>
            </div>
            <template v-if="(selectedNode.traffic_stats?.source || selectedNode.traffic_mode) === 'off'">
              <div style="color: var(--muted)">该节点已关闭流量统计（--traffic-mode off）。</div>
            </template>
            <template v-else>
              <div>
                实时速率：下行 <span class="mono">{{ formatRate(selectedNode.traffic_stats?.rx_rate_bps) }}</span> ·
                上行 <span class="mono">{{ formatRate(selectedNode.traffic_stats?.tx_rate_bps) }}</span>
              </div>
              <div>今日已用：<strong class="mono">{{ formatBytes(nodeDayUsedBytes(selectedNode)) }}</strong></div>
              <div>本月已用：<strong class="mono">{{ formatBytes(nodeMonthUsedBytes(selectedNode)) }}</strong></div>
              <div v-if="nodeTrafficLimitBytes(selectedNode) > 0">
                月度限额：<span class="mono">{{ formatBytes(nodeTrafficLimitBytes(selectedNode)) }}</span>（{{ nodeTrafficPercent(selectedNode) }}%）
                <div class="progress-track">
                  <div
                    :class="['progress-fill', selectedNode.traffic_exceeded ? 'exceeded' : '']"
                    :style="{ width: `${nodeTrafficPercent(selectedNode)}%` }"
                  />
                </div>
              </div>
              <div v-else style="color: var(--muted)">月度限额：不限制</div>
            </template>
          </div>
        </div>

        <!-- 若该节点开启并加载了自定义游戏/服务模板，显示明细 -->
        <div
          v-if="selectedNode.custom_games && selectedNode.custom_games.length > 0"
          class="detail-box"
          style="margin-bottom: 16px"
        >
          <div style="font-weight: 600; margin-bottom: 8px; font-size: 13px">本节点额外启用的自定义模板（仅对当前节点生效）</div>
          <div v-for="cg in selectedNode.custom_games" :key="cg.id" style="font-size: 12px; color: var(--muted); padding: 6px 0; border-top: 1px solid var(--panel-border)">
            <strong style="color: var(--text)">{{ cg.name }}</strong>
            <span class="mono"> ({{ cg.id }})</span>
            <span v-if="cg.description"> — {{ cg.description }}</span>
            <div>
              进程：<span class="mono">{{ (cg.process_names || []).join(', ') || '按端口自动匹配' }}</span> ·
              端口数：{{ cg.default_shard_count }}~{{ cg.max_shard_count }}
              <template v-if="cg.default_ports?.length">
                · 默认本地端口：<span class="mono">{{ cg.default_ports.join(', ') }}</span>
              </template>
            </div>
            <div v-if="cg.allowed_domain_suffixes?.length">
              放行域名：<span class="mono">{{ cg.allowed_domain_suffixes.join(', ') }}</span>
            </div>
            <div v-if="cg.allowed_cidrs?.length">
              放行固定 IP/网段：<span class="mono">{{ cg.allowed_cidrs.join(', ') }}</span>
            </div>
          </div>
        </div>

        <!-- 针对该节点一键生成并复制 host-client 启动命令或 host-client.json 预设 -->
        <div class="client-builder-box">
          <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 8px">
            <strong style="font-size: 13px">连接此节点的客户端配置（命令行 / host-client.json 双击即用）</strong>
            <div style="display: flex; flex-wrap: wrap; gap: 6px">
              <button v-if="clientOutputTab === 'cli'" class="btn btn-primary" @click="copyText(generatedClientCommand, '客户端启动命令')">
                复制客户端命令
              </button>
              <template v-else>
                <button class="btn" @click="copyText(generatedClientConfigJSON, 'host-client.json 配置')">
                  复制 JSON 配置
                </button>
                <button class="btn btn-primary" @click="downloadTextFile('host-client.json', generatedClientConfigJSON, '放在 host-client.exe 同目录双击即生效')">
                  下载 host-client.json
                </button>
              </template>
            </div>
          </div>
          <div v-if="controlVersion" style="font-size: 12px; color: var(--muted); margin-bottom: 8px">
            版本配套提示：当前控制面版本为 <span class="mono">{{ controlVersion }}</span>，建议使用同版本
            <span class="mono">host-client</span>（<a :href="releaseTagURL" target="_blank" rel="noopener noreferrer" style="color: var(--accent)">前往 Releases 下载</a>）。
          </div>
          <div style="display: flex; flex-wrap: wrap; gap: 6px; margin-bottom: 10px">
            <button :class="['btn', clientMode === 'game_dst' ? 'btn-active' : '']" @click="clientMode = 'game_dst'">
              饥荒开服 (自动对齐)
            </button>
            <button :class="['btn', clientMode === 'game_custom' ? 'btn-active' : '']" @click="clientMode = 'game_custom'">
              其他/自定义游戏 (免改NAT)
            </button>
            <button :class="['btn', clientMode === 'port_forward' ? 'btn-active' : '']" @click="clientMode = 'port_forward'">
              Web/端口映射 (--forward)
            </button>
            <button :class="['btn', clientMode === 'socks5_gateway' ? 'btn-active' : '']" @click="clientMode = 'socks5_gateway'">
              SOCKS5 出口代理 (--socks5)
            </button>
          </div>

          <div v-if="clientMode === 'game_dst'" class="form-grid" style="margin-bottom: 8px">
            <label class="form-label" style="grid-column: 1 / -1">
              <span>饥荒 Cluster 存档路径 (--cluster-dir)</span>
              <input v-model="clientDstClusterDir" class="input" placeholder="如 C:\Users\你\Documents\Klei\DoNotStarveTogether\Cluster_1" />
            </label>
          </div>

          <div v-else-if="clientMode === 'game_custom'" class="form-grid" style="margin-bottom: 8px">
            <label class="form-label">
              <span>游戏模板 ID (--game)</span>
              <select v-model="clientGameId" class="input">
                <option v-for="g in selectedNodeAvailableGames" :key="g.id" :value="g.id">
                  {{ g.name }} ({{ g.id }})
                </option>
              </select>
            </label>
            <label class="form-label">
              <span>本地监听端口 (--local-ports)</span>
              <input v-model="clientLocalPorts" class="input" placeholder="如 8211 或 25565" />
            </label>
            <label class="form-label">
              <span>指定公网端口 (--public-ports，可选)</span>
              <input v-model="clientPublicPorts" class="input" :placeholder="`留空自动分配（范围 ${selectedNode.port_range_start}-${selectedNode.port_range_end}）`" />
            </label>
            <label class="form-label">
              <span>协议 (--proto)</span>
              <select v-model="clientProto" class="input">
                <option value="udp">udp</option>
                <option value="tcp">tcp (需节点开 --allow-tcp)</option>
                <option value="both">both (需节点开 --allow-tcp)</option>
              </select>
            </label>
            <label class="form-label" style="grid-column: 1 / -1">
              <span>自定义游戏进程名 (--process-names，可选)</span>
              <input v-model="clientProcessNames" class="input" placeholder="如 java.exe 或 MyGameServer.exe（留空则按模板或本地端口）" />
            </label>
          </div>

          <div v-else-if="clientMode === 'port_forward'" class="form-grid" style="margin-bottom: 8px">
            <label class="form-label">
              <span>本地映射目标 (--forward)</span>
              <input v-model="clientForwardTarget" class="input" placeholder="127.0.0.1:2888 或 udp:127.0.0.1:7777" />
            </label>
            <label class="form-label">
              <span>指定公网端口 (--public-ports，可选)</span>
              <input v-model="clientPublicPorts" class="input" :placeholder="`留空自动分配（范围 ${selectedNode.port_range_start}-${selectedNode.port_range_end}）`" />
            </label>
          </div>

          <div v-else-if="clientMode === 'socks5_gateway'" class="form-grid" style="margin-bottom: 8px">
            <label class="form-label">
              <span>本地 SOCKS5 监听地址 (--socks5)</span>
              <input v-model="clientSocksAddr" class="input" placeholder="127.0.0.1:10808" />
            </label>
            <label class="form-label">
              <span>SOCKS5 账号密码 (--socks5-auth，可选)</span>
              <input v-model="clientSocksAuth" class="input" placeholder="留空免认证，或填写 user:password" />
            </label>
          </div>

          <div v-if="(clientMode === 'port_forward' && !clientForwardTarget.trim().toLowerCase().startsWith('udp:') && !selectedNode.allow_tcp) || (clientMode === 'game_custom' && (clientProto === 'tcp' || clientProto === 'both') && !selectedNode.allow_tcp)" class="warn-text" style="margin-bottom: 6px">
            注意：当前节点未开启 <span class="mono">--allow-tcp</span>，TCP 映射申请将被控制面拒绝（若仅穿透 UDP 请加 <span class="mono">udp:</span> 前缀）。
          </div>
          <div v-if="clientMode === 'socks5_gateway' && !selectedNode.allow_egress" class="warn-text" style="margin-bottom: 6px">
            注意：当前节点未开启 <span class="mono">--allow-egress</span>，SOCKS5 出口网关申请将被控制面拒绝。
          </div>

          <div style="display: flex; gap: 6px; margin-top: 8px; margin-bottom: 6px">
            <button :class="['btn', clientOutputTab === 'cli' ? 'btn-active' : '']" @click="clientOutputTab = 'cli'">
              CLI 命令行
            </button>
            <button :class="['btn', clientOutputTab === 'json' ? 'btn-active' : '']" @click="clientOutputTab = 'json'">
              host-client.json 预设（放 exe 同目录双击运行）
            </button>
          </div>
          <pre class="code-block" style="margin-top: 4px">{{ clientOutputTab === 'cli' ? generatedClientCommand : generatedClientConfigJSON }}</pre>
        </div>

        <!-- 挂载在该节点下的活跃房间 -->
        <div>
          <div style="display: flex; justify-content: space-between; align-items: baseline; margin-bottom: 8px">
            <strong style="font-size: 14px">挂载在该节点下的活跃房间（{{ selectedNodeTunnels.length }}）</strong>
            <span style="font-size: 12px; color: var(--muted)">总延迟 = 你→中转 + 中转→房主（仅作理论参考）</span>
          </div>
          <div style="overflow-x: auto">
            <table>
              <thead>
                <tr>
                  <th>隧道 ID</th>
                  <th>开服者</th>
                  <th>游戏</th>
                  <th>玩家公网连入地址 / 端口组</th>
                  <th>中转 ↔ 房主</th>
                  <th>预估总延迟</th>
                  <th v-if="currentUser">管理</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="t in selectedNodeTunnels" :key="t.id">
                  <td class="mono">{{ t.id }}</td>
                  <td>{{ t.user_id }}</td>
                  <td>
                    {{
                      t.mode === 'port_forward'
                        ? '端口转发 (port_forward)'
                        : t.mode === 'socks5_gateway'
                          ? 'SOCKS5 出口网关'
                          : t.game_id
                    }}
                  </td>
                  <td class="mono">
                    <template v-if="t.mode === 'socks5_gateway'">
                      全流量出口（不占公网端口）
                    </template>
                    <template v-else>
                      {{ t.node_public_ip }}:[{{
                        t.ports
                          .map((p, idx) =>
                            t.port_protocols && t.port_protocols[idx] && t.port_protocols[idx] !== 'udp'
                              ? `${p}/${t.port_protocols[idx]}`
                              : `${p}`
                          )
                          .join(', ')
                      }}]
                    </template>
                  </td>
                  <td class="mono">
                    {{ typeof t.relay_to_host_ms === 'number' ? `${t.relay_to_host_ms} ms` : '待探测' }}
                  </td>
                  <td>
                    <template v-if="estimatedTotalMs(t) !== null">
                      <strong class="mono">{{ estimatedTotalMs(t) }} ms</strong>
                      <div style="font-size: 11px; color: var(--muted)">
                        你→中转 {{ userToRelayMs[t.node_id] }}ms + 中转→房主 {{ t.relay_to_host_ms }}ms
                      </div>
                    </template>
                    <span v-else style="font-size: 12px; color: var(--muted)">
                      {{ typeof t.relay_to_host_ms === 'number' ? `房主段 ${t.relay_to_host_ms}ms（待测本机→中转）` : '等待数据' }}
                    </span>
                  </td>
                  <td v-if="currentUser">
                    <button v-if="canKickTunnel(t)" class="btn btn-danger" @click="handleReleaseTunnel(t.id)">
                      踢出/释放
                    </button>
                    <span v-else style="font-size: 12px; color: var(--muted)">无权操作</span>
                  </td>
                </tr>
                <tr v-if="selectedNodeTunnels.length === 0">
                  <td :colspan="currentUser ? 7 : 6" style="color: var(--muted); text-align: center; padding: 16px">
                    当前该节点下没有活跃房间。
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>

        <div
          v-if="selectedNode.can_manage"
          style="margin-top: 16px; padding-top: 12px; border-top: 1px solid var(--panel-border); display: flex; flex-wrap: wrap; justify-content: flex-end; gap: 10px"
        >
          <button
            class="btn btn-primary"
            :disabled="resettingTraffic"
            @click="handleResetTraffic(selectedNode)"
          >
            {{ resettingTraffic ? '处理中...' : selectedNode.online ? '重置流量（使节点恢复/清零）' : '节点已离线 · 清理记录' }}
          </button>
          <button class="btn btn-danger" @click="confirmReleaseTarget = selectedNode">
            释放节点
          </button>
        </div>
      </div>
    </div>

    <!-- 登录 / 注册弹窗 -->
    <div v-if="showAuthModal" class="modal-backdrop" @click.self="showAuthModal = false">
      <div class="modal">
        <h3 style="margin-bottom: 6px">{{ authMode === 'login' ? '节点管理 / 管理员登录' : '注册节点贡献者账号' }}</h3>
        <p style="font-size: 12px; color: var(--muted); margin-top: 0">
          普通玩家开服与加入游戏无需登录。管理员可用用户名 <span class="mono">admin</span> 与启动时的 <span class="mono">admin-token</span> 登录。
        </p>

        <div style="display: flex; gap: 8px; margin-bottom: 14px">
          <button :class="['btn', authMode === 'login' ? 'btn-active' : '']" @click="authMode = 'login'">登录</button>
          <button :class="['btn', authMode === 'register' ? 'btn-active' : '']" @click="authMode = 'register'">注册账号</button>
        </div>

        <label style="display: block; font-size: 13px; margin-bottom: 12px">
          用户名
          <input v-model="authUsername" class="input" placeholder="如 admin 或 alice_relay" />
        </label>
        <label style="display: block; font-size: 13px; margin-bottom: 14px">
          密码 / Admin Token
          <input v-model="authPassword" type="password" class="input" placeholder="6~128位且含字母/数字/符号至少两种；管理员填 admin-token" @keyup.enter="submitAuth" />
        </label>
        <p style="font-size: 11px; color: var(--muted); margin: -6px 0 12px; line-height: 1.5">
          安全提示：密码经加盐 PBKDF2 加密存储；连续输错 3 次将锁定网页登录 1 小时（不影响已运行的节点与服务端命令操作）。
        </p>

        <div v-if="authError" style="color: var(--danger); font-size: 13px; margin-bottom: 12px">{{ authError }}</div>

        <div style="display: flex; justify-content: flex-end; gap: 8px">
          <button class="btn" @click="showAuthModal = false">取消</button>
          <button class="btn btn-primary" :disabled="authBusy" @click="submitAuth">
            {{ authBusy ? '提交中...' : authMode === 'login' ? '登录' : '注册并登录' }}
          </button>
        </div>
      </div>
    </div>

    <!-- 释放节点二次警告确认弹窗 -->
    <div v-if="confirmReleaseTarget" class="modal-backdrop" @click.self="confirmReleaseTarget = null">
      <div class="modal">
        <h3 style="color: var(--danger); margin-bottom: 8px">
          确认释放节点 {{ confirmReleaseTarget.name }}（{{ confirmReleaseTarget.node_id }}）？
        </h3>
        <p class="danger-box">
          <strong>危险操作提示：</strong><br />
          释放节点将会<strong>自动停用该中转服务器上的代理配置、停止节点程序运行并关闭开机自启</strong>；同时<strong>立刻将该节点下面挂着的全部房间（当前 {{ confirmReleaseTarget.active_tunnels }} 个）及所有已连接客户端全部踢掉断开</strong>。<br />
          如需修改限流或端口等参数，请在释放后重新修改服务端参数再启动注册。
        </p>
        <div style="display: flex; justify-content: flex-end; gap: 10px; margin-top: 16px">
          <button class="btn" :disabled="releasingNode" @click="confirmReleaseTarget = null">取消</button>
          <button class="btn btn-danger" :disabled="releasingNode" @click="confirmReleaseNode">
            {{ releasingNode ? '释放中...' : '确认释放并踢掉全部房间' }}
          </button>
        </div>
      </div>
    </div>

    <footer
      style="
        margin-top: 28px;
        padding-top: 16px;
        border-top: 1px solid var(--panel-border);
        display: flex;
        flex-wrap: wrap;
        justify-content: space-between;
        align-items: center;
        gap: 10px;
        font-size: 12px;
        color: var(--muted);
      "
    >
      <span>
        DST-WG-Relay · 开源游戏联机穿透与公益中转系统
        <template v-if="controlVersion"> · 控制面 <span class="mono">{{ controlVersion }}</span></template>
      </span>
      <div style="display: flex; flex-wrap: wrap; gap: 14px">
        <a :href="GITHUB_REPO_URL" target="_blank" rel="noopener noreferrer" style="color: var(--accent); text-decoration: none">
          GitHub 仓库
        </a>
        <a :href="releaseTagURL" target="_blank" rel="noopener noreferrer" style="color: var(--accent); text-decoration: none">
          下载安装包 (Releases)
        </a>
        <a :href="`${GITHUB_REPO_URL}/blob/main/docs/DEPLOYMENT.md`" target="_blank" rel="noopener noreferrer" style="color: var(--accent); text-decoration: none">
          从零安装指南
        </a>
      </div>
    </footer>
  </main>
</template>
