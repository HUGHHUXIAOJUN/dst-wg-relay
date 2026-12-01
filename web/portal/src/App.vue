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
  setStoredToken,
  type AuthUser,
  type GameProfile,
  type RelayNode,
  type TunnelLease,
} from './api'

const currentUser = ref<AuthUser | null>(null)
const nodeScope = ref<'usable' | 'mine' | 'public'>('usable')
const nodes = ref<RelayNode[]>([])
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

// 释放节点二次确认弹窗状态
const confirmReleaseTarget = ref<RelayNode | null>(null)
const releasingNode = ref(false)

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
    const [nodeList, gameList, tunnelList] = await Promise.all([
      fetchNodes(scope),
      games.value.length === 0 ? fetchGames() : Promise.resolve(games.value),
      fetchTunnels(),
    ])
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

onMounted(() => {
  void refreshAll()
})
</script>

<template>
  <main class="container">
    <header class="header">
      <div>
        <h1 class="title">DST-WG-Relay 公益游戏联机控制台</h1>
        <p class="subtitle">
          无公网 IP 开服穿透 · 进服玩家零安装走官方大厅直连 · 支持公共节点与个人私有节点
        </p>
      </div>
      <div style="display: flex; flex-wrap: wrap; align-items: center; gap: 10px">
        <span :class="['badge', backendOnline ? 'badge-ok' : 'badge-off']">
          {{ backendOnline ? '控制面在线' : '未连接控制面 (本地预览)' }}
        </span>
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

    <!-- 已登录用户展示个人 EnrollToken 与快速挂载节点命令 -->
    <section v-if="currentUser" class="info-banner">
      <div>
        <strong>节点接入凭证（EnrollToken）：</strong>
        <span class="mono">{{ currentUser.enroll_token }}</span>
      </div>
      <div style="font-size: 12px; opacity: 0.9; margin-top: 4px">
        添加私人节点（仅你自己的列表可见）或公共节点启动命令示例（参数在节点端启动时配置好，网页只保留释放）：
      </div>
      <pre class="code-block">relay-agent run --control &lt;控制面URL&gt; --enroll-token {{ currentUser.enroll_token }} --node-id my-node-1 --public-ip &lt;公网IP&gt; --rate-mbps 10 --max-tunnels 20 --private</pre>
    </section>

    <!-- 节点列表视图切换 -->
    <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: center; gap: 10px; margin-bottom: 12px">
      <div style="display: flex; align-items: center; gap: 8px">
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
          当前为游客只读视图（仅展示公共节点；登录后可查看与释放自己的私有节点）
        </span>
      </div>
    </div>

    <section class="grid">
      <div v-for="node in nodes" :key="node.node_id" class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; gap: 8px; margin-bottom: 10px">
          <div style="display: flex; align-items: center; gap: 8px; flex-wrap: wrap">
            <strong>{{ node.name }}</strong>
            <span :class="['badge', node.is_private ? 'badge-private' : 'badge-public']">
              {{ node.is_private ? '私有节点' : '公共节点' }}
            </span>
          </div>
          <span :class="['badge', node.online ? 'badge-ok' : 'badge-off']">
            {{ node.online ? '在线' : '离线' }}
          </span>
        </div>

        <div style="font-size: 13px; color: var(--muted); line-height: 1.85">
          <div>节点 ID：<span class="mono">{{ node.node_id }}</span> · 区域：{{ node.region }}</div>
          <div>公网入口：<span class="mono">{{ node.public_ip }}</span></div>
          <div>开放端口池：<span class="mono">{{ node.port_range_start }}-{{ node.port_range_end }}</span></div>
          <div>
            容量与限流：<strong>{{ node.active_tunnels }}</strong> / {{ node.max_tunnels }} 房间 · 单房上限
            <strong>{{ node.rate_limit_mbps || 10 }} Mbps</strong>
          </div>
          <div>
            你 → 节点延迟（网页 TCP 参考）：
            <strong class="mono">{{ node.online ? formatUserToRelay(node.node_id) : '离线' }}</strong>
          </div>
        </div>

        <div v-if="node.can_manage" style="margin-top: 12px; padding-top: 10px; border-top: 1px solid var(--panel-border); display: flex; justify-content: flex-end">
          <button class="btn btn-danger" @click="confirmReleaseTarget = node">释放节点</button>
        </div>
      </div>

      <div v-if="nodes.length === 0" class="card">
        <h3>当前列表暂无节点</h3>
        <p style="font-size: 13px; color: var(--muted)">
          启动 <span class="mono">relay-agent run</span> 后，节点会自动上线；私有节点仅对所属登录账号可见。
        </p>
      </div>
    </section>

    <section class="card" style="margin-bottom: 24px">
      <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px">
        <h2 style="margin-bottom: 6px">活跃穿透房间（Tunnels）</h2>
        <span style="font-size: 12px; color: var(--muted)">
          提示：私有节点的房间仅对所属账号与管理员可见；两段延迟合计仅作理论参考
        </span>
      </div>
      <div style="overflow-x: auto">
        <table>
          <thead>
            <tr>
              <th>隧道 ID</th>
              <th>开服者</th>
              <th>游戏</th>
              <th>节点</th>
              <th>玩家公网连入地址 / 端口组</th>
              <th>中转 ↔ 房主</th>
              <th>玩家预估总延迟（拆分）</th>
              <th v-if="currentUser">管理操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="t in tunnels" :key="t.id">
              <td class="mono">{{ t.id }}</td>
              <td>{{ t.user_id }}</td>
              <td>{{ t.game_id }}</td>
              <td class="mono">{{ t.node_id }}</td>
              <td class="mono">{{ t.node_public_ip }}:[{{ t.ports.join(', ') }}]</td>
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
            <tr v-if="tunnels.length === 0">
              <td :colspan="currentUser ? 8 : 7" style="color: var(--muted); text-align: center; padding: 20px">
                当前没有活跃隧道。运行 <span class="mono">host-client run --dry-run</span> 可体验一键申请与饥荒端口对齐。
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </section>

    <section class="card">
      <h2>支持的游戏分流模板</h2>
      <div class="grid" style="margin-bottom: 0">
        <div v-for="g in games" :key="g.id" style="border: 1px solid var(--panel-border); border-radius: 8px; padding: 14px">
          <div style="font-weight: 600; margin-bottom: 6px">{{ g.name }}</div>
          <div style="font-size: 13px; color: var(--muted); margin-bottom: 10px">{{ g.description }}</div>
          <div style="font-size: 12px; color: var(--muted)">
            <div>默认端口数：{{ g.default_shard_count }}（最多 {{ g.max_shard_count }}）</div>
            <div>放行域名后缀：<span class="mono">{{ g.allowed_domain_suffixes.join(', ') }}</span></div>
          </div>
        </div>
      </div>
    </section>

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
          <input v-model="authPassword" type="password" class="input" placeholder="至少 6 位密码，管理员填 admin-token" @keyup.enter="submitAuth" />
        </label>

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
        <p style="font-size: 13px; line-height: 1.7; color: #fecaca; background: rgba(248, 113, 113, 0.1); padding: 12px; border-radius: 8px; border: 1px solid rgba(248, 113, 113, 0.3)">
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
  </main>
</template>
