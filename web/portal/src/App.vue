<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  fetchGames,
  fetchNodes,
  fetchTunnels,
  probeRelayTCP,
  releaseTunnel,
  type GameProfile,
  type RelayNode,
  type TunnelLease,
} from './api'

const nodes = ref<RelayNode[]>([])
const games = ref<GameProfile[]>([])
const tunnels = ref<TunnelLease[]>([])
/** 各中转节点的“当前用户浏览器 -> 中转节点”TCP参考延迟(ms)：undefined=未测/测速中，null=不可达或未配置 */
const userToRelayMs = ref<Record<string, number | null | undefined>>({})
const loading = ref(false)
const probing = ref(false)
const backendOnline = ref(false)
const errorMsg = ref('')

async function probeAllNodes() {
  probing.value = true
  try {
    await Promise.all(
      nodes.value.map(async (node) => {
        if (!node.online || !node.probe_url) {
          userToRelayMs.value[node.node_id] = null
          return
        }
        userToRelayMs.value[node.node_id] = undefined
        userToRelayMs.value[node.node_id] = await probeRelayTCP(node.probe_url)
      }),
    )
  } finally {
    probing.value = false
  }
}

async function refreshAll() {
  loading.value = true
  errorMsg.value = ''
  try {
    const [nodeList, gameList, tunnelList] = await Promise.all([
      fetchNodes(),
      fetchGames(),
      fetchTunnels(),
    ])
    nodes.value = nodeList
    games.value = gameList
    tunnels.value = tunnelList
    backendOnline.value = true
    void probeAllNodes()
  } catch (err) {
    backendOnline.value = false
    errorMsg.value = err instanceof Error ? err.message : String(err)
  } finally {
    loading.value = false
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

async function handleRelease(id: string) {
  try {
    await releaseTunnel(id)
    await refreshAll()
  } catch (err) {
    errorMsg.value = err instanceof Error ? err.message : String(err)
  }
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
          无公网 IP 开服穿透 · 进服玩家零安装走官方大厅直连 · 仅劫持游戏进程不抢主机带宽
        </p>
      </div>
      <div style="display: flex; align-items: center; gap: 10px">
        <span :class="['badge', backendOnline ? 'badge-ok' : 'badge-off']">
          {{ backendOnline ? 'Control Plane 已连接' : '未连接控制面 (本地预览)' }}
        </span>
        <button class="btn" :disabled="probing || !backendOnline" @click="probeAllNodes">
          {{ probing ? '测速中...' : '重测节点延迟' }}
        </button>
        <button class="btn" :disabled="loading" @click="refreshAll">
          {{ loading ? '刷新中...' : '刷新状态' }}
        </button>
      </div>
    </header>

    <div v-if="!backendOnline" class="alert">
      当前未能连接 Control Plane（{{ errorMsg || '接口无响应' }}）。请先启动后端控制面与节点进行本地联调：
      <pre class="code-block">go run ./cmd/control-server --listen :8080 --admin-token dev-admin-secret
go run ./cmd/relay-agent --control http://127.0.0.1:8080 --admin-token dev-admin-secret --dry-run</pre>
    </div>

    <section class="grid">
      <div v-for="node in nodes" :key="node.node_id" class="card">
        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 8px">
          <strong>{{ node.name }}</strong>
          <span :class="['badge', node.online ? 'badge-ok' : 'badge-off']">
            {{ node.online ? '在线' : '离线' }}
          </span>
        </div>
        <div style="font-size: 13px; color: var(--muted); line-height: 1.8">
          <div>节点 ID：<span class="mono">{{ node.node_id }}</span> · 区域：{{ node.region }}</div>
          <div>公网入口：<span class="mono">{{ node.public_ip }}</span></div>
          <div>开放端口池：<span class="mono">{{ node.port_range_start }}-{{ node.port_range_end }}</span></div>
          <div>当前并发：<strong>{{ node.active_tunnels }}</strong> / {{ node.max_tunnels }} 房间</div>
          <div>
            你 → 节点延迟（网页 TCP 参考）：
            <strong class="mono">{{ node.online ? formatUserToRelay(node.node_id) : '离线' }}</strong>
          </div>
        </div>
      </div>

      <div v-if="nodes.length === 0" class="card">
        <h3>暂无在线公益节点</h3>
        <p style="font-size: 13px; color: var(--muted)">
          启动 <span class="mono">relay-agent</span> 后，节点会自动注册到这里并开放端口池。
        </p>
      </div>
    </section>

    <section class="card" style="margin-bottom: 24px">
      <div style="display: flex; flex-wrap: wrap; justify-content: space-between; align-items: baseline; gap: 8px">
        <h2 style="margin-bottom: 6px">活跃穿透房间（Tunnels）</h2>
        <span style="font-size: 12px; color: var(--muted)">
          注：网页“你→中转”为浏览器 TCP 参考值，“中转↔房主”为中转机隧道探测值，合计仅作理论延迟参考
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
              <th>操作</th>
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
              <td>
                <button class="btn btn-danger" @click="handleRelease(t.id)">释放端口</button>
              </td>
            </tr>
            <tr v-if="tunnels.length === 0">
              <td colspan="8" style="color: var(--muted); text-align: center; padding: 20px">
                当前没有活跃隧道。运行 <span class="mono">go run ./cmd/host-client --dry-run</span> 可体验一键申请与饥荒端口对齐。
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
  </main>
</template>
