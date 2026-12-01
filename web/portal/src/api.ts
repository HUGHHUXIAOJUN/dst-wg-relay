export interface RelayNode {
  node_id: string
  name: string
  region: string
  public_ip: string
  port_range_start: number
  port_range_end: number
  max_tunnels: number
  probe_url?: string
  active_tunnels: number
  online: boolean
  last_seen_at: string
}

export interface GameProfile {
  id: string
  name: string
  description: string
  process_names: string[]
  default_shard_count: number
  max_shard_count: number
  protocol: string
  allowed_domain_suffixes: string[]
}

export interface TunnelLease {
  id: string
  user_id: string
  node_id: string
  game_id: string
  client_wg_ip: string
  server_wg_ip: string
  ports: number[]
  node_public_ip: string
  node_wg_port: number
  dns_server: string
  status: string
  /** 客观实测的中转节点 <-> 房主本地机器隧道内 RTT（毫秒） */
  relay_to_host_ms?: number
  latency_updated_at?: string
  created_at: string
  expires_at: string
}

async function requestJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const resp = await fetch(url, {
    ...init,
    headers: {
      'Content-Type': 'application/json',
      ...(init?.headers ?? {}),
    },
  })
  const payload = await resp.json()
  if (!resp.ok) {
    throw new Error(payload?.message || `HTTP ${resp.status}`)
  }
  return payload as T
}

export async function fetchNodes(): Promise<RelayNode[]> {
  const data = await requestJSON<{ nodes: RelayNode[] }>('/api/v1/nodes')
  return data.nodes ?? []
}

export async function fetchGames(): Promise<GameProfile[]> {
  const data = await requestJSON<{ games: GameProfile[] }>('/api/v1/games')
  return data.games ?? []
}

export async function fetchTunnels(): Promise<TunnelLease[]> {
  const data = await requestJSON<{ tunnels: TunnelLease[] }>('/api/v1/tunnels')
  return data.tunnels ?? []
}

export async function releaseTunnel(tunnelId: string): Promise<void> {
  await requestJSON(`/api/v1/tunnels/${encodeURIComponent(tunnelId)}`, {
    method: 'DELETE',
  })
}

/**
 * 在浏览器侧直接测量“当前用户浏览器 -> 中转节点”的 HTTP/TCP RTT 作为理论参考值。
 * 说明：浏览器无法发送原生 UDP Socket，因此用 1 次连接预热 + 2 次轻量 /ping 请求取最小值，
 * 避开首次 TCP/TLS 握手耗时。后续如升级为 WebRTC UDP 或联动桌面客户端 UDP 测速，可仅替换此函数。
 */
export async function probeRelayTCP(probeUrl: string, timeoutMs = 2500): Promise<number | null> {
  if (!probeUrl) {
    return null
  }
  const sampleOnce = async (): Promise<number> => {
    const controller = new AbortController()
    const timer = window.setTimeout(() => controller.abort(), timeoutMs)
    const sep = probeUrl.includes('?') ? '&' : '?'
    const start = performance.now()
    try {
      const resp = await fetch(`${probeUrl}${sep}_t=${Date.now()}`, {
        method: 'GET',
        mode: 'cors',
        cache: 'no-store',
        signal: controller.signal,
      })
      if (!resp.ok) {
        throw new Error(`HTTP ${resp.status}`)
      }
      await resp.text()
      return Math.max(1, Math.round(performance.now() - start))
    } finally {
      window.clearTimeout(timer)
    }
  }

  try {
    // 预热一次复用 keep-alive 连接，减少 TCP/TLS 建连对 RTT 参考值的干扰
    await sampleOnce()
    const s1 = await sampleOnce()
    const s2 = await sampleOnce()
    return Math.min(s1, s2)
  } catch {
    return null
  }
}
