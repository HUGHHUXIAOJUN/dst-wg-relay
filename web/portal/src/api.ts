export interface AuthUser {
  username: string
  role: 'admin' | 'user'
  enroll_token?: string
  created_at: string
}

export interface AuthResponse {
  token: string
  user: AuthUser
}

export interface NodeTrafficStats {
  source?: string
  interface?: string
  month?: string
  day?: string
  rx_rate_bps?: number
  tx_rate_bps?: number
  day_rx_bytes?: number
  day_tx_bytes?: number
  month_rx_bytes?: number
  month_tx_bytes?: number
  limit_bytes?: number
  exceeded?: boolean
  updated_at?: string
}

export interface GameProfile {
  id: string
  name: string
  description: string
  process_names: string[]
  default_shard_count: number
  max_shard_count: number
  default_ports?: number[]
  require_port_align?: boolean
  protocol: string
  allowed_domain_suffixes: string[]
  allowed_cidrs?: string[]
  built_in?: boolean
}

export interface NodeReachability {
  status?: 'ok' | 'warning' | 'unknown' | string
  summary?: string
  tcp_probe_ok?: boolean
  udp_port_ok?: boolean
  tcp_port_ok?: boolean
  wg_handshake_ok?: boolean
  host_warnings?: string[]
  checked_at?: string
}

export interface RelayNode {
  node_id: string
  agent_version?: string
  name: string
  region: string
  public_ip: string
  port_range_start: number
  port_range_end: number
  max_tunnels: number
  rate_limit_mbps?: number
  allow_tcp?: boolean
  allow_egress?: boolean
  is_private?: boolean
  owner_username?: string
  can_manage?: boolean
  probe_url?: string
  reachability?: NodeReachability
  active_tunnels: number
  online: boolean
  status?: string
  idle_timeout_sec?: number
  client_offline_ttl_sec?: number
  traffic_mode?: string
  monthly_traffic_limit_bytes?: number
  traffic_stats?: NodeTrafficStats
  traffic_exceeded?: boolean
  traffic_reset_pending?: boolean
  custom_templates_enabled?: boolean
  custom_templates_note?: string
  custom_games?: GameProfile[]
  last_seen_at: string
}

export interface ResetNodeTrafficResponse {
  action: 'reset_scheduled' | 'cleaned_offline_node' | string
  node_id: string
  cleaned_tunnels?: number
  traffic_reset_seq?: number
  message: string
}

export interface TunnelLease {
  id: string
  user_id: string
  node_id: string
  game_id: string
  mode?: string
  client_wg_ip: string
  server_wg_ip: string
  ports: number[]
  port_protocols?: string[]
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

const TOKEN_STORAGE_KEY = 'dst_wg_relay_auth_token'

export function getStoredToken(): string {
  return localStorage.getItem(TOKEN_STORAGE_KEY) || ''
}

export function setStoredToken(token: string): void {
  if (!token) {
    localStorage.removeItem(TOKEN_STORAGE_KEY)
  } else {
    localStorage.setItem(TOKEN_STORAGE_KEY, token)
  }
}

async function requestJSON<T>(url: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken()
  const headers: Record<string, string> = {
    'Content-Type': 'application/json',
    ...((init?.headers as Record<string, string>) ?? {}),
  }
  if (token) {
    headers.Authorization = `Bearer ${token}`
  }

  const resp = await fetch(url, { ...init, headers })
  const payload = await resp.json()
  if (!resp.ok) {
    throw new Error(payload?.message || `HTTP ${resp.status}`)
  }
  return payload as T
}

export async function authRegister(username: string, password: string): Promise<AuthResponse> {
  return requestJSON<AuthResponse>('/api/v1/auth/register', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  })
}

export async function authLogin(username: string, password: string): Promise<AuthResponse> {
  return requestJSON<AuthResponse>('/api/v1/auth/login', {
    method: 'POST',
    body: JSON.stringify({ username, password }),
  })
}

export async function fetchMe(): Promise<AuthUser | null> {
  if (!getStoredToken()) {
    return null
  }
  try {
    const data = await requestJSON<{ user: AuthUser }>('/api/v1/auth/me')
    return data.user
  } catch {
    setStoredToken('')
    return null
  }
}

export interface NodesListResponse {
  controlVersion: string
  nodes: RelayNode[]
}

export async function fetchNodes(scope: 'usable' | 'mine' | 'public' = 'usable'): Promise<NodesListResponse> {
  const data = await requestJSON<{ control_version?: string; nodes?: RelayNode[] }>(
    `/api/v1/nodes?scope=${encodeURIComponent(scope)}`,
  )
  return {
    controlVersion: (data.control_version || '').trim(),
    nodes: data.nodes ?? [],
  }
}

export async function fetchGames(): Promise<GameProfile[]> {
  const data = await requestJSON<{ games: GameProfile[] }>('/api/v1/games')
  return data.games ?? []
}

export async function fetchTunnels(): Promise<TunnelLease[]> {
  const data = await requestJSON<{ tunnels: TunnelLease[] }>('/api/v1/tunnels')
  return data.tunnels ?? []
}

export async function releaseNode(nodeId: string): Promise<{ deleted_node: string; kicked_tunnels: number }> {
  return requestJSON<{ deleted_node: string; kicked_tunnels: number }>(
    `/api/v1/nodes/${encodeURIComponent(nodeId)}`,
    { method: 'DELETE' },
  )
}

export async function resetNodeTraffic(nodeId: string): Promise<ResetNodeTrafficResponse> {
  return requestJSON<ResetNodeTrafficResponse>(
    `/api/v1/nodes/${encodeURIComponent(nodeId)}/reset-traffic`,
    { method: 'POST' },
  )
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
    await sampleOnce()
    const s1 = await sampleOnce()
    const s2 = await sampleOnce()
    return Math.min(s1, s2)
  } catch {
    return null
  }
}
