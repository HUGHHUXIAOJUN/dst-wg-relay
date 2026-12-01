export interface RelayNode {
  node_id: string
  name: string
  region: string
  public_ip: string
  port_range_start: number
  port_range_end: number
  max_tunnels: number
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
