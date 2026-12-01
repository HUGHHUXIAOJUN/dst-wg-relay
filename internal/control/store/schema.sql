-- Reference relational schema for migrating from JSONStore to SQLite / PostgreSQL in Milestone 3.

CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    region TEXT NOT NULL,
    public_ip TEXT NOT NULL,
    wg_port INTEGER NOT NULL,
    wg_public_key TEXT NOT NULL,
    tunnel_cidr TEXT NOT NULL,
    port_range_start INTEGER NOT NULL,
    port_range_end INTEGER NOT NULL,
    max_tunnels INTEGER NOT NULL,
    last_seen_at TIMESTAMP NOT NULL
);

CREATE TABLE IF NOT EXISTS tunnels (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(node_id) ON DELETE CASCADE,
    game_id TEXT NOT NULL,
    client_public_key TEXT NOT NULL,
    client_wg_ip TEXT NOT NULL,
    server_wg_ip TEXT NOT NULL,
    ports_json TEXT NOT NULL,
    status TEXT NOT NULL,
    created_at TIMESTAMP NOT NULL,
    expires_at TIMESTAMP NOT NULL,
    last_heartbeat_at TIMESTAMP NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_tunnels_node_status ON tunnels(node_id, status);
CREATE INDEX IF NOT EXISTS idx_tunnels_user_status ON tunnels(user_id, status);
CREATE INDEX IF NOT EXISTS idx_tunnels_expires_at ON tunnels(expires_at);
