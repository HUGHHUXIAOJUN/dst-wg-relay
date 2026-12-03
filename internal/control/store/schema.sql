-- Control Plane SQLite / PostgreSQL compatible relational schema.
-- Embedded at compile time by SQLiteStore (internal/control/store/sqlite.go).

CREATE TABLE IF NOT EXISTS nodes (
    node_id TEXT PRIMARY KEY,
    instance_id TEXT NOT NULL DEFAULT '',
    name TEXT NOT NULL,
    region TEXT NOT NULL,
    public_ip TEXT NOT NULL,
    wg_port INTEGER NOT NULL,
    wg_public_key TEXT NOT NULL,
    tunnel_cidr TEXT NOT NULL,
    port_range_start INTEGER NOT NULL,
    port_range_end INTEGER NOT NULL,
    max_tunnels INTEGER NOT NULL,
    rate_limit_mbps INTEGER NOT NULL DEFAULT 0,
    allow_tcp INTEGER NOT NULL DEFAULT 0,
    allow_egress INTEGER NOT NULL DEFAULT 0,
    is_private INTEGER NOT NULL DEFAULT 0,
    owner_username TEXT NOT NULL DEFAULT '',
    node_token TEXT NOT NULL DEFAULT '',
    probe_url TEXT NOT NULL DEFAULT '',
    udp_probe_port INTEGER NOT NULL DEFAULT 0,
    reachability_json TEXT NOT NULL DEFAULT '',
    active_tunnels INTEGER NOT NULL DEFAULT 0,
    online INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT '',
    idle_timeout_sec INTEGER NOT NULL DEFAULT 0,
    client_offline_ttl_sec INTEGER NOT NULL DEFAULT 0,
    traffic_mode TEXT NOT NULL DEFAULT '',
    monthly_traffic_limit_bytes INTEGER NOT NULL DEFAULT 0,
    traffic_stats_json TEXT NOT NULL DEFAULT '',
    traffic_exceeded INTEGER NOT NULL DEFAULT 0,
    traffic_reset_seq INTEGER NOT NULL DEFAULT 0,
    traffic_reset_pending INTEGER NOT NULL DEFAULT 0,
    traffic_reset_requested_at TEXT NOT NULL DEFAULT '',
    custom_templates_enabled INTEGER NOT NULL DEFAULT 0,
    custom_templates_note TEXT NOT NULL DEFAULT '',
    custom_games_json TEXT NOT NULL DEFAULT '',
    agent_version TEXT NOT NULL DEFAULT '',
    last_seen_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS tunnels (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(node_id) ON DELETE CASCADE,
    game_id TEXT NOT NULL,
    mode TEXT NOT NULL DEFAULT '',
    session_key TEXT NOT NULL DEFAULT '',
    source_ip TEXT NOT NULL DEFAULT '',
    control_token TEXT NOT NULL DEFAULT '',
    client_public_key TEXT NOT NULL,
    client_wg_ip TEXT NOT NULL,
    server_wg_ip TEXT NOT NULL,
    tunnel_cidr TEXT NOT NULL DEFAULT '',
    ports_json TEXT NOT NULL,
    port_protocols_json TEXT NOT NULL DEFAULT '',
    node_public_ip TEXT NOT NULL DEFAULT '',
    node_wg_port INTEGER NOT NULL DEFAULT 0,
    node_public_key TEXT NOT NULL DEFAULT '',
    dns_server TEXT NOT NULL DEFAULT '',
    status TEXT NOT NULL,
    relay_to_host_ms INTEGER,
    latency_updated_at TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    last_heartbeat_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS revoked_nodes (
    node_id TEXT PRIMARY KEY,
    reason TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS released_instances (
    instance_id TEXT PRIMARY KEY,
    released_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
    username TEXT PRIMARY KEY,
    role TEXT NOT NULL,
    password_hash TEXT NOT NULL,
    enroll_token TEXT NOT NULL UNIQUE,
    created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
    token TEXT PRIMARY KEY,
    username TEXT NOT NULL,
    expires_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS login_guards (
    guard_key TEXT PRIMARY KEY,
    failures INTEGER NOT NULL DEFAULT 0,
    locked_until TEXT NOT NULL DEFAULT '',
    last_failure_at TEXT NOT NULL DEFAULT ''
);

CREATE INDEX IF NOT EXISTS idx_tunnels_node_status ON tunnels(node_id, status);
CREATE INDEX IF NOT EXISTS idx_tunnels_user_status ON tunnels(user_id, status);
CREATE INDEX IF NOT EXISTS idx_tunnels_expires_at ON tunnels(expires_at);
CREATE INDEX IF NOT EXISTS idx_sessions_expires_at ON sessions(expires_at);
CREATE INDEX IF NOT EXISTS idx_users_enroll_token ON users(enroll_token);
