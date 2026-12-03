package store

import (
	"database/sql"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"time"

	_ "modernc.org/sqlite"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
)

//go:embed schema.sql
var schemaSQL string

// SQLiteStore persists Control Plane state in SQLite (WAL mode) while caching an
// atomic in-memory snapshot and writing only changed rows per transaction.
type SQLiteStore struct {
	mu    sync.RWMutex
	db    *sql.DB
	path  string
	state State
}

// NewSQLiteStore opens or creates a SQLite database at dbPath (or ":memory:" for in-memory tests).
func NewSQLiteStore(dbPath string) (*SQLiteStore, error) {
	dsn := dbPath
	if dbPath == "" || dbPath == ":memory:" {
		dsn = ":memory:"
	} else {
		if err := os.MkdirAll(filepath.Dir(dbPath), 0o755); err != nil {
			return nil, fmt.Errorf("create sqlite dir: %w", err)
		}
	}

	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite %q: %w", dbPath, err)
	}
	// Serializing on one connection avoids SQLITE_BUSY under concurrent Go handlers
	// and keeps in-memory tests bound to the same database instance.
	db.SetMaxOpenConns(1)

	for _, pragma := range []string{
		"PRAGMA journal_mode=WAL;",
		"PRAGMA synchronous=NORMAL;",
		"PRAGMA busy_timeout=5000;",
		"PRAGMA foreign_keys=ON;",
	} {
		if _, err := db.Exec(pragma); err != nil {
			_ = db.Close()
			return nil, fmt.Errorf("apply sqlite pragma %q: %w", pragma, err)
		}
	}

	if _, err := db.Exec(schemaSQL); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("init sqlite schema: %w", err)
	}
	if err := ensureSQLiteColumns(db); err != nil {
		_ = db.Close()
		return nil, err
	}

	st, err := loadStateFromSQLite(db)
	if err != nil {
		_ = db.Close()
		return nil, err
	}

	return &SQLiteStore{
		db:    db,
		path:  dbPath,
		state: st,
	}, nil
}

// Close releases the underlying SQLite connection handle cleanly.
func (s *SQLiteStore) Close() error {
	if s.db == nil {
		return nil
	}
	return s.db.Close()
}

// ImportJSONIfEmpty imports legacy JSONStore data when the SQLite store currently has no nodes or users.
func (s *SQLiteStore) ImportJSONIfEmpty(jsonPath string) (bool, error) {
	if jsonPath == "" {
		return false, nil
	}
	if _, err := os.Stat(jsonPath); errors.Is(err, os.ErrNotExist) {
		return false, nil
	}

	cur := s.Snapshot()
	if len(cur.Nodes) > 0 || len(cur.Users) > 0 || len(cur.Tunnels) > 0 {
		return false, nil
	}

	legacy, err := NewJSONStore(jsonPath)
	if err != nil {
		return false, fmt.Errorf("read legacy json store %q: %w", jsonPath, err)
	}
	imported := legacy.Snapshot()
	if len(imported.Nodes) == 0 && len(imported.Users) == 0 && len(imported.Tunnels) == 0 && len(imported.RevokedNodes) == 0 {
		return false, nil
	}
	if err := s.Update(func(st *State) error {
		*st = imported
		return nil
	}); err != nil {
		return false, err
	}
	return true, nil
}

// Snapshot returns an isolated deep copy of current state.
func (s *SQLiteStore) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneState(s.state)
}

// Update executes fn against a draft State and persists only changed rows atomically in SQLite.
func (s *SQLiteStore) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	draft := cloneState(s.state)
	if err := fn(&draft); err != nil {
		return err
	}
	initEmptyMaps(&draft)
	rebuildEnrollTokensLocked(&draft)

	if err := applySQLiteDiff(s.db, s.state, draft); err != nil {
		return err
	}
	s.state = draft
	return nil
}

func rebuildEnrollTokensLocked(st *State) {
	if len(st.Users) == 0 {
		return
	}
	if st.EnrollTokens == nil {
		st.EnrollTokens = make(map[string]string, len(st.Users))
	}
	for _, u := range st.Users {
		if u.EnrollToken != "" {
			st.EnrollTokens[u.EnrollToken] = u.Username
		}
	}
}

func loadStateFromSQLite(db *sql.DB) (State, error) {
	st := State{
		Nodes:             make(map[string]proto.NodeRecord),
		Tunnels:           make(map[string]proto.TunnelLease),
		RevokedNodes:      make(map[string]string),
		ReleasedInstances: make(map[string]time.Time),
		Users:             make(map[string]UserRecord),
		Sessions:          make(map[string]SessionRecord),
		EnrollTokens:      make(map[string]string),
		LoginGuards:       make(map[string]LoginGuardRecord),
	}

	if err := loadNodesSQL(db, st.Nodes); err != nil {
		return State{}, err
	}
	if err := loadTunnelsSQL(db, st.Tunnels); err != nil {
		return State{}, err
	}
	if err := loadRevokedSQL(db, st.RevokedNodes); err != nil {
		return State{}, err
	}
	if err := loadReleasedSQL(db, st.ReleasedInstances); err != nil {
		return State{}, err
	}
	if err := loadUsersSQL(db, st.Users, st.EnrollTokens); err != nil {
		return State{}, err
	}
	if err := loadSessionsSQL(db, st.Sessions); err != nil {
		return State{}, err
	}
	if err := loadGuardsSQL(db, st.LoginGuards); err != nil {
		return State{}, err
	}
	return st, nil
}

func loadNodesSQL(db *sql.DB, dst map[string]proto.NodeRecord) error {
	rows, err := db.Query(`SELECT
		node_id, instance_id, name, region, public_ip, wg_port, wg_public_key, tunnel_cidr,
		port_range_start, port_range_end, max_tunnels, rate_limit_mbps, allow_tcp, allow_egress, is_private,
		owner_username, node_token, probe_url, udp_probe_port, reachability_json,
		active_tunnels, online, status, idle_timeout_sec, client_offline_ttl_sec,
		traffic_mode, monthly_traffic_limit_bytes, traffic_stats_json, traffic_exceeded,
		traffic_reset_seq, traffic_reset_pending, traffic_reset_requested_at,
		custom_templates_enabled, custom_templates_note, custom_games_json, agent_version, last_seen_at
	FROM nodes`)
	if err != nil {
		return fmt.Errorf("query nodes: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var n proto.NodeRecord
		var wgPort, portStart, portEnd, udpPort, allowTCP, allowEgress, isPriv, online, trExceeded, trResetPending, customEnabled int
		var reachJSON, trJSON, trReqAt, customGamesJSON, lastSeenStr string
		if err := rows.Scan(
			&n.NodeID, &n.InstanceID, &n.Name, &n.Region, &n.PublicIP, &wgPort, &n.WGPublicKey, &n.TunnelCIDR,
			&portStart, &portEnd, &n.MaxTunnels, &n.RateLimitMbps, &allowTCP, &allowEgress, &isPriv,
			&n.OwnerUsername, &n.NodeToken, &n.ProbeURL, &udpPort, &reachJSON,
			&n.ActiveTunnels, &online, &n.Status, &n.IdleTimeoutSec, &n.ClientOfflineTTLSec,
			&n.TrafficMode, &n.MonthlyTrafficLimitBytes, &trJSON, &trExceeded,
			&n.TrafficResetSeq, &trResetPending, &trReqAt,
			&customEnabled, &n.CustomTemplatesNote, &customGamesJSON, &n.AgentVersion, &lastSeenStr,
		); err != nil {
			return fmt.Errorf("scan node: %w", err)
		}
		n.WGPort = uint16(wgPort)
		n.PortRangeStart = uint16(portStart)
		n.PortRangeEnd = uint16(portEnd)
		n.UDPProbePort = uint16(udpPort)
		n.AllowTCP = allowTCP != 0
		n.AllowEgress = allowEgress != 0
		n.IsPrivate = isPriv != 0
		n.Online = online != 0
		n.TrafficExceeded = trExceeded != 0
		n.TrafficResetPending = trResetPending != 0
		n.CustomTemplatesEnabled = customEnabled != 0
		n.LastSeenAt = parseTimeRFC3339(lastSeenStr)
		if trReqAt != "" {
			t := parseTimeRFC3339(trReqAt)
			if !t.IsZero() {
				n.TrafficResetRequestedAt = &t
			}
		}
		if reachJSON != "" {
			var r proto.NodeReachability
			if json.Unmarshal([]byte(reachJSON), &r) == nil {
				n.Reachability = &r
			}
		}
		if trJSON != "" {
			var ts proto.NodeTrafficStats
			if json.Unmarshal([]byte(trJSON), &ts) == nil {
				n.TrafficStats = &ts
			}
		}
		if customGamesJSON != "" {
			var cg []gamespec.Spec
			if json.Unmarshal([]byte(customGamesJSON), &cg) == nil {
				n.CustomGames = cg
			}
		}
		dst[n.NodeID] = n
	}
	return rows.Err()
}

func loadTunnelsSQL(db *sql.DB, dst map[string]proto.TunnelLease) error {
	rows, err := db.Query(`SELECT
		id, user_id, node_id, game_id, mode, session_key, source_ip, control_token,
		client_public_key, client_wg_ip, server_wg_ip, tunnel_cidr, ports_json, port_protocols_json,
		node_public_ip, node_wg_port, node_public_key, dns_server, status,
		relay_to_host_ms, latency_updated_at, created_at, expires_at, last_heartbeat_at
	FROM tunnels`)
	if err != nil {
		return fmt.Errorf("query tunnels: %w", err)
	}
	defer rows.Close()

	for rows.Next() {
		var tun proto.TunnelLease
		var portsJSON, portProtosJSON, statusStr, latUpdStr, createdStr, expiresStr, hbStr string
		var wgPort int
		var relayMS sql.NullInt64
		if err := rows.Scan(
			&tun.ID, &tun.UserID, &tun.NodeID, &tun.GameID, &tun.Mode, &tun.SessionKey, &tun.SourceIP, &tun.ControlToken,
			&tun.ClientPublicKey, &tun.ClientWGIP, &tun.ServerWGIP, &tun.TunnelCIDR, &portsJSON, &portProtosJSON,
			&tun.NodePublicIP, &wgPort, &tun.NodePublicKey, &tun.DNSServer, &statusStr,
			&relayMS, &latUpdStr, &createdStr, &expiresStr, &hbStr,
		); err != nil {
			return fmt.Errorf("scan tunnel: %w", err)
		}
		tun.NodeWGPort = uint16(wgPort)
		tun.Status = proto.TunnelStatus(statusStr)
		if portsJSON != "" {
			_ = json.Unmarshal([]byte(portsJSON), &tun.Ports)
		}
		if portProtosJSON != "" {
			_ = json.Unmarshal([]byte(portProtosJSON), &tun.PortProtocols)
		}
		if relayMS.Valid {
			v := int(relayMS.Int64)
			tun.RelayToHostMS = &v
		}
		if latUpdStr != "" {
			t := parseTimeRFC3339(latUpdStr)
			if !t.IsZero() {
				tun.LatencyUpdatedAt = &t
			}
		}
		tun.CreatedAt = parseTimeRFC3339(createdStr)
		tun.ExpiresAt = parseTimeRFC3339(expiresStr)
		tun.LastHeartbeatAt = parseTimeRFC3339(hbStr)
		dst[tun.ID] = tun
	}
	return rows.Err()
}

func loadRevokedSQL(db *sql.DB, dst map[string]string) error {
	rows, err := db.Query(`SELECT node_id, reason FROM revoked_nodes`)
	if err != nil {
		return fmt.Errorf("query revoked_nodes: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, reason string
		if err := rows.Scan(&id, &reason); err != nil {
			return err
		}
		dst[id] = reason
	}
	return rows.Err()
}

func loadReleasedSQL(db *sql.DB, dst map[string]time.Time) error {
	rows, err := db.Query(`SELECT instance_id, released_at FROM released_instances`)
	if err != nil {
		return fmt.Errorf("query released_instances: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var id, ts string
		if err := rows.Scan(&id, &ts); err != nil {
			return err
		}
		dst[id] = parseTimeRFC3339(ts)
	}
	return rows.Err()
}

func loadUsersSQL(db *sql.DB, users map[string]UserRecord, enrolls map[string]string) error {
	rows, err := db.Query(`SELECT username, role, password_hash, enroll_token, created_at FROM users`)
	if err != nil {
		return fmt.Errorf("query users: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var u UserRecord
		var ts string
		if err := rows.Scan(&u.Username, &u.Role, &u.PasswordHash, &u.EnrollToken, &ts); err != nil {
			return err
		}
		u.CreatedAt = parseTimeRFC3339(ts)
		users[u.Username] = u
		if u.EnrollToken != "" {
			enrolls[u.EnrollToken] = u.Username
		}
	}
	return rows.Err()
}

func loadSessionsSQL(db *sql.DB, dst map[string]SessionRecord) error {
	rows, err := db.Query(`SELECT token, username, expires_at FROM sessions`)
	if err != nil {
		return fmt.Errorf("query sessions: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var sess SessionRecord
		var ts string
		if err := rows.Scan(&sess.Token, &sess.Username, &ts); err != nil {
			return err
		}
		sess.ExpiresAt = parseTimeRFC3339(ts)
		dst[sess.Token] = sess
	}
	return rows.Err()
}

func loadGuardsSQL(db *sql.DB, dst map[string]LoginGuardRecord) error {
	rows, err := db.Query(`SELECT guard_key, failures, locked_until, last_failure_at FROM login_guards`)
	if err != nil {
		return fmt.Errorf("query login_guards: %w", err)
	}
	defer rows.Close()
	for rows.Next() {
		var g LoginGuardRecord
		var lockStr, failStr string
		if err := rows.Scan(&g.Key, &g.Failures, &lockStr, &failStr); err != nil {
			return err
		}
		g.LockedUntil = parseTimeRFC3339(lockStr)
		g.LastFailureAt = parseTimeRFC3339(failStr)
		dst[g.Key] = g
	}
	return rows.Err()
}

func applySQLiteDiff(db *sql.DB, prev, next State) error {
	if !stateChanged(prev, next) {
		return nil
	}
	tx, err := db.Begin()
	if err != nil {
		return fmt.Errorf("begin sqlite tx: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	// Delete removed tunnels BEFORE deleting parent nodes to respect foreign keys cleanly.
	for id := range prev.Tunnels {
		if _, ok := next.Tunnels[id]; !ok {
			if _, err := tx.Exec(`DELETE FROM tunnels WHERE id = ?`, id); err != nil {
				return err
			}
		}
	}
	for id := range prev.Nodes {
		if _, ok := next.Nodes[id]; !ok {
			if _, err := tx.Exec(`DELETE FROM nodes WHERE node_id = ?`, id); err != nil {
				return err
			}
		}
	}

	for id, n := range next.Nodes {
		old, existed := prev.Nodes[id]
		if existed && reflect.DeepEqual(old, n) {
			continue
		}
		if err := upsertNodeSQL(tx, n); err != nil {
			return err
		}
	}
	for id, tun := range next.Tunnels {
		old, existed := prev.Tunnels[id]
		if existed && reflect.DeepEqual(old, tun) {
			continue
		}
		if err := upsertTunnelSQL(tx, tun); err != nil {
			return err
		}
	}

	if err := syncRevokedSQL(tx, prev.RevokedNodes, next.RevokedNodes); err != nil {
		return err
	}
	if err := syncReleasedSQL(tx, prev.ReleasedInstances, next.ReleasedInstances); err != nil {
		return err
	}
	if err := syncUsersSQL(tx, prev.Users, next.Users); err != nil {
		return err
	}
	if err := syncSessionsSQL(tx, prev.Sessions, next.Sessions); err != nil {
		return err
	}
	if err := syncGuardsSQL(tx, prev.LoginGuards, next.LoginGuards); err != nil {
		return err
	}

	return tx.Commit()
}

func stateChanged(a, b State) bool {
	return !reflect.DeepEqual(a, b)
}

func upsertNodeSQL(tx *sql.Tx, n proto.NodeRecord) error {
	reachJSON := marshalOptionalJSON(n.Reachability)
	trJSON := marshalOptionalJSON(n.TrafficStats)
	cgJSON := marshalOptionalJSON(n.CustomGames)
	trReqAt := ""
	if n.TrafficResetRequestedAt != nil {
		trReqAt = formatTimeRFC3339(*n.TrafficResetRequestedAt)
	}
	_, err := tx.Exec(`INSERT INTO nodes (
		node_id, instance_id, name, region, public_ip, wg_port, wg_public_key, tunnel_cidr,
		port_range_start, port_range_end, max_tunnels, rate_limit_mbps, allow_tcp, allow_egress, is_private,
		owner_username, node_token, probe_url, udp_probe_port, reachability_json,
		active_tunnels, online, status, idle_timeout_sec, client_offline_ttl_sec,
		traffic_mode, monthly_traffic_limit_bytes, traffic_stats_json, traffic_exceeded,
		traffic_reset_seq, traffic_reset_pending, traffic_reset_requested_at,
		custom_templates_enabled, custom_templates_note, custom_games_json, agent_version, last_seen_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(node_id) DO UPDATE SET
		instance_id=excluded.instance_id,
		name=excluded.name,
		region=excluded.region,
		public_ip=excluded.public_ip,
		wg_port=excluded.wg_port,
		wg_public_key=excluded.wg_public_key,
		tunnel_cidr=excluded.tunnel_cidr,
		port_range_start=excluded.port_range_start,
		port_range_end=excluded.port_range_end,
		max_tunnels=excluded.max_tunnels,
		rate_limit_mbps=excluded.rate_limit_mbps,
		allow_tcp=excluded.allow_tcp,
		allow_egress=excluded.allow_egress,
		is_private=excluded.is_private,
		owner_username=excluded.owner_username,
		node_token=excluded.node_token,
		probe_url=excluded.probe_url,
		udp_probe_port=excluded.udp_probe_port,
		reachability_json=excluded.reachability_json,
		active_tunnels=excluded.active_tunnels,
		online=excluded.online,
		status=excluded.status,
		idle_timeout_sec=excluded.idle_timeout_sec,
		client_offline_ttl_sec=excluded.client_offline_ttl_sec,
		traffic_mode=excluded.traffic_mode,
		monthly_traffic_limit_bytes=excluded.monthly_traffic_limit_bytes,
		traffic_stats_json=excluded.traffic_stats_json,
		traffic_exceeded=excluded.traffic_exceeded,
		traffic_reset_seq=excluded.traffic_reset_seq,
		traffic_reset_pending=excluded.traffic_reset_pending,
		traffic_reset_requested_at=excluded.traffic_reset_requested_at,
		custom_templates_enabled=excluded.custom_templates_enabled,
		custom_templates_note=excluded.custom_templates_note,
		custom_games_json=excluded.custom_games_json,
		agent_version=excluded.agent_version,
		last_seen_at=excluded.last_seen_at`,
		n.NodeID, n.InstanceID, n.Name, n.Region, n.PublicIP, int(n.WGPort), n.WGPublicKey, n.TunnelCIDR,
		int(n.PortRangeStart), int(n.PortRangeEnd), n.MaxTunnels, n.RateLimitMbps, boolToInt(n.AllowTCP), boolToInt(n.AllowEgress), boolToInt(n.IsPrivate),
		n.OwnerUsername, n.NodeToken, n.ProbeURL, int(n.UDPProbePort), reachJSON,
		n.ActiveTunnels, boolToInt(n.Online), n.Status, n.IdleTimeoutSec, n.ClientOfflineTTLSec,
		n.TrafficMode, n.MonthlyTrafficLimitBytes, trJSON, boolToInt(n.TrafficExceeded),
		n.TrafficResetSeq, boolToInt(n.TrafficResetPending), trReqAt,
		boolToInt(n.CustomTemplatesEnabled), n.CustomTemplatesNote, cgJSON, n.AgentVersion, formatTimeRFC3339(n.LastSeenAt),
	)
	return err
}

func upsertTunnelSQL(tx *sql.Tx, tun proto.TunnelLease) error {
	portsJSON, err := json.Marshal(tun.Ports)
	if err != nil {
		return err
	}
	portProtosJSON := marshalOptionalJSON(tun.PortProtocols)
	var relayMS sql.NullInt64
	if tun.RelayToHostMS != nil {
		relayMS = sql.NullInt64{Int64: int64(*tun.RelayToHostMS), Valid: true}
	}
	latUpdStr := ""
	if tun.LatencyUpdatedAt != nil {
		latUpdStr = formatTimeRFC3339(*tun.LatencyUpdatedAt)
	}
	_, err = tx.Exec(`INSERT INTO tunnels (
		id, user_id, node_id, game_id, mode, session_key, source_ip, control_token,
		client_public_key, client_wg_ip, server_wg_ip, tunnel_cidr, ports_json, port_protocols_json,
		node_public_ip, node_wg_port, node_public_key, dns_server, status,
		relay_to_host_ms, latency_updated_at, created_at, expires_at, last_heartbeat_at
	) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	ON CONFLICT(id) DO UPDATE SET
		user_id=excluded.user_id,
		node_id=excluded.node_id,
		game_id=excluded.game_id,
		mode=excluded.mode,
		session_key=excluded.session_key,
		source_ip=excluded.source_ip,
		control_token=excluded.control_token,
		client_public_key=excluded.client_public_key,
		client_wg_ip=excluded.client_wg_ip,
		server_wg_ip=excluded.server_wg_ip,
		tunnel_cidr=excluded.tunnel_cidr,
		ports_json=excluded.ports_json,
		port_protocols_json=excluded.port_protocols_json,
		node_public_ip=excluded.node_public_ip,
		node_wg_port=excluded.node_wg_port,
		node_public_key=excluded.node_public_key,
		dns_server=excluded.dns_server,
		status=excluded.status,
		relay_to_host_ms=excluded.relay_to_host_ms,
		latency_updated_at=excluded.latency_updated_at,
		created_at=excluded.created_at,
		expires_at=excluded.expires_at,
		last_heartbeat_at=excluded.last_heartbeat_at`,
		tun.ID, tun.UserID, tun.NodeID, tun.GameID, tun.Mode, tun.SessionKey, tun.SourceIP, tun.ControlToken,
		tun.ClientPublicKey, tun.ClientWGIP, tun.ServerWGIP, tun.TunnelCIDR, string(portsJSON), portProtosJSON,
		tun.NodePublicIP, int(tun.NodeWGPort), tun.NodePublicKey, tun.DNSServer, string(tun.Status),
		relayMS, latUpdStr, formatTimeRFC3339(tun.CreatedAt), formatTimeRFC3339(tun.ExpiresAt), formatTimeRFC3339(tun.LastHeartbeatAt),
	)
	return err
}

func ensureSQLiteColumns(db *sql.DB) error {
	migrations := []struct {
		table string
		col   string
		ddl   string
	}{
		{"nodes", "allow_tcp", "ALTER TABLE nodes ADD COLUMN allow_tcp INTEGER NOT NULL DEFAULT 0;"},
		{"nodes", "allow_egress", "ALTER TABLE nodes ADD COLUMN allow_egress INTEGER NOT NULL DEFAULT 0;"},
		{"nodes", "agent_version", "ALTER TABLE nodes ADD COLUMN agent_version TEXT NOT NULL DEFAULT '';"},
		{"tunnels", "mode", "ALTER TABLE tunnels ADD COLUMN mode TEXT NOT NULL DEFAULT '';"},
		{"tunnels", "port_protocols_json", "ALTER TABLE tunnels ADD COLUMN port_protocols_json TEXT NOT NULL DEFAULT '';"},
	}
	for _, m := range migrations {
		rows, err := db.Query("PRAGMA table_info(" + m.table + ");")
		if err != nil {
			return fmt.Errorf("inspect sqlite columns for %s: %w", m.table, err)
		}
		found := false
		for rows.Next() {
			var cid int
			var name, ctype string
			var notNull, pk int
			var dflt sql.NullString
			if scanErr := rows.Scan(&cid, &name, &ctype, &notNull, &dflt, &pk); scanErr == nil && name == m.col {
				found = true
			}
		}
		_ = rows.Close()
		if !found {
			if _, execErr := db.Exec(m.ddl); execErr != nil {
				return fmt.Errorf("migrate sqlite column %s.%s: %w", m.table, m.col, execErr)
			}
		}
	}
	return nil
}

func syncRevokedSQL(tx *sql.Tx, prev, next map[string]string) error {
	for id := range prev {
		if _, ok := next[id]; !ok {
			if _, err := tx.Exec(`DELETE FROM revoked_nodes WHERE node_id = ?`, id); err != nil {
				return err
			}
		}
	}
	for id, reason := range next {
		if old, ok := prev[id]; ok && old == reason {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO revoked_nodes(node_id, reason) VALUES(?, ?) ON CONFLICT(node_id) DO UPDATE SET reason=excluded.reason`, id, reason); err != nil {
			return err
		}
	}
	return nil
}

func syncReleasedSQL(tx *sql.Tx, prev, next map[string]time.Time) error {
	for id := range prev {
		if _, ok := next[id]; !ok {
			if _, err := tx.Exec(`DELETE FROM released_instances WHERE instance_id = ?`, id); err != nil {
				return err
			}
		}
	}
	for id, ts := range next {
		if old, ok := prev[id]; ok && old.Equal(ts) {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO released_instances(instance_id, released_at) VALUES(?, ?) ON CONFLICT(instance_id) DO UPDATE SET released_at=excluded.released_at`, id, formatTimeRFC3339(ts)); err != nil {
			return err
		}
	}
	return nil
}

func syncUsersSQL(tx *sql.Tx, prev, next map[string]UserRecord) error {
	for name := range prev {
		if _, ok := next[name]; !ok {
			if _, err := tx.Exec(`DELETE FROM users WHERE username = ?`, name); err != nil {
				return err
			}
		}
	}
	for name, u := range next {
		if old, ok := prev[name]; ok && old == u {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO users(username, role, password_hash, enroll_token, created_at) VALUES(?, ?, ?, ?, ?) ON CONFLICT(username) DO UPDATE SET role=excluded.role, password_hash=excluded.password_hash, enroll_token=excluded.enroll_token`,
			u.Username, u.Role, u.PasswordHash, u.EnrollToken, formatTimeRFC3339(u.CreatedAt)); err != nil {
			return err
		}
	}
	return nil
}

func syncSessionsSQL(tx *sql.Tx, prev, next map[string]SessionRecord) error {
	for tok := range prev {
		if _, ok := next[tok]; !ok {
			if _, err := tx.Exec(`DELETE FROM sessions WHERE token = ?`, tok); err != nil {
				return err
			}
		}
	}
	for tok, sess := range next {
		if old, ok := prev[tok]; ok && old == sess {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO sessions(token, username, expires_at) VALUES(?, ?, ?) ON CONFLICT(token) DO UPDATE SET username=excluded.username, expires_at=excluded.expires_at`,
			sess.Token, sess.Username, formatTimeRFC3339(sess.ExpiresAt)); err != nil {
			return err
		}
	}
	return nil
}

func syncGuardsSQL(tx *sql.Tx, prev, next map[string]LoginGuardRecord) error {
	for k := range prev {
		if _, ok := next[k]; !ok {
			if _, err := tx.Exec(`DELETE FROM login_guards WHERE guard_key = ?`, k); err != nil {
				return err
			}
		}
	}
	for k, g := range next {
		if old, ok := prev[k]; ok && old == g {
			continue
		}
		if _, err := tx.Exec(`INSERT INTO login_guards(guard_key, failures, locked_until, last_failure_at) VALUES(?, ?, ?, ?) ON CONFLICT(guard_key) DO UPDATE SET failures=excluded.failures, locked_until=excluded.locked_until, last_failure_at=excluded.last_failure_at`,
			g.Key, g.Failures, formatTimeRFC3339(g.LockedUntil), formatTimeRFC3339(g.LastFailureAt)); err != nil {
			return err
		}
	}
	return nil
}

func marshalOptionalJSON(v any) string {
	rv := reflect.ValueOf(v)
	if !rv.IsValid() || ((rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Slice || rv.Kind() == reflect.Map) && rv.IsNil()) {
		return ""
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return ""
	}
	return string(raw)
}

func formatTimeRFC3339(t time.Time) string {
	if t.IsZero() {
		return ""
	}
	return t.UTC().Format(time.RFC3339Nano)
}

func parseTimeRFC3339(s string) time.Time {
	if s == "" {
		return time.Time{}
	}
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, _ = time.Parse(time.RFC3339, s)
	}
	return t.UTC()
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
