// Package store provides transactional state persistence for control-server.
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"sync"
	"time"

	"dst-wg-relay/internal/pkg/proto"
)

// UserRecord stores a registered web user (for submitting/managing private or public relay nodes).
type UserRecord struct {
	Username     string    `json:"username"`
	Role         string    `json:"role"` // "admin" or "user"
	PasswordHash string    `json:"password_hash"`
	EnrollToken  string    `json:"enroll_token"`
	CreatedAt    time.Time `json:"created_at"`
}

// SessionRecord stores an active web login session token.
type SessionRecord struct {
	Token     string    `json:"token"`
	Username  string    `json:"username"`
	ExpiresAt time.Time `json:"expires_at"`
}

// LoginGuardRecord tracks consecutive wrong login attempts for a normalized username.
type LoginGuardRecord struct {
	Key           string    `json:"key"`
	Failures      int       `json:"failures"`
	LockedUntil   time.Time `json:"locked_until,omitempty"`
	LastFailureAt time.Time `json:"last_failure_at,omitempty"`
}

// State represents the complete persisted control plane snapshot.
type State struct {
	Nodes             map[string]proto.NodeRecord  `json:"nodes"`
	Tunnels           map[string]proto.TunnelLease `json:"tunnels"`
	RevokedNodes      map[string]string            `json:"revoked_nodes,omitempty"`
	ReleasedInstances map[string]time.Time         `json:"released_instances,omitempty"`
	Users             map[string]UserRecord        `json:"users,omitempty"`
	Sessions          map[string]SessionRecord     `json:"sessions,omitempty"`
	EnrollTokens      map[string]string            `json:"enroll_tokens,omitempty"` // enroll_token -> username
	LoginGuards       map[string]LoginGuardRecord  `json:"login_guards,omitempty"`
}

// Store defines atomic read/modify transactions over control plane state.
type Store interface {
	Snapshot() State
	Update(fn func(s *State) error) error
}

// JSONStore persists control state in memory and optionally flushes atomically to a JSON file.
type JSONStore struct {
	mu    sync.RWMutex
	path  string
	state State
}

// NewJSONStore opens or initializes a JSON-backed store. An empty path keeps state memory-only.
func NewJSONStore(path string) (*JSONStore, error) {
	s := &JSONStore{
		path: path,
		state: State{
			Nodes:             make(map[string]proto.NodeRecord),
			Tunnels:           make(map[string]proto.TunnelLease),
			RevokedNodes:      make(map[string]string),
			ReleasedInstances: make(map[string]time.Time),
			Users:             make(map[string]UserRecord),
			Sessions:          make(map[string]SessionRecord),
			EnrollTokens:      make(map[string]string),
			LoginGuards:       make(map[string]LoginGuardRecord),
		},
	}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read store file: %w", err)
	}
	if len(data) == 0 {
		return s, nil
	}
	var loaded State
	if err := json.Unmarshal(data, &loaded); err != nil {
		return nil, fmt.Errorf("parse store json: %w", err)
	}
	initEmptyMaps(&loaded)
	for id, tun := range loaded.Tunnels {
		if tun.Ports != nil {
			portsCopy := make([]uint16, len(tun.Ports))
			copy(portsCopy, tun.Ports)
			tun.Ports = portsCopy
			loaded.Tunnels[id] = tun
		}
	}
	s.state = loaded
	return s, nil
}

// Snapshot returns an isolated deep copy of current state.
func (s *JSONStore) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return cloneState(s.state)
}

// Update executes fn against an isolated draft state and commits atomically on success.
func (s *JSONStore) Update(fn func(st *State) error) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	draft := cloneState(s.state)
	if err := fn(&draft); err != nil {
		return err
	}
	if s.path != "" {
		if err := writeJSONAtomic(s.path, draft); err != nil {
			return err
		}
	}
	s.state = draft
	return nil
}

func initEmptyMaps(st *State) {
	if st.Nodes == nil {
		st.Nodes = make(map[string]proto.NodeRecord)
	}
	if st.Tunnels == nil {
		st.Tunnels = make(map[string]proto.TunnelLease)
	}
	if st.RevokedNodes == nil {
		st.RevokedNodes = make(map[string]string)
	}
	if st.ReleasedInstances == nil {
		st.ReleasedInstances = make(map[string]time.Time)
	}
	if st.Users == nil {
		st.Users = make(map[string]UserRecord)
	}
	if st.Sessions == nil {
		st.Sessions = make(map[string]SessionRecord)
	}
	if st.EnrollTokens == nil {
		st.EnrollTokens = make(map[string]string)
	}
	if st.LoginGuards == nil {
		st.LoginGuards = make(map[string]LoginGuardRecord)
	}
}

func cloneState(src State) State {
	out := State{
		Nodes:             make(map[string]proto.NodeRecord, len(src.Nodes)),
		Tunnels:           make(map[string]proto.TunnelLease, len(src.Tunnels)),
		RevokedNodes:      maps.Clone(src.RevokedNodes),
		ReleasedInstances: maps.Clone(src.ReleasedInstances),
		Users:             maps.Clone(src.Users),
		Sessions:          maps.Clone(src.Sessions),
		EnrollTokens:      maps.Clone(src.EnrollTokens),
		LoginGuards:       maps.Clone(src.LoginGuards),
	}
	initEmptyMaps(&out)
	for k, n := range src.Nodes {
		out.Nodes[k] = n.Clone()
	}
	for k, v := range src.Tunnels {
		if v.Ports != nil {
			portsCopy := make([]uint16, len(v.Ports))
			copy(portsCopy, v.Ports)
			v.Ports = portsCopy
		}
		if v.PortProtocols != nil {
			protoCopy := make([]string, len(v.PortProtocols))
			copy(protoCopy, v.PortProtocols)
			v.PortProtocols = protoCopy
		}
		if v.RelayToHostMS != nil {
			ms := *v.RelayToHostMS
			v.RelayToHostMS = &ms
		}
		if v.LatencyUpdatedAt != nil {
			ts := *v.LatencyUpdatedAt
			v.LatencyUpdatedAt = &ts
		}
		out.Tunnels[k] = v
	}
	return out
}

func writeJSONAtomic(path string, st State) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return fmt.Errorf("create store dir: %w", err)
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal state: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".state-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp state file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()

	if _, err := tmp.Write(raw); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp state file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp state file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("replace state file: %w", err)
	}
	cleanup = false
	return nil
}
