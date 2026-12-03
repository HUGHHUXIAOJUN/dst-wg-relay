// Package server exposes the Control Plane HTTP API, user auth endpoints,
// and optional static web portal hosting.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/control/auth"
	"dst-wg-relay/internal/pkg/buildinfo"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/pushrpc"
)

// Options configures the Control Plane HTTP server.
type Options struct {
	Version                 string
	AdminToken              string
	Auth                    *auth.Service
	TrustProxy              bool
	StaticFS                fs.FS
	EnableReachabilityProbe bool
	ReachabilityProbeFn     ReachabilityProbeFn
	ProbeInterval           time.Duration
	NowFn                   func() time.Time
}

// Server serves HTTP endpoints for relay agents, host clients, and the web portal.
type Server struct {
	version       string
	alloc         *allocator.Service
	authSvc       *auth.Service
	adminToken    string
	trustProxy    bool
	staticFS      fs.FS
	pushHub       *pushrpc.Hub
	enableProbe   bool
	probeFn       ReachabilityProbeFn
	probeInterval time.Duration
	probeMu       sync.Mutex
	probeInFlight map[string]struct{}
	nowFn         func() time.Time
	mux           *http.ServeMux
}

// New constructs a configured HTTP handler for Control Plane APIs and active gRPC push.
func New(alloc *allocator.Service, opts Options) *Server {
	version := strings.TrimSpace(opts.Version)
	if version == "" {
		version = buildinfo.Current()
	}
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	probeFn := opts.ReachabilityProbeFn
	if probeFn == nil && opts.EnableReachabilityProbe {
		probeFn = DefaultNodeReachabilityProbe
	}
	probeInterval := opts.ProbeInterval
	if probeInterval <= 0 {
		probeInterval = defaultReachabilityInterval
	}
	s := &Server{
		version:       version,
		alloc:         alloc,
		authSvc:       opts.Auth,
		adminToken:    opts.AdminToken,
		trustProxy:    opts.TrustProxy,
		staticFS:      opts.StaticFS,
		pushHub:       pushrpc.NewHub(),
		enableProbe:   opts.EnableReachabilityProbe || opts.ReachabilityProbeFn != nil,
		probeFn:       probeFn,
		probeInterval: probeInterval,
		probeInFlight: make(map[string]struct{}),
		nowFn:         nowFn,
		mux:           http.NewServeMux(),
	}
	alloc.SetEventSink(func(ev allocator.NodeEvent) {
		s.pushHub.Publish(pushrpc.NodePushEvent{
			Type:            ev.Type,
			NodeID:          ev.NodeID,
			InstanceID:      ev.InstanceID,
			TunnelID:        ev.TunnelID,
			TrafficResetSeq: ev.TrafficResetSeq,
			Reason:          ev.Reason,
			Snapshot:        ev.Snapshot,
			SentAt:          s.nowFn().UTC(),
		})
	})
	s.registerRoutes()
	return s
}

// Handler returns the root http.Handler with CORS middleware applied.
func (s *Server) Handler() http.Handler {
	return withCORS(s.mux)
}

func (s *Server) registerRoutes() {
	s.mux.HandleFunc("GET /healthz", s.handleHealth)
	s.mux.HandleFunc("GET /api/v1/games", s.handleListGames)

	// Portal account auth endpoints (for node contributors & admin).
	s.mux.HandleFunc("POST /api/v1/auth/register", s.handleAuthRegister)
	s.mux.HandleFunc("POST /api/v1/auth/login", s.handleAuthLogin)
	s.mux.HandleFunc("GET /api/v1/auth/me", s.handleAuthMe)

	// Relay node lifecycle endpoints.
	s.mux.HandleFunc("GET /api/v1/nodes", s.handleListNodes)
	s.mux.HandleFunc("POST /api/v1/nodes/register", s.handleRegisterNode)
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/heartbeat", s.handleHeartbeatNode)
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/snapshot", s.handleNodeSnapshot)
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/reset-traffic", s.handleResetNodeTraffic)
	s.mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.handleDeleteNode)
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/revoke", s.requireAdmin(s.handleRevokeNode))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/unrevoke", s.requireAdmin(s.handleUnrevokeNode))

	// Host tunnel endpoints.
	s.mux.HandleFunc("POST /api/v1/tunnels/allocate", s.handleAllocateTunnel)
	s.mux.HandleFunc("POST /api/v1/tunnels/{id}/heartbeat", s.handleHeartbeatTunnel)
	s.mux.HandleFunc("DELETE /api/v1/tunnels/{id}", s.handleReleaseTunnel)
	s.mux.HandleFunc("GET /api/v1/tunnels", s.handleListTunnels)

	if s.staticFS != nil {
		fileServer := http.FileServer(http.FS(s.staticFS))
		s.mux.Handle("GET /", spaHandler(s.staticFS, fileServer))
	}
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"status":  "ok",
		"version": s.version,
		"time":    s.nowFn().UTC(),
	})
}

func (s *Server) handleListGames(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("node_id"))
	if nodeID == "" {
		writeJSON(w, http.StatusOK, map[string]any{"games": s.alloc.Games()})
		return
	}
	merged, custom, note, enabled, err := s.alloc.GamesForNode(nodeID, s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"node_id":                  nodeID,
		"games":                    merged,
		"custom_games":             custom,
		"custom_templates_enabled": enabled,
		"custom_templates_note":    note,
	})
}

func (s *Server) handleAuthRegister(w http.ResponseWriter, r *http.Request) {
	if s.authSvc == nil {
		writeError(w, http.StatusNotImplemented, "auth_disabled", "user auth service is not enabled")
		return
	}
	var req proto.AuthRegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	resp, err := s.authSvc.Register(req.Username, req.Password, s.nowFn())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrInvalidUsername), errors.Is(err, auth.ErrWeakPassword):
			writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		case errors.Is(err, auth.ErrUserExists):
			writeError(w, http.StatusConflict, "user_exists", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthLogin(w http.ResponseWriter, r *http.Request) {
	if s.authSvc == nil {
		writeError(w, http.StatusNotImplemented, "auth_disabled", "user auth service is not enabled")
		return
	}
	var req proto.AuthLoginRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	resp, err := s.authSvc.Login(req.Username, req.Password, s.nowFn())
	if err != nil {
		switch {
		case errors.Is(err, auth.ErrLoginLocked):
			writeError(w, http.StatusLocked, "account_locked", err.Error())
		case errors.Is(err, auth.ErrBadCredentials):
			writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
		default:
			writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
		}
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleAuthMe(w http.ResponseWriter, r *http.Request) {
	actor := s.resolveActor(r)
	if !actor.Authenticated || s.authSvc == nil {
		writeError(w, http.StatusUnauthorized, "unauthorized", "not signed in")
		return
	}
	view, ok := s.authSvc.GetUserView(actor, s.nowFn())
	if !ok {
		writeError(w, http.StatusUnauthorized, "unauthorized", "account not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": view})
}

func (s *Server) handleListNodes(w http.ResponseWriter, r *http.Request) {
	actor := s.resolveActor(r)
	scope := r.URL.Query().Get("scope")
	writeJSON(w, http.StatusOK, map[string]any{
		"control_version": s.version,
		"nodes":           s.alloc.ListNodes(actor, scope, s.nowFn()),
	})
}

func (s *Server) handleRegisterNode(w http.ResponseWriter, r *http.Request) {
	var req proto.NodeRegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rec, err := s.alloc.RegisterNode(req, s.resolveNodeCreds(r), s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	s.scheduleReachabilityProbe(rec, true)
	w.Header().Set("X-DWR-Control-Version", s.version)
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleHeartbeatNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req proto.NodeHeartbeatRequest
	if err := decodeJSONOptional(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rec, err := s.alloc.HeartbeatNode(nodeID, req, s.resolveNodeCreds(r), s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	s.scheduleReachabilityProbe(rec, false)
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleNodeSnapshot(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	snap, err := s.alloc.GetNodeSnapshot(nodeID, s.resolveNodeCreds(r), s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleResetNodeTraffic(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	resp, err := s.alloc.ResetNodeTraffic(nodeID, s.resolveNodeCreds(r), s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	creds := s.resolveNodeCreds(r)
	// A graceful shutdown request comes with X-Relay-Graceful: 1 (no 410 block needed on restart),
	// whereas an admin/owner clicking Release in the portal marks the running instance 410 Gone.
	explicitRelease := r.Header.Get("X-Relay-Graceful") != "1"
	kicked, err := s.alloc.DeleteNode(nodeID, creds, explicitRelease, s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"deleted_node":   nodeID,
		"kicked_tunnels": kicked,
	})
}

func (s *Server) handleRevokeNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeJSONOptional(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if err := s.alloc.RevokeNode(nodeID, req.Reason); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"revoked_node": nodeID})
}

func (s *Server) handleUnrevokeNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if err := s.alloc.UnrevokeNode(nodeID); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"unrevoked_node": nodeID})
}

func (s *Server) handleAllocateTunnel(w http.ResponseWriter, r *http.Request) {
	var req proto.AllocateTunnelRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	if req.UserID == "" {
		req.UserID = strings.TrimSpace(r.Header.Get("X-User-ID"))
	}
	resp, err := s.alloc.AllocateTunnel(req, s.resolveActor(r), s.extractClientIP(r), s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	resp.ControlVersion = s.version
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHeartbeatTunnel(w http.ResponseWriter, r *http.Request) {
	tunID := r.PathValue("id")
	var req proto.TunnelHeartbeatRequest
	if err := decodeJSONOptional(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	creds := s.resolveNodeCreds(r)
	ctrlTok := strings.TrimSpace(r.Header.Get("X-Tunnel-Token"))
	resp, err := s.alloc.RenewTunnel(tunID, req, creds, ctrlTok, s.extractClientIP(r), s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReleaseTunnel(w http.ResponseWriter, r *http.Request) {
	tunID := r.PathValue("id")
	creds := s.resolveNodeCreds(r)
	ctrlTok := strings.TrimSpace(r.Header.Get("X-Tunnel-Token"))
	if err := s.alloc.ReleaseTunnelWithNodeTokenAt(tunID, creds, ctrlTok, s.nowFn()); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"released": tunID})
}

func (s *Server) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tunnels := s.alloc.ListTunnels(s.resolveActor(r), q.Get("node_id"), q.Get("user_id"), s.nowFn())
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": tunnels})
}

func (s *Server) resolveActor(r *http.Request) auth.Actor {
	return s.resolveBearerActor(bearerToken(r))
}

func (s *Server) resolveBearerActor(bearer string) auth.Actor {
	if s.authSvc != nil {
		return s.authSvc.Authenticate(bearer, s.nowFn())
	}
	if s.adminToken != "" && subtle.ConstantTimeCompare([]byte(bearer), []byte(s.adminToken)) == 1 {
		return auth.Actor{Authenticated: true, IsAdmin: true, Username: "admin"}
	}
	return auth.Actor{}
}

func (s *Server) resolveNodeCreds(r *http.Request) allocator.NodeCreds {
	return allocator.NodeCreds{
		Actor:      s.resolveActor(r),
		NodeToken:  strings.TrimSpace(r.Header.Get("X-Node-Token")),
		InstanceID: strings.TrimSpace(r.Header.Get("X-Relay-Instance")),
	}
}

func (s *Server) extractClientIP(r *http.Request) string {
	if s.trustProxy {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			if first, _, ok := strings.Cut(xff, ","); ok {
				return strings.TrimSpace(first)
			}
			return xff
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
			return xri
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		actor := s.resolveActor(r)
		if !actor.IsAdmin {
			if !actor.Authenticated {
				writeError(w, http.StatusUnauthorized, "unauthorized", "admin authorization required")
			} else {
				writeError(w, http.StatusForbidden, "forbidden", "admin privilege required")
			}
			return
		}
		next(w, r)
	}
}

func bearerToken(r *http.Request) string {
	h := strings.TrimSpace(r.Header.Get("Authorization"))
	if strings.HasPrefix(strings.ToLower(h), "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-User-ID, X-Node-Token, X-Relay-Instance, X-Relay-Graceful, X-Tunnel-Token")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, DELETE, OPTIONS")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func spaHandler(root fs.FS, fileServer http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/api/") {
			writeError(w, http.StatusNotFound, "not_found", "unknown api route")
			return
		}
		clean := strings.TrimPrefix(r.URL.Path, "/")
		if clean == "" {
			clean = "index.html"
		}
		if _, err := fs.Stat(root, clean); err != nil {
			r.URL.Path = "/"
		}
		fileServer.ServeHTTP(w, r)
	})
}

func decodeJSON(r *http.Request, dst any) error {
	defer r.Body.Close()
	dec := json.NewDecoder(io.LimitReader(r.Body, 1<<20))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

func decodeJSONOptional(r *http.Request, dst any) error {
	defer r.Body.Close()
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		return err
	}
	if len(strings.TrimSpace(string(body))) == 0 {
		return nil
	}
	return json.Unmarshal(body, dst)
}

func writeServiceError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, allocator.ErrInvalidArgument), errors.Is(err, allocator.ErrUnsupportedGame):
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
	case errors.Is(err, allocator.ErrUnauthorized):
		writeError(w, http.StatusUnauthorized, "unauthorized", err.Error())
	case errors.Is(err, allocator.ErrForbidden), errors.Is(err, allocator.ErrNodeRevoked):
		writeError(w, http.StatusForbidden, "forbidden", err.Error())
	case errors.Is(err, allocator.ErrNodeNotFound), errors.Is(err, allocator.ErrTunnelNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, allocator.ErrInstanceReleased):
		writeError(w, http.StatusGone, "instance_released", err.Error())
	case errors.Is(err, allocator.ErrNodeOffline):
		writeError(w, http.StatusServiceUnavailable, "node_offline", err.Error())
	case errors.Is(err, allocator.ErrQuotaExceeded):
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", err.Error())
	case errors.Is(err, allocator.ErrNodeTrafficExceeded):
		writeError(w, http.StatusConflict, "traffic_exceeded", err.Error())
	case errors.Is(err, allocator.ErrNodeCapacityFull):
		writeError(w, http.StatusConflict, "capacity_full", err.Error())
	case errors.Is(err, allocator.ErrPortConflict):
		writeError(w, http.StatusConflict, "port_conflict", err.Error())
	case errors.Is(err, allocator.ErrNodeConflict):
		writeError(w, http.StatusConflict, "node_conflict", err.Error())
	default:
		writeError(w, http.StatusInternalServerError, "internal_error", err.Error())
	}
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, proto.ErrorResponse{Error: code, Message: msg})
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}
