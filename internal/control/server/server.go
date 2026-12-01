// Package server exposes the Control Plane HTTP API and optional static web portal hosting.
package server

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/pkg/proto"
)

// Options configures the Control Plane HTTP server.
type Options struct {
	AdminToken string
	StaticFS   fs.FS
	NowFn      func() time.Time
}

// Server serves HTTP endpoints for relay agents, host clients, and the web portal.
type Server struct {
	alloc      *allocator.Service
	adminToken string
	staticFS   fs.FS
	nowFn      func() time.Time
	mux        *http.ServeMux
}

// New constructs a configured HTTP handler for Control Plane APIs.
func New(alloc *allocator.Service, opts Options) *Server {
	nowFn := opts.NowFn
	if nowFn == nil {
		nowFn = time.Now
	}
	s := &Server{
		alloc:      alloc,
		adminToken: opts.AdminToken,
		staticFS:   opts.StaticFS,
		nowFn:      nowFn,
		mux:        http.NewServeMux(),
	}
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
	s.mux.HandleFunc("GET /api/v1/nodes", s.handleListNodes)
	s.mux.HandleFunc("POST /api/v1/nodes/register", s.requireAdmin(s.handleRegisterNode))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/heartbeat", s.requireAdmin(s.handleHeartbeatNode))
	s.mux.HandleFunc("GET /api/v1/nodes/{id}/snapshot", s.requireAdmin(s.handleNodeSnapshot))
	s.mux.HandleFunc("DELETE /api/v1/nodes/{id}", s.requireAdmin(s.handleDeleteNode))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/revoke", s.requireAdmin(s.handleRevokeNode))
	s.mux.HandleFunc("POST /api/v1/nodes/{id}/unrevoke", s.requireAdmin(s.handleUnrevokeNode))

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
		"status": "ok",
		"time":   s.nowFn().UTC(),
	})
}

func (s *Server) handleListGames(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"games": s.alloc.Games()})
}

func (s *Server) handleListNodes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"nodes": s.alloc.ListNodes(s.nowFn())})
}

func (s *Server) handleRegisterNode(w http.ResponseWriter, r *http.Request) {
	var req proto.NodeRegisterRequest
	if err := decodeJSON(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rec, err := s.alloc.RegisterNode(req, s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleHeartbeatNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	var req proto.NodeHeartbeatRequest
	if err := decodeJSONOptional(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	rec, err := s.alloc.HeartbeatNode(nodeID, req, s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, rec)
}

func (s *Server) handleNodeSnapshot(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	snap, err := s.alloc.GetNodeSnapshot(nodeID, s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, snap)
}

func (s *Server) handleDeleteNode(w http.ResponseWriter, r *http.Request) {
	nodeID := r.PathValue("id")
	if err := s.alloc.DeleteNode(nodeID); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted_node": nodeID})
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
	resp, err := s.alloc.AllocateTunnel(req, s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleHeartbeatTunnel(w http.ResponseWriter, r *http.Request) {
	tunID := r.PathValue("id")
	var req proto.TunnelHeartbeatRequest
	if err := decodeJSONOptional(r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", err.Error())
		return
	}
	resp, err := s.alloc.RenewTunnel(tunID, req, s.nowFn())
	if err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleReleaseTunnel(w http.ResponseWriter, r *http.Request) {
	tunID := r.PathValue("id")
	if err := s.alloc.ReleaseTunnel(tunID); err != nil {
		writeServiceError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"released": tunID})
}

func (s *Server) handleListTunnels(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	tunnels := s.alloc.ListTunnels(q.Get("node_id"), q.Get("user_id"), s.nowFn())
	writeJSON(w, http.StatusOK, map[string]any{"tunnels": tunnels})
}

func (s *Server) requireAdmin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if s.adminToken == "" {
			next(w, r)
			return
		}
		authz := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(authz), []byte(s.adminToken)) != 1 {
			writeError(w, http.StatusUnauthorized, "unauthorized", "invalid admin or relay token")
			return
		}
		next(w, r)
	}
}

func withCORS(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type, Authorization, X-User-ID")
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
	case errors.Is(err, allocator.ErrNodeNotFound), errors.Is(err, allocator.ErrTunnelNotFound):
		writeError(w, http.StatusNotFound, "not_found", err.Error())
	case errors.Is(err, allocator.ErrNodeRevoked):
		writeError(w, http.StatusForbidden, "node_revoked", err.Error())
	case errors.Is(err, allocator.ErrNodeOffline):
		writeError(w, http.StatusServiceUnavailable, "node_offline", err.Error())
	case errors.Is(err, allocator.ErrQuotaExceeded):
		writeError(w, http.StatusTooManyRequests, "quota_exceeded", err.Error())
	case errors.Is(err, allocator.ErrNodeCapacityFull):
		writeError(w, http.StatusConflict, "capacity_full", err.Error())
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
