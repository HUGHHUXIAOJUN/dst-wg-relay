package tunnel

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"dst-wg-relay/internal/pkg/gamespec"
	"dst-wg-relay/internal/pkg/proto"
	"dst-wg-relay/internal/pkg/wgkey"
)

func TestSessionRunSendsTunnelTokenOnHeartbeatAndRelease(t *testing.T) {
	kp, err := wgkey.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}

	var (
		mu       sync.Mutex
		hbTokens []string
		delToken string
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tunnels/allocate":
			_ = json.NewEncoder(w).Encode(proto.AllocateTunnelResponse{
				Tunnel: proto.TunnelLease{
					ID:              "tun_tok_1",
					NodeID:          "n1",
					GameID:          "dst",
					ClientWGIP:      "10.66.0.2",
					ServerWGIP:      "10.66.0.1",
					Ports:           []uint16{20000},
					NodePublicIP:    "203.0.113.10",
					NodeWGPort:      51820,
					NodePublicKey:   kp.PublicKey,
					ClientPublicKey: kp.PublicKey,
					ExpiresAt:       time.Now().Add(3 * time.Minute),
				},
				ControlToken:         "ctk_secret_123",
				HeartbeatIntervalSec: 30,
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/tunnels/tun_tok_1/heartbeat":
			tok := r.Header.Get("X-Tunnel-Token")
			mu.Lock()
			hbTokens = append(hbTokens, tok)
			mu.Unlock()
			if tok != "ctk_secret_123" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			_ = json.NewEncoder(w).Encode(proto.TunnelHeartbeatResponse{
				TunnelID:  "tun_tok_1",
				ExpiresAt: time.Now().Add(3 * time.Minute),
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/api/v1/tunnels/tun_tok_1":
			mu.Lock()
			delToken = r.Header.Get("X-Tunnel-Token")
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	sess := &Session{
		ControlURL: srv.URL,
		UserID:     "u1",
		NodeID:     "n1",
		Game:       gamespec.Spec{ID: "dst"},
		ShardCount: 1,
		KeyPair:    kp,
		Engine:     &DryRunEngine{Logger: slog.Default()},
		Logger:     slog.Default(),
	}
	if _, err := sess.Acquire(context.Background()); err != nil {
		t.Fatalf("Acquire failed: %v", err)
	}
	sess.hbInterval = 20 * time.Millisecond

	runCtx, cancel := context.WithTimeout(context.Background(), 90*time.Millisecond)
	defer cancel()
	if err := sess.Run(runCtx); err != nil {
		t.Fatalf("Run failed: %v", err)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(hbTokens) == 0 {
		t.Fatalf("expected at least one heartbeat sent")
	}
	for i, tok := range hbTokens {
		if tok != "ctk_secret_123" {
			t.Fatalf("heartbeat %d missing expected X-Tunnel-Token, got %q", i, tok)
		}
	}
	if delToken != "ctk_secret_123" {
		t.Fatalf("expected DELETE release X-Tunnel-Token=%q, got %q", "ctk_secret_123", delToken)
	}
}
