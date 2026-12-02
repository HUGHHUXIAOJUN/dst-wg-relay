package pushrpc

import (
	"context"
	"errors"
	"net"
	"testing"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
)

type stubPushHandler struct {
	hub *Hub
}

func (h stubPushHandler) SubscribeNodeEvents(req *NodeSubscribeRequest, stream grpc.ServerStream) error {
	md, _ := metadata.FromIncomingContext(stream.Context())
	if vals := md.Get("x-node-token"); len(vals) == 0 || vals[0] != "ntk_ok" {
		return status.Error(codes.PermissionDenied, "bad token")
	}
	if req.InstanceID == "inst_released" {
		return status.Error(codes.FailedPrecondition, "instance released")
	}
	ch, unsub := h.hub.Subscribe(req.NodeID, req.InstanceID)
	defer unsub()

	if err := stream.SendMsg(&NodePushEvent{
		Type:       EventSync,
		NodeID:     req.NodeID,
		InstanceID: req.InstanceID,
		SentAt:     time.Now().UTC(),
	}); err != nil {
		return err
	}
	for {
		select {
		case <-stream.Context().Done():
			return nil
		case ev := <-ch:
			if err := stream.SendMsg(&ev); err != nil {
				return err
			}
			if ev.Type == EventNodeReleased {
				return nil
			}
		}
	}
}

func TestResolveTarget(t *testing.T) {
	cases := []struct {
		ctrl     string
		explicit string
		want     string
		wantTLS  bool
	}{
		{"http://127.0.0.1:8080", "", "127.0.0.1:8080", false},
		{"https://ctrl.example.com", "", "ctrl.example.com:443", true},
		{"https://ctrl.example.com:8443", "", "ctrl.example.com:8443", true},
		{"http://ctrl.example.com", "10.0.0.2:9090", "10.0.0.2:9090", false},
		{"http://ctrl.example.com", "https://push.example.com:9443", "push.example.com:9443", true},
	}
	for _, tc := range cases {
		got, tlsFlag, err := ResolveTarget(tc.ctrl, tc.explicit)
		if err != nil {
			t.Fatalf("ResolveTarget(%q, %q) err: %v", tc.ctrl, tc.explicit, err)
		}
		if got != tc.want || tlsFlag != tc.wantTLS {
			t.Fatalf("ResolveTarget(%q, %q) = (%q, %v), want (%q, %v)", tc.ctrl, tc.explicit, got, tlsFlag, tc.want, tc.wantTLS)
		}
	}
}

func TestGRPCStreamDeliveryAndErrorMapping(t *testing.T) {
	hub := NewHub()
	lis := bufconn.Listen(1024 * 1024)
	srv := NewServer(stubPushHandler{hub: hub})
	go func() { _ = srv.Serve(lis) }()
	defer srv.Stop()

	dialOpt := grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
		return lis.DialContext(ctx)
	})

	// 1. Auth rejection maps to ErrAuthRejected
	if err := RunStream(context.Background(), SubscribeConfig{
		NodeID:     "n1",
		InstanceID: "inst_1",
		NodeToken:  "wrong",
		DialOpts:   []grpc.DialOption{dialOpt},
	}, nil); !errors.Is(err, ErrAuthRejected) {
		t.Fatalf("expected ErrAuthRejected, got %v", err)
	}

	// 2. Released instance maps to ErrInstanceReleased
	if err := RunStream(context.Background(), SubscribeConfig{
		NodeID:     "n1",
		InstanceID: "inst_released",
		NodeToken:  "ntk_ok",
		DialOpts:   []grpc.DialOption{dialOpt},
	}, nil); !errors.Is(err, ErrInstanceReleased) {
		t.Fatalf("expected ErrInstanceReleased, got %v", err)
	}

	// 3. Valid subscription receives initial EventSync + pushed EventTunnelStopped + EventNodeReleased
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	gotEvents := make(chan NodePushEvent, 8)
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- RunStream(ctx, SubscribeConfig{
			NodeID:     "n1",
			InstanceID: "inst_1",
			NodeToken:  "ntk_ok",
			DialOpts:   []grpc.DialOption{dialOpt},
		}, func(ev NodePushEvent) error {
			gotEvents <- ev
			return nil
		})
	}()

	first := <-gotEvents
	if first.Type != EventSync {
		t.Fatalf("expected initial EventSync, got %+v", first)
	}
	hub.Publish(NodePushEvent{Type: EventTunnelStopped, NodeID: "n1", TunnelID: "tun_x"})
	second := <-gotEvents
	if second.Type != EventTunnelStopped || second.TunnelID != "tun_x" {
		t.Fatalf("expected EventTunnelStopped tun_x, got %+v", second)
	}
	hub.Publish(NodePushEvent{Type: EventNodeReleased, NodeID: "n1", InstanceID: "inst_1"})
	third := <-gotEvents
	if third.Type != EventNodeReleased {
		t.Fatalf("expected EventNodeReleased, got %+v", third)
	}
	<-doneCh
}
