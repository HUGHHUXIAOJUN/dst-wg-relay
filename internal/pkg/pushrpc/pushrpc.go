// Package pushrpc implements the gRPC active push control channel between Control Plane
// and relay-agent nodes over standard HTTP/2 + gRPC with JSON message framing.
package pushrpc

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"sync"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/encoding"
	"google.golang.org/grpc/keepalive"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"dst-wg-relay/internal/pkg/proto"
)

const (
	ServiceName     = "dwr.push.v1.RelayControlPush"
	SubscribeMethod = "/dwr.push.v1.RelayControlPush/SubscribeNodeEvents"

	EventSync          = "sync"
	EventTunnelStopped = "tunnel_stopped"
	EventNodeReleased  = "node_released"
	EventNodeStopped   = "node_stopped"
	EventNodeRevoked   = "node_revoked"
	EventTrafficReset  = "traffic_reset"
)

var (
	// ErrInstanceReleased mirrors HTTP 410 Gone when a portal/CLI operator explicitly releases a node.
	ErrInstanceReleased = errors.New("relay instance explicitly released via gRPC")
	// ErrAuthRejected mirrors HTTP 401/403 when node credentials are invalid or the node is revoked.
	ErrAuthRejected = errors.New("relay credentials rejected or node revoked via gRPC")
)

func init() {
	encoding.RegisterCodec(JSONCodec{})
}

// JSONCodec marshals gRPC frames as UTF-8 JSON so proto DTOs work without generated .pb.go stubs.
type JSONCodec struct{}

func (JSONCodec) Marshal(v any) ([]byte, error)      { return json.Marshal(v) }
func (JSONCodec) Unmarshal(data []byte, v any) error { return json.Unmarshal(data, v) }
func (JSONCodec) Name() string                       { return "json" }

// NodeSubscribeRequest initiates server-streaming push delivery for one relay node instance.
type NodeSubscribeRequest struct {
	NodeID     string `json:"node_id"`
	InstanceID string `json:"instance_id,omitempty"`
}

// NodePushEvent carries an immediate state transition or refreshed snapshot to a connected relay node.
type NodePushEvent struct {
	Type            string                      `json:"type"`
	NodeID          string                      `json:"node_id"`
	InstanceID      string                      `json:"instance_id,omitempty"`
	TunnelID        string                      `json:"tunnel_id,omitempty"`
	TrafficResetSeq uint64                      `json:"traffic_reset_seq,omitempty"`
	Reason          string                      `json:"reason,omitempty"`
	Snapshot        *proto.NodeSnapshotResponse `json:"snapshot,omitempty"`
	SentAt          time.Time                   `json:"sent_at"`
}

// Handler defines server-side RPC handling for relay node event streams.
type Handler interface {
	SubscribeNodeEvents(req *NodeSubscribeRequest, stream grpc.ServerStream) error
}

// ServiceDesc registers dwr.push.v1.RelayControlPush on any google.golang.org/grpc.Server.
var ServiceDesc = grpc.ServiceDesc{
	ServiceName: ServiceName,
	HandlerType: (*Handler)(nil),
	Streams: []grpc.StreamDesc{
		{
			StreamName:    "SubscribeNodeEvents",
			Handler:       subscribeStreamHandler,
			ServerStreams: true,
		},
	},
}

func subscribeStreamHandler(srv any, stream grpc.ServerStream) error {
	var req NodeSubscribeRequest
	if err := stream.RecvMsg(&req); err != nil {
		return err
	}
	return srv.(Handler).SubscribeNodeEvents(&req, stream)
}

// NewServer constructs a configured gRPC server with JSON codec and NAT-friendly keepalive policy.
func NewServer(handler Handler, opts ...grpc.ServerOption) *grpc.Server {
	baseOpts := []grpc.ServerOption{
		grpc.ForceServerCodec(JSONCodec{}),
		grpc.KeepaliveEnforcementPolicy(keepalive.EnforcementPolicy{
			MinTime:             15 * time.Second,
			PermitWithoutStream: true,
		}),
		grpc.KeepaliveParams(keepalive.ServerParameters{
			Time:    45 * time.Second,
			Timeout: 15 * time.Second,
		}),
	}
	srv := grpc.NewServer(append(baseOpts, opts...)...)
	srv.RegisterService(&ServiceDesc, handler)
	return srv
}

type subscriber struct {
	instanceID string
	ch         chan NodePushEvent
}

// Hub fans out control-plane node events to currently connected gRPC streams.
type Hub struct {
	mu   sync.RWMutex
	subs map[string]map[*subscriber]struct{}
}

// NewHub initializes an empty thread-safe push Hub.
func NewHub() *Hub {
	return &Hub{
		subs: make(map[string]map[*subscriber]struct{}),
	}
}

// Subscribe attaches a buffered push channel for nodeID until cancel is called or ctx ends.
func (h *Hub) Subscribe(nodeID, instanceID string) (<-chan NodePushEvent, func()) {
	sub := &subscriber{
		instanceID: instanceID,
		ch:         make(chan NodePushEvent, 32),
	}
	h.mu.Lock()
	if h.subs[nodeID] == nil {
		h.subs[nodeID] = make(map[*subscriber]struct{})
	}
	h.subs[nodeID][sub] = struct{}{}
	h.mu.Unlock()

	var once sync.Once
	cancel := func() {
		once.Do(func() {
			h.mu.Lock()
			if set := h.subs[nodeID]; set != nil {
				delete(set, sub)
				if len(set) == 0 {
					delete(h.subs, nodeID)
				}
			}
			h.mu.Unlock()
		})
	}
	return sub.ch, cancel
}

// Publish dispatches ev non-blockingly to subscribers matching ev.NodeID (and ev.InstanceID for releases).
func (h *Hub) Publish(ev NodePushEvent) {
	if ev.SentAt.IsZero() {
		ev.SentAt = time.Now().UTC()
	}
	h.mu.RLock()
	set := h.subs[ev.NodeID]
	if len(set) == 0 {
		h.mu.RUnlock()
		return
	}
	targets := make([]*subscriber, 0, len(set))
	for sub := range set {
		if ev.Type == EventNodeReleased && ev.InstanceID != "" && sub.instanceID != "" && ev.InstanceID != sub.instanceID {
			continue
		}
		targets = append(targets, sub)
	}
	h.mu.RUnlock()

	for _, sub := range targets {
		select {
		case sub.ch <- ev:
		default:
			// Drop oldest queued notification so the subscriber receives the latest state promptly.
			select {
			case <-sub.ch:
			default:
			}
			select {
			case sub.ch <- ev:
			default:
			}
		}
	}
}

// SubscribeConfig holds gRPC client dial parameters for relay-agent.
type SubscribeConfig struct {
	ControlURL  string
	GRPCAddr    string
	NodeID      string
	InstanceID  string
	EnrollToken string
	NodeToken   string
	DialOpts    []grpc.DialOption
}

// ResolveTarget converts a Control Plane HTTP/HTTPS URL or explicit host:port into a gRPC dial target and TLS flag.
func ResolveTarget(controlURL, explicitAddr string) (target string, useTLS bool, err error) {
	raw := strings.TrimSpace(explicitAddr)
	if raw != "" {
		if strings.HasPrefix(raw, "https://") || strings.HasPrefix(raw, "http://") {
			return parseURLTarget(raw)
		}
		if _, _, splitErr := net.SplitHostPort(raw); splitErr != nil {
			return "", false, fmt.Errorf("invalid grpc addr %q (expected host:port): %w", raw, splitErr)
		}
		return raw, false, nil
	}
	return parseURLTarget(strings.TrimSpace(controlURL))
}

func parseURLTarget(raw string) (string, bool, error) {
	if raw == "" {
		return "", false, errors.New("empty control URL for gRPC push")
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false, fmt.Errorf("parse control url %q: %w", raw, err)
	}
	host := u.Hostname()
	if host == "" {
		return "", false, fmt.Errorf("control url %q missing hostname", raw)
	}
	port := u.Port()
	useTLS := strings.EqualFold(u.Scheme, "https")
	if port == "" {
		if useTLS {
			port = "443"
		} else {
			port = "80"
		}
	}
	return net.JoinHostPort(host, port), useTLS, nil
}

// RunStream dials the Control Plane gRPC endpoint, subscribes to node push events,
// and delivers events to onEvent until ctx cancels, server closes, or an error occurs.
func RunStream(ctx context.Context, cfg SubscribeConfig, onEvent func(NodePushEvent) error) error {
	var target string
	dialOpts := []grpc.DialOption{
		grpc.WithDefaultCallOptions(grpc.ForceCodec(JSONCodec{})),
		grpc.WithKeepaliveParams(keepalive.ClientParameters{
			Time:                30 * time.Second,
			Timeout:             10 * time.Second,
			PermitWithoutStream: true,
		}),
	}
	if len(cfg.DialOpts) > 0 {
		target = "passthrough:///custom"
		dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
		dialOpts = append(dialOpts, cfg.DialOpts...)
	} else {
		var useTLS bool
		var err error
		target, useTLS, err = ResolveTarget(cfg.ControlURL, cfg.GRPCAddr)
		if err != nil {
			return err
		}
		if useTLS {
			dialOpts = append(dialOpts, grpc.WithTransportCredentials(credentials.NewTLS(&tls.Config{MinVersion: tls.VersionTLS12})))
		} else {
			dialOpts = append(dialOpts, grpc.WithTransportCredentials(insecure.NewCredentials()))
		}
	}

	cc, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		return err
	}
	defer cc.Close()

	pairs := make([]string, 0, 6)
	if cfg.EnrollToken != "" {
		pairs = append(pairs, "authorization", "Bearer "+cfg.EnrollToken)
	}
	if cfg.NodeToken != "" {
		pairs = append(pairs, "x-node-token", cfg.NodeToken)
	}
	if cfg.InstanceID != "" {
		pairs = append(pairs, "x-relay-instance", cfg.InstanceID)
	}
	outCtx := metadata.NewOutgoingContext(ctx, metadata.Pairs(pairs...))

	streamDesc := &grpc.StreamDesc{
		StreamName:    "SubscribeNodeEvents",
		ServerStreams: true,
	}
	stream, err := cc.NewStream(outCtx, streamDesc, SubscribeMethod)
	if err != nil {
		return classifyGRPCError(err)
	}
	if err := stream.SendMsg(&NodeSubscribeRequest{
		NodeID:     cfg.NodeID,
		InstanceID: cfg.InstanceID,
	}); err != nil {
		return classifyGRPCError(err)
	}
	if err := stream.CloseSend(); err != nil {
		return classifyGRPCError(err)
	}

	for {
		var ev NodePushEvent
		if err := stream.RecvMsg(&ev); err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return classifyGRPCError(err)
		}
		if onEvent != nil {
			if err := onEvent(ev); err != nil {
				return err
			}
		}
	}
}

func classifyGRPCError(err error) error {
	if err == nil {
		return nil
	}
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.FailedPrecondition:
		return fmt.Errorf("%w: %s", ErrInstanceReleased, st.Message())
	case codes.PermissionDenied, codes.Unauthenticated:
		return fmt.Errorf("%w: %s", ErrAuthRejected, st.Message())
	default:
		return err
	}
}
