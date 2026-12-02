package server

import (
	"errors"
	"net/http"
	"strings"

	"golang.org/x/net/http2"
	"golang.org/x/net/http2/h2c"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"

	"dst-wg-relay/internal/control/allocator"
	"dst-wg-relay/internal/pkg/pushrpc"
)

type grpcPushService struct {
	s *Server
}

// NewGRPCServer builds the gRPC push server bound to this Control Plane instance.
func (s *Server) NewGRPCServer(opts ...grpc.ServerOption) *grpc.Server {
	return pushrpc.NewServer(grpcPushService{s: s}, opts...)
}

// HTTPAndGRPCHandler returns an HTTP/1.1 + HTTP/2 (h2c) root handler multiplexing gRPC
// traffic (Content-Type: application/grpc*) and REST/Web Portal HTTP handlers on one port.
func (s *Server) HTTPAndGRPCHandler(grpcSrv *grpc.Server) http.Handler {
	httpHandler := s.Handler()
	if grpcSrv == nil {
		grpcSrv = s.NewGRPCServer()
	}
	mixed := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.ProtoMajor == 2 && strings.HasPrefix(r.Header.Get("Content-Type"), "application/grpc") {
			grpcSrv.ServeHTTP(w, r)
			return
		}
		httpHandler.ServeHTTP(w, r)
	})
	return h2c.NewHandler(mixed, &http2.Server{})
}

func (g grpcPushService) SubscribeNodeEvents(req *pushrpc.NodeSubscribeRequest, stream grpc.ServerStream) error {
	ctx := stream.Context()
	nodeID := strings.TrimSpace(req.NodeID)
	if nodeID == "" {
		return status.Error(codes.InvalidArgument, "node_id is required")
	}

	md, _ := metadata.FromIncomingContext(ctx)
	var bearer string
	if vals := md.Get("authorization"); len(vals) > 0 {
		h := strings.TrimSpace(vals[0])
		if strings.HasPrefix(strings.ToLower(h), "bearer ") {
			bearer = strings.TrimSpace(h[7:])
		}
	}
	instID := strings.TrimSpace(req.InstanceID)
	if instID == "" {
		instID = firstMDValue(md, "x-relay-instance")
	}
	creds := allocator.NodeCreds{
		Actor:      g.s.resolveBearerActor(bearer),
		NodeToken:  firstMDValue(md, "x-node-token"),
		InstanceID: instID,
	}

	// Subscribe BEFORE snapshot check so no event emitted concurrently is missed between snapshot and loop.
	ch, unsub := g.s.pushHub.Subscribe(nodeID, instID)
	defer unsub()

	snap, err := g.s.alloc.GetNodeSnapshot(nodeID, creds, g.s.nowFn())
	if err != nil {
		return mapServiceErrToGRPC(err)
	}

	if err := stream.SendMsg(&pushrpc.NodePushEvent{
		Type:       pushrpc.EventSync,
		NodeID:     nodeID,
		InstanceID: instID,
		Snapshot:   &snap,
		SentAt:     g.s.nowFn().UTC(),
	}); err != nil {
		return err
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case ev, ok := <-ch:
			if !ok {
				return status.Error(codes.Unavailable, "push hub closed")
			}
			if ev.Type != pushrpc.EventNodeRevoked && ev.InstanceID != "" && instID != "" && ev.InstanceID != instID {
				continue
			}
			if err := stream.SendMsg(&ev); err != nil {
				return err
			}
			if ev.Type == pushrpc.EventNodeReleased || ev.Type == pushrpc.EventNodeRevoked {
				return nil
			}
		}
	}
}

func firstMDValue(md metadata.MD, key string) string {
	vals := md.Get(key)
	if len(vals) == 0 {
		return ""
	}
	return strings.TrimSpace(vals[0])
}

func mapServiceErrToGRPC(err error) error {
	switch {
	case errors.Is(err, allocator.ErrInstanceReleased):
		return status.Error(codes.FailedPrecondition, err.Error())
	case errors.Is(err, allocator.ErrUnauthorized):
		return status.Error(codes.Unauthenticated, err.Error())
	case errors.Is(err, allocator.ErrForbidden), errors.Is(err, allocator.ErrNodeRevoked):
		return status.Error(codes.PermissionDenied, err.Error())
	case errors.Is(err, allocator.ErrNodeNotFound), errors.Is(err, allocator.ErrTunnelNotFound):
		return status.Error(codes.NotFound, err.Error())
	case errors.Is(err, allocator.ErrInvalidArgument):
		return status.Error(codes.InvalidArgument, err.Error())
	default:
		return status.Error(codes.Internal, err.Error())
	}
}
