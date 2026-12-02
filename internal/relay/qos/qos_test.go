package qos

import (
	"context"
	"reflect"
	"strings"
	"testing"
)

func TestTCManagerDisableQoSCleansOnceAndReEnables(t *testing.T) {
	var cmds []string
	mgr := &TCManager{
		wgIface: "wg0",
		runCmd: func(_ context.Context, name string, args ...string) error {
			cmds = append(cmds, name+" "+strings.Join(args, " "))
			return nil
		},
	}

	// Repeated rateMbps=0 calls should delete any leftover root qdisc once and avoid redundant tc calls.
	if err := mgr.SyncPeerLimits(context.Background(), []string{"10.66.0.2"}, 0); err != nil {
		t.Fatalf("SyncPeerLimits(0) #1: %v", err)
	}
	if err := mgr.SyncPeerLimits(context.Background(), []string{"10.66.0.2"}, 0); err != nil {
		t.Fatalf("SyncPeerLimits(0) #2: %v", err)
	}
	wantInitial := []string{"tc qdisc del dev wg0 root"}
	if !reflect.DeepEqual(cmds, wantInitial) {
		t.Fatalf("expected single cleanup cmd %v, got %v", wantInitial, cmds)
	}

	// Enabling rate limit installs HTB root + class + filter, then disabling again deletes root qdisc.
	cmds = nil
	if err := mgr.SyncPeerLimits(context.Background(), []string{"10.66.0.2"}, 15); err != nil {
		t.Fatalf("SyncPeerLimits(15): %v", err)
	}
	wantEnable := []string{
		"tc qdisc del dev wg0 root",
		"tc qdisc add dev wg0 root handle 1: htb default 999",
		"tc class add dev wg0 parent 1: classid 1:10 htb rate 15mbit ceil 15mbit",
		"tc filter add dev wg0 protocol ip parent 1:0 prio 1 u32 match ip dst 10.66.0.2/32 flowid 1:10",
	}
	if !reflect.DeepEqual(cmds, wantEnable) {
		t.Fatalf("unexpected enable cmds:\ngot:  %v\nwant: %v", cmds, wantEnable)
	}

	cmds = nil
	if err := mgr.SyncPeerLimits(context.Background(), nil, 0); err != nil {
		t.Fatalf("SyncPeerLimits(0) after enable: %v", err)
	}
	if !reflect.DeepEqual(cmds, wantInitial) {
		t.Fatalf("expected cleanup cmd %v after active limit, got %v", wantInitial, cmds)
	}
}
