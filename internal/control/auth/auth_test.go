package auth

import (
	"testing"
	"time"

	"dst-wg-relay/internal/control/store"
)

func TestRegisterLoginAndAuthenticate(t *testing.T) {
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatalf("NewJSONStore: %v", err)
	}
	svc := New(st, "super-admin-token")
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

	reg, err := svc.Register("alice_node", "pass1234", now)
	if err != nil {
		t.Fatalf("Register: %v", err)
	}
	if reg.User.EnrollToken == "" || reg.Token == "" {
		t.Fatalf("expected non-empty session & enroll tokens: %+v", reg)
	}

	if _, err := svc.Login("alice_node", "wrong-pw", now); err == nil {
		t.Fatal("expected wrong password to fail")
	}
	loginResp, err := svc.Login("alice_node", "pass1234", now)
	if err != nil {
		t.Fatalf("Login: %v", err)
	}

	actor := svc.Authenticate(loginResp.Token, now)
	if !actor.Authenticated || actor.IsAdmin || actor.Username != "alice_node" {
		t.Fatalf("unexpected user actor: %+v", actor)
	}

	enrollActor := svc.Authenticate(reg.User.EnrollToken, now)
	if !enrollActor.Authenticated || !enrollActor.IsEnroll || enrollActor.Username != "alice_node" {
		t.Fatalf("unexpected enroll actor: %+v", enrollActor)
	}

	adminActor := svc.Authenticate("super-admin-token", now)
	if !adminActor.Authenticated || !adminActor.IsAdmin {
		t.Fatalf("expected admin actor, got %+v", adminActor)
	}
}
