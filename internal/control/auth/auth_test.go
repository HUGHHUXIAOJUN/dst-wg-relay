package auth

import (
	"errors"
	"strings"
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

func TestPasswordPolicyAndThreeFailureOneHourLockout(t *testing.T) {
	st, err := store.NewJSONStore("")
	if err != nil {
		t.Fatal(err)
	}
	svc := New(st, "AdminSecret!123")
	t0 := time.Date(2026, 12, 2, 10, 0, 0, 0, time.UTC)

	for _, weak := range []string{"123456", "abcdef", "aaaaaa", "alice1", "   \t  "} {
		if _, err := svc.Register("alice1", weak, t0); !errors.Is(err, ErrWeakPassword) {
			t.Fatalf("expected ErrWeakPassword for %q, got %v", weak, err)
		}
	}
	if _, err := svc.Register("Alice_One", "GoodPass1!", t0); err != nil {
		t.Fatalf("Register Alice_One: %v", err)
	}
	// Case-insensitive username uniqueness.
	if _, err := svc.Register("alice_one", "GoodPass2!", t0); !errors.Is(err, ErrUserExists) {
		t.Fatalf("expected ErrUserExists for case-collision, got %v", err)
	}

	// 1st wrong password -> 2 remaining attempts.
	_, err = svc.Login("alice_one", "Wrong1!", t0)
	if !errors.Is(err, ErrBadCredentials) || !strings.Contains(err.Error(), "2") {
		t.Fatalf("expected 1st fail with 2 remaining, got %v", err)
	}
	// 2nd wrong password -> 1 remaining attempt.
	_, err = svc.Login("alice_one", "Wrong2!", t0.Add(10*time.Second))
	if !errors.Is(err, ErrBadCredentials) || !strings.Contains(err.Error(), "1") {
		t.Fatalf("expected 2nd fail with 1 remaining, got %v", err)
	}
	// 3rd wrong password -> locks for 1 hour!
	_, err = svc.Login("alice_one", "Wrong3!", t0.Add(20*time.Second))
	if !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("expected ErrLoginLocked on 3rd failure, got %v", err)
	}
	// Even with the right password during lockout, login stays locked.
	_, err = svc.Login("alice_one", "GoodPass1!", t0.Add(30*time.Minute+20*time.Second))
	if !errors.Is(err, ErrLoginLocked) || !strings.Contains(err.Error(), "30") {
		t.Fatalf("expected locked at 30m with ~30 mins left, got %v", err)
	}
	// After 1 hour + 1s, login succeeds again.
	if _, err := svc.Login("alice_one", "GoodPass1!", t0.Add(61*time.Minute)); err != nil {
		t.Fatalf("expected login recovered after 1h lock, got %v", err)
	}

	// Admin brute force is also locked after 3 wrong attempts without affecting token auth.
	for i := 0; i < 2; i++ {
		if _, err := svc.Login("admin", "bad", t0); !errors.Is(err, ErrBadCredentials) {
			t.Fatalf("expected ErrBadCredentials for admin attempt %d, got %v", i+1, err)
		}
	}
	if _, err := svc.Login("admin", "bad", t0); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("expected admin locked on 3rd attempt, got %v", err)
	}
	if _, err := svc.Login("admin", "AdminSecret!123", t0.Add(5*time.Minute)); !errors.Is(err, ErrLoginLocked) {
		t.Fatalf("expected admin password login blocked during lock, got %v", err)
	}
	if actor := svc.Authenticate("AdminSecret!123", t0.Add(5*time.Minute)); !actor.IsAdmin {
		t.Fatalf("expected admin bearer token for relay/CLI operations to stay unaffected during web lock")
	}
}
