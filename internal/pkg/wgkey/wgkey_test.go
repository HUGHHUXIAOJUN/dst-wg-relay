package wgkey

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestGenerateAndDeriveKeyPair(t *testing.T) {
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatalf("GenerateKeyPair failed: %v", err)
	}
	if kp.PrivateKey == "" || kp.PublicKey == "" {
		t.Fatalf("expected non-empty keys, got %+v", kp)
	}
	if err := ValidatePublicKey(kp.PublicKey); err != nil {
		t.Fatalf("ValidatePublicKey failed: %v", err)
	}

	derived, err := DerivePublicKey(kp.PrivateKey)
	if err != nil {
		t.Fatalf("DerivePublicKey failed: %v", err)
	}
	if derived != kp.PublicKey {
		t.Fatalf("derived public key mismatch: got %s, want %s", derived, kp.PublicKey)
	}
}

func TestValidatePublicKeyRejectsInvalidInputs(t *testing.T) {
	zero := base64.StdEncoding.EncodeToString(make([]byte, KeySize))
	cases := []struct {
		name string
		key  string
	}{
		{name: "empty", key: ""},
		{name: "bad base64", key: "not-valid-base64!!!"},
		{name: "wrong length", key: base64.StdEncoding.EncodeToString([]byte("short"))},
		{name: "all zero", key: zero},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := ValidatePublicKey(strings.TrimSpace(tc.key)); err == nil {
				t.Fatalf("expected validation error for case %q", tc.name)
			}
		})
	}
}
