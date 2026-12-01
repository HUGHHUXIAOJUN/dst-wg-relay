// Package wgkey provides pure-stdlib Curve25519 (X25519) key generation and
// validation compatible with WireGuard base64 key formats.
package wgkey

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const KeySize = 32

var (
	ErrInvalidKeyLength = errors.New("wgkey: decoded key must be 32 bytes")
	ErrZeroKey          = errors.New("wgkey: all-zero key is not allowed")
)

// KeyPair stores a base64-encoded WireGuard X25519 key pair.
type KeyPair struct {
	PrivateKey string `json:"private_key"`
	PublicKey  string `json:"public_key"`
}

// GenerateKeyPair creates a fresh clamped X25519 private/public key pair.
func GenerateKeyPair() (KeyPair, error) {
	var raw [KeySize]byte
	if _, err := io.ReadFull(rand.Reader, raw[:]); err != nil {
		return KeyPair{}, fmt.Errorf("read random bytes: %w", err)
	}
	// Apply WireGuard / Curve25519 clamping so the encoded private key matches wg genkey.
	raw[0] &= 248
	raw[31] &= 127
	raw[31] |= 64

	priv, err := ecdh.X25519().NewPrivateKey(raw[:])
	if err != nil {
		return KeyPair{}, fmt.Errorf("create x25519 private key: %w", err)
	}
	return KeyPair{
		PrivateKey: base64.StdEncoding.EncodeToString(priv.Bytes()),
		PublicKey:  base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()),
	}, nil
}

// DerivePublicKey derives the base64 public key from a base64 private key.
func DerivePublicKey(privBase64 string) (string, error) {
	raw, err := decodeKey(privBase64)
	if err != nil {
		return "", err
	}
	priv, err := ecdh.X25519().NewPrivateKey(raw)
	if err != nil {
		return "", fmt.Errorf("parse x25519 private key: %w", err)
	}
	return base64.StdEncoding.EncodeToString(priv.PublicKey().Bytes()), nil
}

// ValidatePublicKey verifies a base64-encoded WireGuard public key is well-formed and non-zero.
func ValidatePublicKey(pubBase64 string) error {
	raw, err := decodeKey(pubBase64)
	if err != nil {
		return err
	}
	if isAllZero(raw) {
		return ErrZeroKey
	}
	if _, err := ecdh.X25519().NewPublicKey(raw); err != nil {
		return fmt.Errorf("invalid x25519 public key: %w", err)
	}
	return nil
}

func decodeKey(encoded string) ([]byte, error) {
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, fmt.Errorf("decode base64 key: %w", err)
	}
	if len(raw) != KeySize {
		return nil, ErrInvalidKeyLength
	}
	return raw, nil
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
