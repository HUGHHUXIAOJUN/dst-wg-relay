// Package auth provides pure-stdlib PBKDF2-HMAC-SHA256 user password hashing,
// opaque portal sessions, and node enrollment/admin bearer resolution.
package auth

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/proto"
)

const (
	pbkdf2Iterations = 100000
	saltBytes        = 16
	hashBytes        = 32
	sessionTTL       = 7 * 24 * time.Hour
)

var (
	usernameRE         = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,32}$`)
	ErrInvalidUsername = errors.New("username must be 3-32 chars of [a-zA-Z0-9_-]")
	ErrWeakPassword    = errors.New("password must be at least 6 characters")
	ErrUserExists      = errors.New("username already exists")
	ErrBadCredentials  = errors.New("invalid username or password")
)

// Actor represents an authenticated or anonymous caller identity.
type Actor struct {
	Authenticated bool
	IsAdmin       bool
	Username      string
	IsEnroll      bool
}

// Service manages registered portal users and bearer token authentication.
type Service struct {
	store      store.Store
	adminToken string
}

// New creates a user and token authentication service.
func New(st store.Store, adminToken string) *Service {
	return &Service{
		store:      st,
		adminToken: adminToken,
	}
}

// Register creates a new portal user account and signs them in immediately.
func (s *Service) Register(username, password string, now time.Time) (proto.AuthResponse, error) {
	username = strings.TrimSpace(username)
	if !usernameRE.MatchString(username) {
		return proto.AuthResponse{}, ErrInvalidUsername
	}
	if strings.EqualFold(username, "admin") {
		return proto.AuthResponse{}, ErrUserExists
	}
	if len(password) < 6 {
		return proto.AuthResponse{}, ErrWeakPassword
	}

	pwHash, err := HashPassword(password)
	if err != nil {
		return proto.AuthResponse{}, err
	}
	enrollToken, err := randomPrefixedToken("enr_")
	if err != nil {
		return proto.AuthResponse{}, err
	}
	sessionToken, err := randomPrefixedToken("usr_")
	if err != nil {
		return proto.AuthResponse{}, err
	}

	nowUTC := now.UTC()
	var resp proto.AuthResponse
	err = s.store.Update(func(st *store.State) error {
		if _, exists := st.Users[username]; exists {
			return ErrUserExists
		}
		user := store.UserRecord{
			Username:     username,
			Role:         "user",
			PasswordHash: pwHash,
			EnrollToken:  enrollToken,
			CreatedAt:    nowUTC,
		}
		st.Users[username] = user
		st.EnrollTokens[enrollToken] = username
		st.Sessions[sessionToken] = store.SessionRecord{
			Token:     sessionToken,
			Username:  username,
			ExpiresAt: nowUTC.Add(sessionTTL),
		}
		resp = proto.AuthResponse{
			Token: sessionToken,
			User:  toUserView(user),
		}
		return nil
	})
	return resp, err
}

// Login validates credentials (either a registered user or username="admin" with adminToken)
// and issues a bearer session token.
func (s *Service) Login(username, password string, now time.Time) (proto.AuthResponse, error) {
	username = strings.TrimSpace(username)
	if username == "admin" && s.adminToken != "" && subtle.ConstantTimeCompare([]byte(password), []byte(s.adminToken)) == 1 {
		return proto.AuthResponse{
			Token: s.adminToken,
			User: proto.AuthUserView{
				Username:    "admin",
				Role:        "admin",
				EnrollToken: s.adminToken,
				CreatedAt:   now.UTC(),
			},
		}, nil
	}

	var resp proto.AuthResponse
	err := s.store.Update(func(st *store.State) error {
		purgeExpiredSessionsLocked(st, now)
		user, ok := st.Users[username]
		if !ok || !VerifyPassword(password, user.PasswordHash) {
			return ErrBadCredentials
		}
		sessionToken, err := randomPrefixedToken("usr_")
		if err != nil {
			return err
		}
		st.Sessions[sessionToken] = store.SessionRecord{
			Token:     sessionToken,
			Username:  username,
			ExpiresAt: now.UTC().Add(sessionTTL),
		}
		resp = proto.AuthResponse{
			Token: sessionToken,
			User:  toUserView(user),
		}
		return nil
	})
	return resp, err
}

// Authenticate resolves a bearer token into an Actor (returning unauthenticated Actor when empty/unknown).
func (s *Service) Authenticate(token string, now time.Time) Actor {
	token = strings.TrimSpace(token)
	if token == "" {
		return Actor{}
	}
	if s.adminToken != "" && subtle.ConstantTimeCompare([]byte(token), []byte(s.adminToken)) == 1 {
		return Actor{
			Authenticated: true,
			IsAdmin:       true,
			Username:      "admin",
		}
	}

	st := s.store.Snapshot()
	if sess, ok := st.Sessions[token]; ok && sess.ExpiresAt.After(now) {
		user, exists := st.Users[sess.Username]
		if exists {
			return Actor{
				Authenticated: true,
				IsAdmin:       user.Role == "admin",
				Username:      user.Username,
			}
		}
	}
	if owner, ok := st.EnrollTokens[token]; ok {
		if user, exists := st.Users[owner]; exists {
			return Actor{
				Authenticated: true,
				IsAdmin:       user.Role == "admin",
				Username:      user.Username,
				IsEnroll:      true,
			}
		}
	}
	return Actor{}
}

// GetUserView returns full user profile (including EnrollToken) for an authenticated Actor.
func (s *Service) GetUserView(actor Actor, now time.Time) (proto.AuthUserView, bool) {
	if !actor.Authenticated {
		return proto.AuthUserView{}, false
	}
	if actor.IsAdmin && actor.Username == "admin" {
		return proto.AuthUserView{
			Username:    "admin",
			Role:        "admin",
			EnrollToken: s.adminToken,
			CreatedAt:   now.UTC(),
		}, true
	}
	st := s.store.Snapshot()
	user, ok := st.Users[actor.Username]
	if !ok {
		return proto.AuthUserView{}, false
	}
	return toUserView(user), true
}

func toUserView(u store.UserRecord) proto.AuthUserView {
	return proto.AuthUserView{
		Username:    u.Username,
		Role:        u.Role,
		EnrollToken: u.EnrollToken,
		CreatedAt:   u.CreatedAt,
	}
}

func purgeExpiredSessionsLocked(st *store.State, now time.Time) {
	for tok, sess := range st.Sessions {
		if !sess.ExpiresAt.After(now) {
			delete(st.Sessions, tok)
		}
	}
}

// HashPassword produces a salted PBKDF2-HMAC-SHA256 string.
func HashPassword(password string) (string, error) {
	salt := make([]byte, saltBytes)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	dk := pbkdf2SHA256([]byte(password), salt, pbkdf2Iterations, hashBytes)
	return fmt.Sprintf("pbkdf2$%d$%s$%s",
		pbkdf2Iterations,
		base64.StdEncoding.EncodeToString(salt),
		base64.StdEncoding.EncodeToString(dk),
	), nil
}

// VerifyPassword verifies password against an encoded PBKDF2 string in constant time.
func VerifyPassword(password, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "pbkdf2" {
		return false
	}
	iters, err := strconv.Atoi(parts[1])
	if err != nil || iters < 1000 {
		return false
	}
	salt, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return false
	}
	want, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil || len(want) == 0 {
		return false
	}
	got := pbkdf2SHA256([]byte(password), salt, iters, len(want))
	return subtle.ConstantTimeCompare(got, want) == 1
}

func pbkdf2SHA256(password, salt []byte, iter, keyLen int) []byte {
	prf := hmac.New(sha256.New, password)
	hashLen := prf.Size()
	numBlocks := (keyLen + hashLen - 1) / hashLen
	dk := make([]byte, 0, numBlocks*hashLen)
	u := make([]byte, hashLen)
	t := make([]byte, hashLen)
	var blockBuf [4]byte

	for block := 1; block <= numBlocks; block++ {
		prf.Reset()
		prf.Write(salt)
		blockBuf[0] = byte(block >> 24)
		blockBuf[1] = byte(block >> 16)
		blockBuf[2] = byte(block >> 8)
		blockBuf[3] = byte(block)
		prf.Write(blockBuf[:])
		copy(u, prf.Sum(nil))
		copy(t, u)

		for i := 2; i <= iter; i++ {
			prf.Reset()
			prf.Write(u)
			copy(u, prf.Sum(nil))
			for j := range t {
				t[j] ^= u[j]
			}
		}
		dk = append(dk, t...)
	}
	return dk[:keyLen]
}

func randomPrefixedToken(prefix string) (string, error) {
	var raw [16]byte
	if _, err := rand.Read(raw[:]); err != nil {
		return "", err
	}
	return prefix + hex.EncodeToString(raw[:]), nil
}
