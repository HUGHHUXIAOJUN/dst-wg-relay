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
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"dst-wg-relay/internal/control/store"
	"dst-wg-relay/internal/pkg/proto"
)

const (
	pbkdf2Iterations  = 100000
	saltBytes         = 16
	hashBytes         = 32
	sessionTTL        = 7 * 24 * time.Hour
	maxLoginFailures  = 3
	loginLockDuration = time.Hour
	// Precomputed dummy PBKDF2-SHA256 hash so missing usernames still pay symmetric verify cost.
	dummyPasswordHash = "pbkdf2$100000$AAAAAAAAAAAAAAAAAAAAAA==$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
)

var (
	usernameRE         = regexp.MustCompile(`^[a-zA-Z0-9_-]{3,32}$`)
	ErrInvalidUsername = errors.New("用户名须为 3-32 位字母、数字、下划线或短横线")
	ErrWeakPassword    = errors.New("密码须为 6-128 位，不能与用户名相同或为纯空白，且至少包含字母/数字/符号中的两种")
	ErrUserExists      = errors.New("用户名已存在或不可使用")
	ErrBadCredentials  = errors.New("用户名或密码错误")
	ErrLoginLocked     = errors.New("登录失败次数过多，账号已被锁定 1 小时")
)

// LoginLockedError describes an active 1-hour lockout caused by repeated wrong passwords.
type LoginLockedError struct {
	LockedUntil      time.Time
	RemainingMinutes int
}

func (e *LoginLockedError) Error() string {
	mins := e.RemainingMinutes
	if mins < 1 {
		mins = 1
	}
	return fmt.Sprintf("连续密码错误已达 %d 次，该账号已被锁定 1 小时，请约 %d 分钟后再试（已运行的节点与服务端操作不受影响）", maxLoginFailures, mins)
}

func (e *LoginLockedError) Unwrap() error {
	return ErrLoginLocked
}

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
	if !validatePassword(username, password) {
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
		for existingName := range st.Users {
			if strings.EqualFold(existingName, username) {
				return ErrUserExists
			}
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

// Login validates credentials (either a registered user or username="admin" with adminToken),
// enforces a 3-attempt 1-hour account lockout persisted in store, and issues a bearer session token.
func (s *Service) Login(username, password string, now time.Time) (proto.AuthResponse, error) {
	username = strings.TrimSpace(username)
	if username == "" || password == "" {
		return proto.AuthResponse{}, ErrBadCredentials
	}
	guardKey := "user:" + strings.ToLower(username)
	nowUTC := now.UTC()

	var resp proto.AuthResponse
	var authErr error
	err := s.store.Update(func(st *store.State) error {
		purgeExpiredSessionsLocked(st, nowUTC)
		purgeExpiredGuardsLocked(st, nowUTC)

		guard := st.LoginGuards[guardKey]
		if !guard.LockedUntil.IsZero() && guard.LockedUntil.After(nowUTC) {
			mins := int(math.Ceil(guard.LockedUntil.Sub(nowUTC).Minutes()))
			authErr = &LoginLockedError{LockedUntil: guard.LockedUntil, RemainingMinutes: mins}
			return nil
		}
		if !guard.LockedUntil.IsZero() && !guard.LockedUntil.After(nowUTC) {
			guard = store.LoginGuardRecord{Key: guardKey}
		}

		if strings.EqualFold(username, "admin") {
			if s.adminToken != "" && subtle.ConstantTimeCompare([]byte(password), []byte(s.adminToken)) == 1 {
				delete(st.LoginGuards, guardKey)
				resp = proto.AuthResponse{
					Token: s.adminToken,
					User: proto.AuthUserView{
						Username:    "admin",
						Role:        "admin",
						EnrollToken: s.adminToken,
						CreatedAt:   nowUTC,
					},
				}
				return nil
			}
			authErr = recordLoginFailureLocked(st, guardKey, guard, nowUTC)
			return nil
		}

		user, matchedName := findUserCaseInsensitive(st.Users, username)
		if matchedName == "" {
			_ = VerifyPassword(password, dummyPasswordHash)
			authErr = recordLoginFailureLocked(st, guardKey, guard, nowUTC)
			return nil
		}
		if !VerifyPassword(password, user.PasswordHash) {
			authErr = recordLoginFailureLocked(st, guardKey, guard, nowUTC)
			return nil
		}

		sessionToken, tokErr := randomPrefixedToken("usr_")
		if tokErr != nil {
			return tokErr
		}
		delete(st.LoginGuards, guardKey)
		st.Sessions[sessionToken] = store.SessionRecord{
			Token:     sessionToken,
			Username:  user.Username,
			ExpiresAt: nowUTC.Add(sessionTTL),
		}
		resp = proto.AuthResponse{
			Token: sessionToken,
			User:  toUserView(user),
		}
		return nil
	})
	if err != nil {
		return proto.AuthResponse{}, err
	}
	if authErr != nil {
		return proto.AuthResponse{}, authErr
	}
	return resp, nil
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

func purgeExpiredGuardsLocked(st *store.State, now time.Time) {
	for key, g := range st.LoginGuards {
		if !g.LockedUntil.IsZero() && !g.LockedUntil.After(now) {
			delete(st.LoginGuards, key)
			continue
		}
		if g.LockedUntil.IsZero() && !g.LastFailureAt.IsZero() && now.Sub(g.LastFailureAt) > loginLockDuration {
			delete(st.LoginGuards, key)
		}
	}
}

func findUserCaseInsensitive(users map[string]store.UserRecord, username string) (store.UserRecord, string) {
	if u, ok := users[username]; ok {
		return u, username
	}
	for name, u := range users {
		if strings.EqualFold(name, username) {
			return u, name
		}
	}
	return store.UserRecord{}, ""
}

func recordLoginFailureLocked(st *store.State, guardKey string, guard store.LoginGuardRecord, now time.Time) error {
	if st.LoginGuards == nil {
		st.LoginGuards = make(map[string]store.LoginGuardRecord)
	}
	guard.Key = guardKey
	guard.Failures++
	guard.LastFailureAt = now
	if guard.Failures >= maxLoginFailures {
		guard.LockedUntil = now.Add(loginLockDuration)
		st.LoginGuards[guardKey] = guard
		return &LoginLockedError{LockedUntil: guard.LockedUntil, RemainingMinutes: int(loginLockDuration.Minutes())}
	}
	st.LoginGuards[guardKey] = guard
	remaining := maxLoginFailures - guard.Failures
	return fmt.Errorf("%w（还剩 %d 次机会，连续错 %d 次将锁定 1 小时）", ErrBadCredentials, remaining, maxLoginFailures)
}

func validatePassword(username, password string) bool {
	if len(password) > 128 || utf8.RuneCountInString(password) < 6 {
		return false
	}
	if strings.TrimSpace(password) == "" || strings.EqualFold(password, username) {
		return false
	}
	var hasLower, hasUpper, hasDigit, hasSymbol bool
	var firstRune rune
	allSame := true
	for idx, r := range password {
		if idx == 0 {
			firstRune = r
		} else if r != firstRune {
			allSame = false
		}
		if unicode.IsControl(r) {
			return false
		}
		switch {
		case unicode.IsLower(r):
			hasLower = true
		case unicode.IsUpper(r):
			hasUpper = true
		case unicode.IsDigit(r):
			hasDigit = true
		default:
			hasSymbol = true
		}
	}
	if allSame {
		return false
	}
	classes := 0
	for _, b := range []bool{hasLower, hasUpper, hasDigit, hasSymbol} {
		if b {
			classes++
		}
	}
	return classes >= 2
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
