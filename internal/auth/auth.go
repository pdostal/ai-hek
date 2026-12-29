package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	SessionCookie = "ai_hek_session"
	CSRFCookie    = "ai_hek_csrf"
	CSRFHeader    = "X-CSRF-Token"
	minTokenLen   = 16
	maxSessions   = 1024
)

// ResolveToken applies precedence: AI_HEK_TOKEN, then the configured token
// file, otherwise refuse to start.
func ResolveToken(tokenFile string, getenv func(string) string) (token string, source string, err error) {
	if v := strings.TrimSpace(getenv("AI_HEK_TOKEN")); v != "" {
		if len(v) < minTokenLen {
			return "", "", fmt.Errorf("AI_HEK_TOKEN is shorter than %d characters", minTokenLen)
		}
		return v, "environment", nil
	}
	if tokenFile != "" {
		data, err := os.ReadFile(tokenFile)
		if err != nil {
			return "", "", fmt.Errorf("read token file: %w", err)
		}
		v := strings.TrimSpace(string(data))
		if v == "" {
			return "", "", errors.New("token file is empty")
		}
		if len(v) < minTokenLen {
			return "", "", fmt.Errorf("token in %s is shorter than %d characters", tokenFile, minTokenLen)
		}
		return v, "file", nil
	}
	return "", "", errors.New("no authentication token configured: set AI_HEK_TOKEN or auth.token_file")
}

// GenerateToken returns a 256-bit random URL-safe token.
func GenerateToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("generate token: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// TokenEqual compares two tokens in constant time via fixed-length digests.
func TokenEqual(a, b string) bool {
	ha, hb := sha256.Sum256([]byte(a)), sha256.Sum256([]byte(b))
	return subtle.ConstantTimeCompare(ha[:], hb[:]) == 1
}

// Session is an authenticated web session. The raw identifier exists only in
// the cookie; the server stores its SHA-256 digest.
type Session struct {
	IDHash    [32]byte
	CSRF      string
	ExpiresAt time.Time
}

// Sessions is a bounded session store, optionally persisted to a state file.
type Sessions struct {
	mu        sync.Mutex
	duration  time.Duration
	byHash    map[[32]byte]*Session
	now       func() time.Time
	path      string
	tokenHash [32]byte
	onError   func(error)
}

func NewSessions(duration time.Duration, now func() time.Time) *Sessions {
	if now == nil {
		now = time.Now
	}
	if duration <= 0 {
		duration = 24 * time.Hour
	}
	return &Sessions{duration: duration, byHash: map[[32]byte]*Session{}, now: now}
}

type storedSession struct {
	IDHash    string    `json:"id_hash"`
	CSRF      string    `json:"csrf"`
	ExpiresAt time.Time `json:"expires_at"`
}

type storedSessions struct {
	Version   int             `json:"version"`
	TokenHash string          `json:"token_hash"`
	Sessions  []storedSession `json:"sessions"`
}

const sessionStoreVersion = 1

// NewPersistentSessions loads sessions from path and saves mutations to it.
// Sessions are bound to the token digest: rotating the token discards them.
func NewPersistentSessions(duration time.Duration, now func() time.Time, path, token string, onError func(error)) (*Sessions, error) {
	s := NewSessions(duration, now)
	s.path = path
	s.tokenHash = sha256.Sum256([]byte(token))
	if onError == nil {
		onError = func(error) {}
	}
	s.onError = onError
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read session file: %w", err)
	}
	var f storedSessions
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse session file: %w", err)
	}
	if f.Version != sessionStoreVersion || !TokenEqual(f.TokenHash, hex.EncodeToString(s.tokenHash[:])) {
		return s, nil
	}
	current := s.now()
	for _, st := range f.Sessions {
		hb, err := hex.DecodeString(st.IDHash)
		if err != nil || len(hb) != 32 || st.CSRF == "" || !st.ExpiresAt.After(current) {
			continue
		}
		var h [32]byte
		copy(h[:], hb)
		s.byHash[h] = &Session{IDHash: h, CSRF: st.CSRF, ExpiresAt: st.ExpiresAt}
	}
	for len(s.byHash) > maxSessions {
		s.evictOldestLocked()
	}
	return s, nil
}

func (s *Sessions) evictOldestLocked() {
	var oldest [32]byte
	var oldestExpiry time.Time
	first := true
	for h, existing := range s.byHash {
		if first || existing.ExpiresAt.Before(oldestExpiry) {
			oldest, oldestExpiry, first = h, existing.ExpiresAt, false
		}
	}
	if !first {
		delete(s.byHash, oldest)
	}
}

func (s *Sessions) saveLocked() {
	if s.path == "" {
		return
	}
	f := storedSessions{Version: sessionStoreVersion, TokenHash: hex.EncodeToString(s.tokenHash[:])}
	for h, sess := range s.byHash {
		f.Sessions = append(f.Sessions, storedSession{IDHash: hex.EncodeToString(h[:]), CSRF: sess.CSRF, ExpiresAt: sess.ExpiresAt})
	}
	data, err := json.Marshal(f)
	if err != nil {
		s.onError(err)
		return
	}
	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		s.onError(err)
		return
	}
	tmp, err := os.CreateTemp(dir, ".sessions-*")
	if err != nil {
		s.onError(err)
		return
	}
	name := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			_ = tmp.Close()
			_ = os.Remove(name)
		}
	}()
	if err := tmp.Chmod(0o600); err != nil {
		s.onError(err)
		return
	}
	if _, err := tmp.Write(data); err != nil {
		s.onError(err)
		return
	}
	if err := tmp.Sync(); err != nil {
		s.onError(err)
		return
	}
	if err := tmp.Close(); err != nil {
		s.onError(err)
		return
	}
	if err := os.Rename(name, s.path); err != nil {
		s.onError(err)
		return
	}
	ok = true
}

func randomString(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// Create allocates a session and returns the raw cookie identifier and CSRF token.
func (s *Sessions) Create() (id, csrf string, expires time.Time, err error) {
	id, err = randomString(32)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("generate session id: %w", err)
	}
	csrf, err = randomString(32)
	if err != nil {
		return "", "", time.Time{}, fmt.Errorf("generate csrf token: %w", err)
	}
	now := s.now()
	expires = now.Add(s.duration)
	sess := &Session{IDHash: sha256.Sum256([]byte(id)), CSRF: csrf, ExpiresAt: expires}
	s.mu.Lock()
	defer s.mu.Unlock()
	for h, existing := range s.byHash {
		if !existing.ExpiresAt.After(now) {
			delete(s.byHash, h)
		}
	}
	if len(s.byHash) >= maxSessions {
		s.evictOldestLocked()
	}
	s.byHash[sess.IDHash] = sess
	s.saveLocked()
	return id, csrf, expires, nil
}

// Lookup returns a live session by raw cookie id.
func (s *Sessions) Lookup(id string) (*Session, bool) {
	if id == "" {
		return nil, false
	}
	h := sha256.Sum256([]byte(id))
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.byHash[h]
	if !ok {
		return nil, false
	}
	if !sess.ExpiresAt.After(now) {
		delete(s.byHash, h)
		s.saveLocked()
		return nil, false
	}
	cp := *sess
	return &cp, true
}

// Delete removes a session by raw cookie id.
func (s *Sessions) Delete(id string) {
	if id == "" {
		return
	}
	s.mu.Lock()
	delete(s.byHash, sha256.Sum256([]byte(id)))
	s.saveLocked()
	s.mu.Unlock()
}

// LoginLimiter limits failed token attempts per client key.
type LoginLimiter struct {
	mu     sync.Mutex
	limit  int
	window time.Duration
	fails  map[string][]time.Time
	now    func() time.Time
}

func NewLoginLimiter(limit int, window time.Duration, now func() time.Time) *LoginLimiter {
	if now == nil {
		now = time.Now
	}
	return &LoginLimiter{limit: limit, window: window, fails: map[string][]time.Time{}, now: now}
}

// Allow reports whether another attempt is allowed and, if not, how long to wait.
func (l *LoginLimiter) Allow(key string) (bool, time.Duration) {
	now := l.now()
	l.mu.Lock()
	defer l.mu.Unlock()
	cutoff := now.Add(-l.window)
	kept := l.fails[key][:0]
	for _, t := range l.fails[key] {
		if t.After(cutoff) {
			kept = append(kept, t)
		}
	}
	if len(kept) == 0 {
		delete(l.fails, key)
	} else {
		l.fails[key] = kept
	}
	if len(kept) >= l.limit {
		return false, kept[0].Add(l.window).Sub(now)
	}
	return true, 0
}

// Fail records a failed attempt.
func (l *LoginLimiter) Fail(key string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if len(l.fails) > 4096 {
		cutoff := l.now().Add(-l.window)
		for k, ts := range l.fails {
			if len(ts) == 0 || !ts[len(ts)-1].After(cutoff) {
				delete(l.fails, k)
			}
		}
	}
	l.fails[key] = append(l.fails[key], l.now())
}

// Succeed clears the failure history for a key.
func (l *LoginLimiter) Succeed(key string) {
	l.mu.Lock()
	delete(l.fails, key)
	l.mu.Unlock()
}
