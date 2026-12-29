package auth

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestTokenPrecedenceAndValidation(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "token")
	if err := os.WriteFile(file, []byte("file-token-0123456789\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := map[string]string{"AI_HEK_TOKEN": "env-token-0123456789"}
	tok, src, err := ResolveToken(file, func(k string) string { return env[k] })
	if err != nil || src != "environment" || tok != env["AI_HEK_TOKEN"] {
		t.Fatalf("env precedence: %q %q %v", tok, src, err)
	}
	empty := func(string) string { return "" }
	tok, src, err = ResolveToken(file, empty)
	if err != nil || src != "file" || tok != "file-token-0123456789" {
		t.Fatalf("file fallback: %q %q %v", tok, src, err)
	}
	if _, _, err := ResolveToken("", empty); err == nil {
		t.Fatal("expected refusal with no token")
	}
	env["AI_HEK_TOKEN"] = "short"
	if _, _, err := ResolveToken(file, func(k string) string { return env[k] }); err == nil {
		t.Fatal("short env token accepted")
	}
}

func TestGenerateTokenAndConstantTimeCompare(t *testing.T) {
	a, err := GenerateToken()
	if err != nil {
		t.Fatal(err)
	}
	b, _ := GenerateToken()
	if len(a) < 40 || a == b {
		t.Fatalf("bad token %q %q", a, b)
	}
	if !TokenEqual(a, a) || TokenEqual(a, b) || TokenEqual(a, a+"x") {
		t.Fatal("token comparison wrong")
	}
}

func TestSessionsExpireAndAreStoredHashed(t *testing.T) {
	now := time.Unix(1000, 0)
	s := NewSessions(time.Hour, func() time.Time { return now })
	id, csrf, exp, err := s.Create()
	if err != nil {
		t.Fatal(err)
	}
	if id == "" || csrf == "" || !exp.Equal(now.Add(time.Hour)) {
		t.Fatalf("bad session: %q %q %v", id, csrf, exp)
	}
	sess, ok := s.Lookup(id)
	if !ok || sess.CSRF != csrf {
		t.Fatal("lookup failed")
	}
	for h := range s.byHash {
		if strings.Contains(string(h[:]), id) {
			t.Fatal("raw session id stored")
		}
	}
	now = now.Add(time.Hour + time.Second)
	if _, ok := s.Lookup(id); ok {
		t.Fatal("expired session still valid")
	}
	id2, _, _, _ := s.Create()
	s.Delete(id2)
	if _, ok := s.Lookup(id2); ok {
		t.Fatal("deleted session still valid")
	}
}

func TestLoginLimiter(t *testing.T) {
	now := time.Unix(0, 0)
	l := NewLoginLimiter(2, time.Minute, func() time.Time { return now })
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("first attempt denied")
	}
	l.Fail("ip")
	l.Fail("ip")
	if ok, wait := l.Allow("ip"); ok || wait <= 0 {
		t.Fatal("third attempt should be limited")
	}
	if ok, _ := l.Allow("other"); !ok {
		t.Fatal("other key should pass")
	}
	now = now.Add(time.Minute + time.Second)
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("limit should expire")
	}
	l.Fail("ip")
	l.Succeed("ip")
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("success should clear failures")
	}
}
