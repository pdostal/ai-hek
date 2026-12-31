package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/pdostal/ai-hek/internal/app"
	"github.com/pdostal/ai-hek/internal/audit"
	"github.com/pdostal/ai-hek/internal/auth"
	"github.com/pdostal/ai-hek/internal/config"
)

const maxJSONBody = 64 << 10

// Controller is the subset of app.Controller used by the HTTP API.
type Controller interface {
	Status(ctx context.Context, now time.Time) app.Status
	Targets(now time.Time) []app.TargetView
	Target(id string, now time.Time) (app.TargetView, error)
	Unlock(ctx context.Context, id string, explicit *time.Duration, actor string) (app.TargetView, error)
	Lock(ctx context.Context, id string, actor string) error
	Lockdown(ctx context.Context, actor string) error
	SetInternet(ctx context.Context, enabled bool, actor string) (app.InternetView, error)
	Internet(now time.Time) app.InternetView
	Events(limit int) []audit.Event
	RecordAuthFailure(remote, reason string)
}

// ReloadFunc reloads configuration on behalf of the server.
type ReloadFunc func(ctx context.Context, actor string) (app.ReloadResult, error)

// Server serves the REST API and embedded web interface.
type Server struct {
	cfg      config.Config
	ctrl     Controller
	token    string
	sessions *auth.Sessions
	limiter  *auth.LoginLimiter
	log      *slog.Logger
	now      func() time.Time
	mux      *http.ServeMux
	web      http.Handler
	reload   ReloadFunc
}

// SetReloader installs the configuration reload callback after startup.
func (s *Server) SetReloader(fn ReloadFunc) {
	s.reload = fn
}

func New(cfg config.Config, ctrl Controller, token string, web http.Handler, log *slog.Logger, now func() time.Time) *Server {
	if log == nil {
		log = slog.Default()
	}
	if now == nil {
		now = time.Now
	}
	sessions := auth.NewSessions(cfg.Auth.SessionDuration.Duration, now)
	if cfg.Auth.SessionFile != "" {
		persisted, err := auth.NewPersistentSessions(cfg.Auth.SessionDuration.Duration, now, cfg.Auth.SessionFile, token, func(err error) {
			log.Warn("session persistence failed", "error", err)
		})
		if err != nil {
			log.Warn("session file unreadable; using in-memory sessions", "path", cfg.Auth.SessionFile, "error", err)
		} else {
			sessions = persisted
		}
	}
	s := &Server{
		cfg: cfg, ctrl: ctrl, token: token, sessions: sessions,
		limiter: auth.NewLoginLimiter(5, 5*time.Minute, now), log: log, now: now, mux: http.NewServeMux(), web: web,
	}
	s.routes()
	return s
}

func (s *Server) Handler() http.Handler {
	return s.logRequests(s.securityHeaders(s.mux))
}

func (s *Server) routes() {
	s.mux.HandleFunc("POST /api/v1/session", s.handleLogin)
	s.mux.HandleFunc("DELETE /api/v1/session", s.withAuth(s.handleLogout))
	s.mux.HandleFunc("GET /api/v1/status", s.withAuth(s.handleStatus))
	s.mux.HandleFunc("GET /api/v1/targets", s.withAuth(s.handleTargets))
	s.mux.HandleFunc("GET /api/v1/targets/{id}", s.withAuth(s.handleTarget))
	s.mux.HandleFunc("POST /api/v1/targets/{id}/unlock", s.withAuth(s.handleUnlock))
	s.mux.HandleFunc("POST /api/v1/targets/{id}/lock", s.withAuth(s.handleLock))
	s.mux.HandleFunc("POST /api/v1/lockdown", s.withAuth(s.handleLockdown))
	s.mux.HandleFunc("GET /api/v1/internet", s.withAuth(s.handleGetInternet))
	s.mux.HandleFunc("PUT /api/v1/internet", s.withAuth(s.handlePutInternet))
	s.mux.HandleFunc("GET /api/v1/events", s.withAuth(s.handleEvents))
	s.mux.HandleFunc("POST /api/v1/reload", s.withAuth(s.handleReload))
	s.mux.HandleFunc("GET /healthz", s.handleHealthz)
	s.mux.HandleFunc("GET /readyz", s.handleReadyz)
	if s.web != nil {
		s.mux.Handle("/", s.web)
	}
}

type authedHandler func(w http.ResponseWriter, r *http.Request, actor string)

func (s *Server) withAuth(next authedHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ip := clientIP(r)
		authz := r.Header.Get("Authorization")
		if authz != "" {
			fields := strings.Fields(authz)
			if len(fields) != 2 || !strings.EqualFold(fields[0], "Bearer") || !auth.TokenEqual(fields[1], s.token) {
				s.ctrl.RecordAuthFailure(ip, "invalid bearer")
				writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
				return
			}
			next(w, r, "bearer:"+ip)
			return
		}
		c, err := r.Cookie(auth.SessionCookie)
		if err != nil || c.Value == "" {
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		sess, ok := s.sessions.Lookup(c.Value)
		if !ok {
			s.clearCookies(w, r)
			writeError(w, http.StatusUnauthorized, "unauthorized", "authentication required")
			return
		}
		switch r.Method {
		case http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
			hdr := r.Header.Get(auth.CSRFHeader)
			if hdr == "" || !auth.TokenEqual(hdr, sess.CSRF) {
				s.ctrl.RecordAuthFailure(ip, "csrf check failed")
				writeError(w, http.StatusForbidden, "csrf_failed", "missing or invalid CSRF token")
				return
			}
		}
		next(w, r, "session:"+ip)
	}
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) secureCookies(r *http.Request) bool {
	return r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https")
}

func (s *Server) setSessionCookies(w http.ResponseWriter, r *http.Request, id, csrf string, expires time.Time) {
	maxAge := int(time.Until(expires).Seconds())
	if maxAge < 1 {
		maxAge = 1
	}
	secure := s.secureCookies(r)
	http.SetCookie(w, &http.Cookie{
		Name: auth.SessionCookie, Value: id, Path: "/", Expires: expires, MaxAge: maxAge,
		HttpOnly: true, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
	http.SetCookie(w, &http.Cookie{
		Name: auth.CSRFCookie, Value: csrf, Path: "/", Expires: expires, MaxAge: maxAge,
		HttpOnly: false, Secure: secure, SameSite: http.SameSiteStrictMode,
	})
}

func (s *Server) clearCookies(w http.ResponseWriter, r *http.Request) {
	secure := s.secureCookies(r)
	past := time.Unix(1, 0)
	for _, c := range []struct {
		name     string
		httpOnly bool
	}{{auth.SessionCookie, true}, {auth.CSRFCookie, false}} {
		http.SetCookie(w, &http.Cookie{Name: c.name, Value: "", Path: "/", Expires: past, MaxAge: -1, HttpOnly: c.httpOnly, Secure: secure, SameSite: http.SameSiteStrictMode})
	}
}

func sameOrigin(r *http.Request) bool {
	origin := r.Header.Get("Origin")
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	return strings.EqualFold(u.Host, r.Host)
}

func requireJSON(w http.ResponseWriter, r *http.Request) bool {
	ct := r.Header.Get("Content-Type")
	if !strings.HasPrefix(strings.ToLower(ct), "application/json") {
		writeError(w, http.StatusUnsupportedMediaType, "unsupported_media_type", "Content-Type must be application/json")
		return false
	}
	return true
}

var errEmptyBody = errors.New("empty body")

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any) error {
	r.Body = http.MaxBytesReader(w, r.Body, maxJSONBody)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(dst)
	if errors.Is(err, io.EOF) {
		return errEmptyBody
	}
	if err != nil {
		return err
	}
	if dec.More() {
		return errors.New("unexpected trailing data")
	}
	var extra any
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return errors.New("unexpected trailing data")
	}
	return nil
}

type loginRequest struct {
	Token string `json:"token"`
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	if !sameOrigin(r) {
		writeError(w, http.StatusForbidden, "bad_origin", "cross-origin login is not allowed")
		return
	}
	if !requireJSON(w, r) {
		return
	}
	ip := clientIP(r)
	if ok, wait := s.limiter.Allow(ip); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(wait.Seconds())+1))
		writeError(w, http.StatusTooManyRequests, "rate_limited", "too many login attempts; try again later")
		return
	}
	var req loginRequest
	if err := decodeJSON(w, r, &req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	if req.Token == "" || !auth.TokenEqual(req.Token, s.token) {
		s.limiter.Fail(ip)
		s.ctrl.RecordAuthFailure(ip, "invalid token at login")
		writeError(w, http.StatusUnauthorized, "invalid_token", "invalid token")
		return
	}
	s.limiter.Succeed(ip)
	id, csrf, expires, err := s.sessions.Create()
	if err != nil {
		s.log.Error("session create failed", "error", err)
		writeError(w, http.StatusInternalServerError, "internal_error", "could not create session")
		return
	}
	s.setSessionCookies(w, r, id, csrf, expires)
	writeJSON(w, http.StatusOK, map[string]any{"expires_at": expires.UTC(), "csrf_token": csrf})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request, actor string) {
	if c, err := r.Cookie(auth.SessionCookie); err == nil {
		s.sessions.Delete(c.Value)
	}
	s.clearCookies(w, r)
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleHealthz(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleReadyz(w http.ResponseWriter, r *http.Request) {
	st := s.ctrl.Status(r.Context(), s.now())
	if !st.Ready {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

func (s *Server) handleStatus(w http.ResponseWriter, r *http.Request, _ string) {
	writeJSON(w, http.StatusOK, s.ctrl.Status(r.Context(), s.now()))
}

func (s *Server) handleTargets(w http.ResponseWriter, r *http.Request, _ string) {
	writeJSON(w, http.StatusOK, map[string]any{"targets": s.ctrl.Targets(s.now())})
}

func (s *Server) handleTarget(w http.ResponseWriter, r *http.Request, _ string) {
	t, err := s.ctrl.Target(r.PathValue("id"), s.now())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, t)
}

type unlockRequest struct {
	Duration string `json:"duration"`
}

func (s *Server) handleUnlock(w http.ResponseWriter, r *http.Request, actor string) {
	if !requireJSON(w, r) {
		return
	}
	var req unlockRequest
	err := decodeJSON(w, r, &req)
	if err != nil && !errors.Is(err, errEmptyBody) {
		writeError(w, http.StatusBadRequest, "invalid_json", "invalid request body")
		return
	}
	var explicit *time.Duration
	if req.Duration != "" {
		d, perr := config.ParseDuration(req.Duration)
		if perr != nil {
			writeError(w, http.StatusUnprocessableEntity, "invalid_duration", perr.Error())
			return
		}
		explicit = &d
	}
	tv, err := s.ctrl.Unlock(r.Context(), r.PathValue("id"), explicit, actor)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tv)
}

func (s *Server) handleLock(w http.ResponseWriter, r *http.Request, actor string) {
	id := r.PathValue("id")
	if err := s.ctrl.Lock(r.Context(), id, actor); err != nil {
		writeMappedError(w, err)
		return
	}
	tv, err := s.ctrl.Target(id, s.now())
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, tv)
}

func (s *Server) handleLockdown(w http.ResponseWriter, r *http.Request, actor string) {
	if err := s.ctrl.Lockdown(r.Context(), actor); err != nil {
		writeMappedError(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleGetInternet(w http.ResponseWriter, r *http.Request, _ string) {
	writeJSON(w, http.StatusOK, s.ctrl.Internet(s.now()))
}

type internetRequest struct {
	Enabled *bool `json:"enabled"`
}

func (s *Server) handlePutInternet(w http.ResponseWriter, r *http.Request, actor string) {
	if !requireJSON(w, r) {
		return
	}
	var req internetRequest
	if err := decodeJSON(w, r, &req); err != nil || req.Enabled == nil {
		writeError(w, http.StatusBadRequest, "invalid_json", "body must be {\"enabled\": true|false}")
		return
	}
	iv, err := s.ctrl.SetInternet(r.Context(), *req.Enabled, actor)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, iv)
}

func (s *Server) handleReload(w http.ResponseWriter, r *http.Request, actor string) {
	if s.reload == nil {
		writeError(w, http.StatusServiceUnavailable, "reload_unavailable", "configuration reload is not available")
		return
	}
	res, err := s.reload(r.Context(), actor)
	if err != nil {
		writeMappedError(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":           "reloaded",
		"targets":          res.Targets,
		"hostnames":        res.Hostnames,
		"default_duration": res.DefaultDuration,
	})
}

func (s *Server) handleEvents(w http.ResponseWriter, r *http.Request, _ string) {
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil || n < 1 || n > 500 {
			writeError(w, http.StatusBadRequest, "invalid_limit", "limit must be between 1 and 500")
			return
		}
		limit = n
	}
	ev := s.ctrl.Events(limit)
	if ev == nil {
		ev = []audit.Event{}
	}
	writeJSON(w, http.StatusOK, app.EventsResponse{Events: ev})
}

func writeMappedError(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, app.ErrUnknownTarget):
		writeError(w, http.StatusNotFound, "unknown_target", "target not found")
	case errors.Is(err, app.ErrNoResolved):
		writeError(w, http.StatusUnprocessableEntity, "target_unresolved", "target has no resolved addresses")
	case errors.Is(err, app.ErrNotReady):
		writeError(w, http.StatusServiceUnavailable, "not_ready", "enforcement is not ready; no change was made")
	case errors.Is(err, app.ErrInvalidConfig):
		writeError(w, http.StatusUnprocessableEntity, "invalid_config", err.Error())
	case errors.Is(err, app.ErrRestartRequired):
		writeError(w, http.StatusConflict, "restart_required", err.Error())
	case errors.Is(err, context.DeadlineExceeded):
		writeError(w, http.StatusGatewayTimeout, "timeout", "enforcement operation timed out; no change was made")
	default:
		writeError(w, http.StatusInternalServerError, "enforcement_failed", "firewall operation failed; no change was made")
	}
}

type apiError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
}

func writeError(w http.ResponseWriter, status int, code, message string) {
	writeJSON(w, status, map[string]apiError{"error": {Code: code, Message: message}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	if status == http.StatusNoContent {
		return
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(true)
	_ = enc.Encode(v)
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if s.secureCookies(r) {
			h.Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(code int) {
	if r.status == 0 {
		r.status = code
	}
	r.ResponseWriter.WriteHeader(code)
}

func (r *statusRecorder) Write(b []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(b)
}

func (s *Server) logRequests(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rec := &statusRecorder{ResponseWriter: w}
		next.ServeHTTP(rec, r)
		if rec.status == 0 {
			rec.status = http.StatusOK
		}
		// Never log headers, bodies, cookies or query values.
		s.log.Debug("http request", "method", r.Method, "path", r.URL.Path, "status", rec.status, "remote", clientIP(r), "duration_ms", time.Since(start).Milliseconds())
	})
}
