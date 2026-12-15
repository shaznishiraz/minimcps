package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/state"
)

func server(t *testing.T) (*Server, http.Handler) {
	t.Helper()
	t.Setenv(state.HomeEnv, t.TempDir())
	proj, err := state.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	s, err := New(config.Default("x"), proj)
	if err != nil {
		t.Fatal(err)
	}
	s.host = "127.0.0.1:7777"
	return s, s.Handler()
}

func do(h http.Handler, method, target string, mod func(*http.Request)) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, target, strings.NewReader(`{}`))
	r.Host = "127.0.0.1:7777"
	if mod != nil {
		mod(r)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestTokenFlowAndGuards(t *testing.T) {
	s, h := server(t)
	cookie := &http.Cookie{Name: cookieName, Value: s.token}
	withCookie := func(r *http.Request) { r.AddCookie(cookie) }

	if w := do(h, "GET", "/api/state", nil); w.Code != http.StatusUnauthorized {
		t.Errorf("no cookie: %d", w.Code)
	}
	if w := do(h, "GET", "/?t=wrong", nil); w.Code != http.StatusForbidden {
		t.Errorf("bad token: %d", w.Code)
	}
	w := do(h, "GET", "/?t="+s.token, nil)
	if w.Code != http.StatusSeeOther || !strings.Contains(w.Header().Get("Set-Cookie"), "HttpOnly") ||
		!strings.Contains(w.Header().Get("Set-Cookie"), "SameSite=Strict") {
		t.Errorf("token exchange: %d %q", w.Code, w.Header().Get("Set-Cookie"))
	}
	if w := do(h, "GET", "/api/state", withCookie); w.Code != http.StatusOK || !strings.Contains(w.Body.String(), `"pending":[]`) {
		t.Errorf("state: %d %s", w.Code, w.Body.String())
	}
	if w := do(h, "GET", "/api/state", func(r *http.Request) { withCookie(r); r.Host = "evil.test:7777" }); w.Code != http.StatusForbidden {
		t.Errorf("rebinding host: %d", w.Code)
	}
	post := "/api/approvals/apr_0000000000000000/approve"
	if w := do(h, "POST", post, func(r *http.Request) {
		withCookie(r)
		r.Header.Set("Origin", "http://evil.test")
		r.Header.Set("X-MiniMCPs", "1")
	}); w.Code != http.StatusForbidden {
		t.Errorf("cross-origin post: %d", w.Code)
	}
	if w := do(h, "POST", post, func(r *http.Request) { withCookie(r); r.Header.Set("Origin", "http://127.0.0.1:7777") }); w.Code != http.StatusForbidden {
		t.Errorf("post without header: %d", w.Code)
	}
	if w := do(h, "POST", post, func(r *http.Request) {
		withCookie(r)
		r.Header.Set("Origin", "http://127.0.0.1:7777")
		r.Header.Set("X-MiniMCPs", "1")
	}); w.Code != http.StatusNotFound {
		t.Errorf("unknown approval: %d", w.Code)
	}
	if csp := do(h, "GET", "/", withCookie).Header().Get("Content-Security-Policy"); !strings.Contains(csp, "default-src 'self'") {
		t.Errorf("missing CSP: %q", csp)
	}
}

func TestListenRefusesNonLoopback(t *testing.T) {
	s, _ := server(t)
	if _, _, err := s.Listen("0.0.0.0:0"); err == nil {
		t.Fatal("listened on all interfaces")
	}
}
