// Package ui serves the local dashboard on 127.0.0.1.
//
// Access needs a random token, handed over once in the URL printed to the
// terminal and then kept in an HttpOnly, SameSite=Strict cookie. Requests
// with an unexpected Host (DNS rebinding) or a foreign Origin are refused.
// The page loads nothing from other servers (strict CSP).
package ui

import (
	"crypto/rand"
	"crypto/subtle"
	"embed"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/shaznishiraz/minimcps/internal/approvals"
	"github.com/shaznishiraz/minimcps/internal/audit"
	"github.com/shaznishiraz/minimcps/internal/config"
	"github.com/shaznishiraz/minimcps/internal/state"
)

//go:embed web
var web embed.FS

const cookieName = "minimcps_session"

// Server is the dashboard.
type Server struct {
	cfg   *config.Config
	proj  *state.Project
	queue *approvals.Queue
	token string
	host  string // expected Host header, e.g. 127.0.0.1:53412
}

// New prepares a dashboard for one project.
func New(cfg *config.Config, proj *state.Project) (*Server, error) {
	b := make([]byte, 24)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	return &Server{cfg: cfg, proj: proj, queue: approvals.New(proj), token: hex.EncodeToString(b)}, nil
}

// Listen binds to addr, which must be a loopback address. It returns the
// listener and the one-time URL to open.
func (s *Server) Listen(addr string) (net.Listener, string, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, "", err
	}
	if ip := net.ParseIP(host); ip == nil || !ip.IsLoopback() {
		return nil, "", errors.New("the dashboard only listens on a loopback address such as 127.0.0.1")
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	s.host = ln.Addr().String()
	return ln, "http://" + s.host + "/?t=" + s.token, nil
}

// Handler returns the HTTP handler.
func (s *Server) Handler() http.Handler {
	static, _ := fs.Sub(web, "web")
	files := http.FileServer(http.FS(static))
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/state", s.state)
	mux.HandleFunc("POST /api/approvals/{id}/{action}", s.decide)
	mux.Handle("GET /", files)
	return s.guard(mux)
}

func (s *Server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("Cache-Control", "no-store")
		if r.Host != s.host {
			http.Error(w, "unexpected host", http.StatusForbidden)
			return
		}
		if t := r.URL.Query().Get("t"); t != "" && r.Method == http.MethodGet && r.URL.Path == "/" {
			if !s.validToken(t) {
				http.Error(w, "invalid link; restart `minimcps ui` for a new one", http.StatusForbidden)
				return
			}
			http.SetCookie(w, &http.Cookie{Name: cookieName, Value: s.token, Path: "/", HttpOnly: true, SameSite: http.SameSiteStrictMode})
			http.Redirect(w, r, "/", http.StatusSeeOther)
			return
		}
		c, err := r.Cookie(cookieName)
		if err != nil || !s.validToken(c.Value) {
			http.Error(w, "open the link printed by `minimcps ui`", http.StatusUnauthorized)
			return
		}
		if r.Method != http.MethodGet {
			if o := r.Header.Get("Origin"); o != "http://"+s.host || r.Header.Get("X-MiniMCPs") != "1" {
				http.Error(w, "cross-origin request refused", http.StatusForbidden)
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) validToken(t string) bool {
	return subtle.ConstantTimeCompare([]byte(t), []byte(s.token)) == 1
}

type pluginView struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Enabled bool   `json:"enabled"`
	Target  string `json:"target"`
}

func (s *Server) state(w http.ResponseWriter, _ *http.Request) {
	pending, _ := s.queue.Pending()
	events, _ := audit.Recent(s.proj.AuditDir(), 50)
	var plugins []pluginView
	if p := s.cfg.Plugins.Postgres; p != nil {
		target := p.User + "@" + p.Host + ":" + itoa(p.Port) + "/" + p.Database
		plugins = append(plugins, pluginView{ID: "pg", Name: "Postgres", Enabled: p.Enabled, Target: target})
	}
	if g := s.cfg.Plugins.GraphQL; g != nil {
		plugins = append(plugins, pluginView{ID: "gql", Name: "GraphQL", Enabled: g.Enabled, Target: g.Endpoint})
	}
	if a := s.cfg.Plugins.AzureDevOps; a != nil {
		plugins = append(plugins, pluginView{ID: "ado", Name: "Azure DevOps", Enabled: a.Enabled, Target: a.Organization + "/" + a.Project})
	}
	writeJSON(w, map[string]any{
		"project": s.cfg.Project,
		"dir":     s.proj.Dir,
		"mode":    s.cfg.Policy.Mode,
		"plugins": plugins,
		"pending": nonNil(pending),
		"audit":   nonNil(events),
		"now":     time.Now().UTC(),
	})
}

func (s *Server) decide(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Reason string `json:"reason"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	_ = json.NewDecoder(r.Body).Decode(&body)
	action := r.PathValue("action")
	if action != "approve" && action != "deny" {
		http.Error(w, "unknown action", http.StatusNotFound)
		return
	}
	reason := strings.TrimSpace(body.Reason)
	if len(reason) > 500 {
		reason = reason[:500]
	}
	if err := s.queue.Decide(r.PathValue("id"), action == "approve", reason, "dashboard"); err != nil {
		http.Error(w, err.Error(), http.StatusNotFound)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

func nonNil[T any](s []T) []T {
	if s == nil {
		return []T{}
	}
	return s
}

func itoa(n int) string {
	b, _ := json.Marshal(n)
	return string(b)
}
