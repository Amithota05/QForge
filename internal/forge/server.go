package forge

import (
	"embed"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

//go:embed web/*
var ui embed.FS

type bucket struct {
	count int
	start time.Time
}
type handler struct {
	v      *Vault
	mu     sync.Mutex
	limits map[string]bucket
	slots  chan struct{}
}

func (v *Vault) Handler() http.Handler {
	return &handler{v: v, limits: make(map[string]bucket), slots: make(chan struct{}, 16)}
}

func (h *handler) allow(key string, max int) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	b := h.limits[key]
	if time.Since(b.start) >= time.Minute {
		b = bucket{start: time.Now()}
	}
	if b.count >= max {
		return false
	}
	b.count++
	h.limits[key] = b
	return true
}

func metrics(t *tenant) string {
	var b strings.Builder
	fmt.Fprintf(&b, "qforge_projects %d\n", len(t.Projects))
	for _, action := range []string{"request", "approve", "reject", "rotate", "policy", "revoke", "check", "check-failed"} {
		fmt.Fprintf(&b, "qforge_operations_total{operation=%q} %d\n", action, t.Totals[action])
	}
	for _, policy := range []string{Dual, PQ, Classic} {
		n := 0
		for _, p := range t.Projects {
			if p.Policy == policy {
				n++
			}
		}
		fmt.Fprintf(&b, "qforge_policy_projects{policy=%q} %d\n", policy, n)
	}
	return b.String()
}

func fail(w http.ResponseWriter, status int, code string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	fmt.Fprintf(w, "{\"error\":%q}\n", code)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	path := r.URL.Path
	if r.RequestURI != path || r.URL.RawQuery != "" || len(r.Header.Values("Origin")) > 1 {
		fail(w, 400, "invalid_request")
		return
	}
	if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host && origin != "https://"+r.Host {
		fail(w, 403, "foreign_origin")
		return
	}
	if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
		fail(w, 403, "foreign_origin")
		return
	}
	if r.Method == "GET" {
		switch path {
		case "/healthz":
			w.Header().Set("Content-Type", "application/json")
			io.WriteString(w, `{"status":"up"}`)
			return
		case "/", "/app.js", "/style.css", "/mark.svg":
			if path == "/" {
				path = "/index.html"
			}
			data, err := ui.ReadFile("web" + path)
			if err != nil {
				fail(w, 404, "not_found")
				return
			}
			w.Header().Set("Content-Type", map[string]string{"/index.html": "text/html; charset=utf-8", "/app.js": "text/javascript; charset=utf-8", "/style.css": "text/css", "/mark.svg": "image/svg+xml"}[path])
			w.Write(data)
			return
		}
	}
	if !strings.HasPrefix(path, "/api/v1/") {
		fail(w, 404, "not_found")
		return
	}
	action := strings.TrimPrefix(path, "/api/v1/")
	_, post := routes[action]
	if !post && action != "state" && action != "audit" && action != "metrics" && action != "cbom" {
		fail(w, 404, "not_found")
		return
	}
	if (post && r.Method != "POST") || (!post && r.Method != "GET") {
		fail(w, 405, "method_not_allowed")
		return
	}
	header := r.Header.Get("Authorization")
	user, ok := h.v.users[sum([]byte(strings.TrimPrefix(header, "Bearer ")))]
	if !ok || !strings.HasPrefix(header, "Bearer ") || len(r.Header.Values("Authorization")) != 1 {
		host, _, _ := net.SplitHostPort(r.RemoteAddr)
		// Fixed shards prevent unbounded allocation from unauthenticated addresses.
		if !h.allow("anon/"+sum([]byte(host))[:2], 30) {
			fail(w, 429, "rate_limited")
			return
		}
		fail(w, 401, "unauthorized")
		return
	}
	if !h.allow(user.org+"/"+user.role, 240) {
		fail(w, 429, "rate_limited")
		return
	}
	select {
	case h.slots <- struct{}{}:
		defer func() { <-h.slots }()
	default:
		fail(w, 503, "busy")
		return
	}
	var body []byte
	if post {
		if len(r.Header.Values("Content-Type")) != 1 || r.Header.Get("Content-Type") != "application/json" || r.Header.Get("Content-Encoding") != "" {
			fail(w, 415, "json_required")
			return
		}
		var err error
		body, err = io.ReadAll(http.MaxBytesReader(w, r.Body, MaxPacket))
		if err != nil {
			fail(w, 413, "invalid_body")
			return
		}
	}
	result, err := h.v.execute(user, action, body)
	if err != nil {
		var f failure
		if errors.As(err, &f) {
			fail(w, f.status, f.code)
		} else {
			log.Print("operation failed; check storage and vault integrity")
			fail(w, 503, "service_unavailable")
		}
		return
	}
	if action == "metrics" {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		io.WriteString(w, result.(string))
		return
	}
	data, err := json.Marshal(result)
	if err != nil {
		fail(w, 500, "encoding_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Write(data)
}
