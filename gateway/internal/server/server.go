// Package server wires the gateway's dependencies into the data-path and admin handlers.
package server

import (
	"io"
	"log/slog"
	"net/http"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/admin"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/approvals"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/audit"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/auth"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/detector"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/guard"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/llm"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/mcp"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/metrics"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/policy"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/ratelimit"
)

type Config struct {
	PolicyPath string
	AdminToken string
	JWTSecret  string
	JWKSURL    string
	Chain      string
	Stdout     io.Writer // audit mirror when audit.stdout is true
	Log        *slog.Logger
}

type Gateway struct {
	Deps      *guard.Deps
	Approvals *approvals.Store
	Limiter   *ratelimit.Limiter
	LLM       *llm.Handler
	MCP       *mcp.Handler
	Data      http.Handler
	Admin     http.Handler
	cfg       Config
}

func New(p *policy.Policy, cfg Config) (*Gateway, error) {
	var stdout io.Writer
	if p.Audit.Stdout {
		stdout = cfg.Stdout
	}
	al, err := audit.Open(p.Audit.Path, stdout, cfg.Chain)
	if err != nil {
		return nil, err
	}
	if cfg.Log == nil {
		cfg.Log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	store := policy.NewStore(p)
	a := &auth.Authenticator{Policy: store}
	if cfg.JWTSecret != "" {
		a.HSSecret = []byte(cfg.JWTSecret)
	}
	if cfg.JWKSURL != "" {
		a.JWKS = auth.NewJWKS(cfg.JWKSURL)
	}
	d := &guard.Deps{Policy: store, Detector: detector.New(), Audit: al, Metrics: metrics.New(), Auth: a, Log: cfg.Log}
	g := &Gateway{Deps: d, Approvals: approvals.New(), Limiter: ratelimit.New(), cfg: cfg}
	g.LLM = llm.New(d, g.Limiter)
	g.MCP = mcp.New(d, g.Approvals)

	data := http.NewServeMux()
	data.Handle("POST /v1/chat/completions", g.LLM)
	data.Handle("/mcp/{server}", g.MCP)
	g.health(data)
	g.Data = data

	adm := http.NewServeMux()
	(&admin.Admin{D: d, Approvals: g.Approvals, Token: cfg.AdminToken}).Routes(adm)
	g.health(adm)
	g.Admin = adm
	return g, nil
}

func (g *Gateway) health(mux *http.ServeMux) {
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		guard.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		if g.Deps.Detector.Ready(r.Context(), g.Deps.Policy.Get().Detector.URL) {
			guard.WriteJSON(w, http.StatusOK, map[string]bool{"ok": true})
			return
		}
		guard.WriteJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "detector not ready"})
	})
	mux.Handle("GET /metrics", g.Deps.Metrics.Handler())
}

// Reload re-reads the policy file (SIGHUP). A bad file leaves the live policy untouched.
func (g *Gateway) Reload() error {
	p, err := policy.Load(g.cfg.PolicyPath)
	if err != nil {
		return err
	}
	admin.Apply(g.Deps, p, "SIGHUP reload")
	return nil
}

func (g *Gateway) Close() error { return g.Deps.Audit.Close() }
