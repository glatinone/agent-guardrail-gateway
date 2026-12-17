// Package admin serves the control plane API and the embedded console on the admin listener.
package admin

import (
	"crypto/sha256"
	"crypto/subtle"
	_ "embed"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/approvals"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/audit"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/auth"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/guard"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/policy"
)

//go:embed console.html
var console []byte

type Admin struct {
	D         *guard.Deps
	Approvals *approvals.Store
	Token     string
}

// Routes registers the admin API and console on mux.
func (a *Admin) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Write(console) // nosemgrep: no-direct-write-to-responsewriter -- static embedded page, CSP set above
	})
	mux.Handle("GET /api/events", a.authed(a.events))
	mux.Handle("GET /api/policy", a.authed(a.getPolicy))
	mux.Handle("PUT /api/policy", a.authed(a.putPolicy))
	mux.Handle("GET /api/approvals", a.authed(a.listApprovals))
	mux.Handle("POST /api/approvals/{id}/approve", a.authed(a.decide(true)))
	mux.Handle("POST /api/approvals/{id}/deny", a.authed(a.decide(false)))
	mux.Handle("GET /api/audit/verify", a.authed(a.verify))
	mux.Handle("GET /api/stats", a.authed(a.stats))
}

func (a *Admin) authed(next http.HandlerFunc) http.Handler {
	want := sha256.Sum256([]byte(a.Token))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := sha256.Sum256([]byte(auth.BearerToken(r)))
		// Hashing both sides keeps the compare constant time regardless of token length.
		if a.Token == "" || subtle.ConstantTimeCompare(got[:], want[:]) != 1 {
			guard.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "admin token required"})
			return
		}
		next(w, r)
	})
}

func (a *Admin) events(w http.ResponseWriter, r *http.Request) {
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	guard.WriteJSON(w, http.StatusOK, a.D.Audit.Events(limit, r.URL.Query().Get("verdict")))
}

func (a *Admin) getPolicy(w http.ResponseWriter, _ *http.Request) {
	guard.WriteJSON(w, http.StatusOK, a.D.Policy.Get())
}

func (a *Admin) putPolicy(w http.ResponseWriter, r *http.Request) {
	body, err := guard.ReadBody(w, r)
	if err != nil {
		guard.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	p, err := policy.Parse(body)
	if err != nil {
		guard.WriteJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	Apply(a.D, p, "admin api")
	guard.WriteJSON(w, http.StatusOK, p)
}

// Apply swaps the live policy and audits the change.
func Apply(d *guard.Deps, p *policy.Policy, source string) {
	old := d.Policy.Get()
	d.Policy.Set(p)
	detail := fmt.Sprintf("policy updated via %s: %d agents, %d mcp servers, fail_open=%v", source, len(p.Agents), len(p.MCPServers), p.FailOpen)
	if old != nil && old.Audit != p.Audit {
		detail += "; audit settings apply on restart"
	}
	d.Audit.Log(audit.Entry{Agent: "admin", Route: "admin", Action: "policy_change", Verdict: "allow", Detail: detail})
}

func (a *Admin) listApprovals(w http.ResponseWriter, r *http.Request) {
	guard.WriteJSON(w, http.StatusOK, a.Approvals.List(r.URL.Query().Get("status")))
}

func (a *Admin) decide(approve bool) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		ap, err := a.Approvals.Decide(r.PathValue("id"), approve, "admin")
		switch {
		case errors.Is(err, approvals.ErrNotFound):
			guard.WriteJSON(w, http.StatusNotFound, map[string]string{"error": err.Error()})
			return
		case err != nil:
			guard.WriteJSON(w, http.StatusConflict, map[string]string{"error": err.Error()})
			return
		}
		action, verdict := "approval_denied", "block"
		if approve {
			action, verdict = "approval_approved", "allow"
		}
		a.D.Audit.Log(audit.Entry{Agent: ap.Agent, Route: "admin", Server: ap.Server, Tool: ap.Tool,
			Action: action, Verdict: verdict, Detail: ap.ID})
		guard.WriteJSON(w, http.StatusOK, ap)
	}
}

func (a *Admin) verify(w http.ResponseWriter, _ *http.Request) {
	guard.WriteJSON(w, http.StatusOK, a.D.Audit.VerifyFile())
}

func (a *Admin) stats(w http.ResponseWriter, _ *http.Request) {
	guard.WriteJSON(w, http.StatusOK, a.D.Audit.Stats())
}
