// Package llm guards POST /v1/chat/completions (docs/API.md section 2, LLM route).
package llm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/audit"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/detector"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/guard"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/ratelimit"
)

const route = "llm"
const action = "chat.completions"

type Handler struct {
	D       *guard.Deps
	Limiter *ratelimit.Limiter
	HTTP    *http.Client
}

func New(d *guard.Deps, l *ratelimit.Limiter) *Handler {
	return &Handler{D: d, Limiter: l, HTTP: &http.Client{Timeout: 120 * time.Second}}
}

func apiError(w http.ResponseWriter, status int, typ, msg string, extra map[string]any) {
	e := map[string]any{"type": typ, "message": msg}
	for k, v := range extra {
		e[k] = v
	}
	guard.WriteJSON(w, status, map[string]any{"error": e})
}

// messageText returns string content, or the text parts of array content joined by newlines.
func messageText(m map[string]any) string {
	switch c := m["content"].(type) {
	case string:
		return c
	case []any:
		var parts []string
		for _, p := range c {
			if pm, ok := p.(map[string]any); ok {
				if s, ok := pm["text"].(string); ok {
					parts = append(parts, s)
				}
			}
		}
		return strings.Join(parts, "\n")
	}
	return ""
}

func decode(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ag, err := h.D.Auth.Identify(r)
	if err != nil {
		h.D.Metrics.Request(route, "unauthorized")
		apiError(w, http.StatusUnauthorized, "unauthorized", "missing or unknown credentials", nil)
		return
	}
	p := h.D.Policy.Get()
	id := audit.NewID()
	where := guard.Where{Agent: ag.ID, Route: route}
	finish := func(verdict string, findings []detector.Finding, detail string) {
		h.D.Metrics.Request(route, verdict)
		h.D.Audit.Log(audit.Entry{ID: id, Agent: ag.ID, Route: route, Action: action, Verdict: verdict, Findings: findings, Detail: detail})
	}

	if ok, wait := h.Limiter.Allow(ag.ID, ag.RPM); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(wait.Seconds()))))
		finish(detector.Block, nil, "rate limit exceeded")
		apiError(w, http.StatusTooManyRequests, "rate_limited", "rate limit exceeded", map[string]any{"event_id": id})
		return
	}

	body, err := guard.ReadBody(w, r)
	if errors.Is(err, guard.ErrTooLarge) {
		apiError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "request body over 1 MiB", nil)
		return
	}
	var req map[string]any
	if err != nil || decode(body, &req) != nil {
		apiError(w, http.StatusBadRequest, "invalid_request_error", "body must be a JSON object", nil)
		return
	}
	if s, _ := req["stream"].(bool); s {
		apiError(w, http.StatusBadRequest, "invalid_request_error", "stream: true is not supported by the guardrail gateway", nil)
		return
	}
	msgs, _ := req["messages"].([]any)
	if len(msgs) == 0 {
		apiError(w, http.StatusBadRequest, "invalid_request_error", "messages is required", nil)
		return
	}

	// Inputs: last user message (direct injection) and every tool message (indirect injection).
	var targets []guard.Target
	var owners []map[string]any
	lastUser := -1
	for i, m := range msgs {
		if mm, ok := m.(map[string]any); ok && mm["role"] == "user" {
			lastUser = i
		}
	}
	for i, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		switch {
		case i == lastUser:
			targets = append(targets, guard.Target{Kind: detector.KindPrompt, Text: messageText(mm)})
		case mm["role"] == "tool":
			targets = append(targets, guard.Target{Kind: detector.KindToolResult, Text: messageText(mm)})
		default:
			continue
		}
		owners = append(owners, mm)
	}
	if h.D.ScanAll(r.Context(), p, where, targets) {
		finish(detector.Block, nil, "detector unavailable (fail closed) on input")
		apiError(w, http.StatusServiceUnavailable, "detector_unavailable", "guardrail detector unavailable", map[string]any{"event_id": id})
		return
	}
	inVerdict, inFindings := guard.Worst(targets)
	if inVerdict == detector.Block {
		finish(detector.Block, inFindings, "input blocked: "+guard.FindingTypes(inFindings))
		apiError(w, http.StatusForbidden, "guardrail_blocked", "request blocked by guardrail: "+guard.FindingTypes(inFindings),
			map[string]any{"findings": inFindings, "event_id": id})
		return
	}
	for i, t := range targets {
		if t.Res.Verdict == detector.Redact {
			owners[i]["content"] = *t.Res.Redacted
		}
	}

	if p.Upstream.URL == "" {
		finish(detector.Block, inFindings, "no upstream configured")
		apiError(w, http.StatusServiceUnavailable, "upstream_error", "no upstream configured", map[string]any{"event_id": id})
		return
	}
	out, _ := json.Marshal(req)
	ureq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, strings.TrimRight(p.Upstream.URL, "/")+"/v1/chat/completions", bytes.NewReader(out))
	if err != nil {
		finish(detector.Block, inFindings, "bad upstream url")
		apiError(w, http.StatusBadGateway, "upstream_error", "bad upstream url", nil)
		return
	}
	ureq.Header.Set("Content-Type", "application/json")
	if p.Upstream.APIKeyEnv != "" {
		if k := os.Getenv(p.Upstream.APIKeyEnv); k != "" {
			ureq.Header.Set("Authorization", "Bearer "+k)
		}
	}
	resp, err := h.HTTP.Do(ureq)
	if err != nil {
		finish("error", inFindings, "upstream unreachable")
		apiError(w, http.StatusBadGateway, "upstream_error", "upstream unreachable", map[string]any{"event_id": id})
		return
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(io.LimitReader(resp.Body, 16<<20))
	if err != nil {
		finish("error", inFindings, "upstream read failed")
		apiError(w, http.StatusBadGateway, "upstream_error", "upstream read failed", map[string]any{"event_id": id})
		return
	}
	var cres map[string]any
	if resp.StatusCode/100 != 2 || decode(rb, &cres) != nil {
		// Upstream errors carry no completion text to scan; pass them through.
		finish("error", inFindings, "upstream status "+strconv.Itoa(resp.StatusCode))
		// Never reflect an upstream HTML content type to the client.
		ct := resp.Header.Get("Content-Type")
		if !strings.HasPrefix(ct, "application/json") {
			ct = "text/plain; charset=utf-8"
		}
		w.Header().Set("Content-Type", ct)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.WriteHeader(resp.StatusCode)
		w.Write(rb) // nosemgrep: no-direct-write-to-responsewriter -- JSON or text/plain with nosniff, never HTML
		return
	}

	var otargets []guard.Target
	var omsgs []map[string]any
	choices, _ := cres["choices"].([]any)
	for _, c := range choices {
		cm, _ := c.(map[string]any)
		msg, _ := cm["message"].(map[string]any)
		if s, ok := msg["content"].(string); ok && s != "" {
			otargets = append(otargets, guard.Target{Kind: detector.KindOutput, Text: s})
			omsgs = append(omsgs, msg)
		}
	}
	if h.D.ScanAll(r.Context(), p, where, otargets) {
		finish(detector.Block, inFindings, "detector unavailable (fail closed) on output")
		apiError(w, http.StatusServiceUnavailable, "detector_unavailable", "guardrail detector unavailable", map[string]any{"event_id": id})
		return
	}
	outVerdict, outFindings := guard.Worst(otargets)
	findings := append(inFindings, outFindings...)
	if outVerdict == detector.Block {
		finish(detector.Block, findings, "output blocked: "+guard.FindingTypes(outFindings))
		apiError(w, http.StatusForbidden, "guardrail_blocked", "response blocked by guardrail: "+guard.FindingTypes(outFindings),
			map[string]any{"findings": outFindings, "event_id": id})
		return
	}
	for i, t := range otargets {
		if t.Res.Verdict == detector.Redact {
			omsgs[i]["content"] = *t.Res.Redacted
		}
	}
	verdict := detector.Allow
	if inVerdict == detector.Redact || outVerdict == detector.Redact {
		verdict = detector.Redact
	}
	finish(verdict, findings, "")
	w.Header().Set("X-Guardrail-Event-Id", id)
	guard.WriteJSON(w, http.StatusOK, cres)
}
