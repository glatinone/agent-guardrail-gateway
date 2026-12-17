// Package mcp guards POST /mcp/{server}: JSON-RPC 2.0 over streamable HTTP (docs/API.md section 2, MCP route).
package mcp

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/approvals"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/audit"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/detector"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/guard"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/policy"
)

const (
	route = "mcp"

	CodeDetectorUnavailable = -32001
	CodeApprovalRequired    = -32002
	CodePolicyDeny          = -32003

	maxResp = 16 << 20
)

type Handler struct {
	D         *guard.Deps
	Approvals *approvals.Store
	HTTP      *http.Client
}

func New(d *guard.Deps, a *approvals.Store) *Handler {
	return &Handler{D: d, Approvals: a, HTTP: &http.Client{Timeout: 60 * time.Second}}
}

type rpcRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

type rpcError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func idOrNull(id json.RawMessage) json.RawMessage {
	if len(id) == 0 {
		return json.RawMessage("null")
	}
	return id
}

func writeRPCError(w http.ResponseWriter, status int, id json.RawMessage, code int, msg string, data any) {
	guard.WriteJSON(w, status, map[string]any{"jsonrpc": "2.0", "id": idOrNull(id), "error": rpcError{code, msg, data}})
}

// call is one guarded request; it carries what audit entries and responses need.
type call struct {
	h      *Handler
	w      http.ResponseWriter
	r      *http.Request
	p      *policy.Policy
	agent  *policy.Agent
	server *policy.MCPServer
	req    rpcRequest
	body   []byte
	evt    string
}

func (c *call) where(tool string) guard.Where {
	return guard.Where{Agent: c.agent.ID, Route: route, Server: c.server.Name, Tool: tool}
}

func (c *call) audit(action, tool, verdict string, findings []detector.Finding, detail string) {
	c.h.D.Metrics.Request(route, verdict)
	c.h.D.Audit.Log(audit.Entry{ID: c.evt, Agent: c.agent.ID, Route: route, Server: c.server.Name, Tool: tool,
		Action: action, Verdict: verdict, Findings: findings, Detail: detail})
}

func (c *call) deny(tool, msg string, findings []detector.Finding) {
	c.audit(c.req.Method, tool, detector.Block, findings, msg)
	writeRPCError(c.w, http.StatusOK, c.req.ID, CodePolicyDeny, msg, map[string]any{"event_id": c.evt, "findings": findings})
}

func (c *call) unavailable(tool string) {
	c.audit(c.req.Method, tool, detector.Block, nil, "detector unavailable (fail closed)")
	writeRPCError(c.w, http.StatusOK, c.req.ID, CodeDetectorUnavailable, "guardrail detector unavailable", map[string]any{"event_id": c.evt})
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	ag, err := h.D.Auth.Identify(r)
	if err != nil {
		h.D.Metrics.Request(route, "unauthorized")
		guard.WriteJSON(w, http.StatusUnauthorized, map[string]string{"error": "missing or unknown credentials"})
		return
	}
	p := h.D.Policy.Get()
	srv, ok := p.Server(r.PathValue("server"))
	if !ok {
		guard.WriteJSON(w, http.StatusNotFound, map[string]string{"error": "unknown mcp server"})
		return
	}
	c := &call{h: h, w: w, r: r, p: p, agent: ag, server: srv, evt: audit.NewID()}

	switch r.Method {
	case http.MethodDelete:
		// Session termination carries no tool data.
		c.relay(nil)
		return
	case http.MethodPost:
	default:
		w.Header().Set("Allow", "POST, DELETE")
		guard.WriteJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "use POST (JSON responses only)"})
		return
	}

	c.body, err = guard.ReadBody(w, r)
	if errors.Is(err, guard.ErrTooLarge) {
		writeRPCError(w, http.StatusRequestEntityTooLarge, nil, -32600, "request body over 1 MiB", nil)
		return
	}
	trimmed := bytes.TrimSpace(c.body)
	if len(trimmed) > 0 && trimmed[0] == '[' {
		writeRPCError(w, http.StatusBadRequest, nil, -32600, "JSON-RPC batches are not supported", nil)
		return
	}
	if err != nil || json.Unmarshal(c.body, &c.req) != nil || c.req.Method == "" {
		writeRPCError(w, http.StatusBadRequest, nil, -32700, "invalid JSON-RPC request", nil)
		return
	}

	switch c.req.Method {
	case "tools/call":
		c.toolsCall()
	case "tools/list":
		c.toolsList()
	default:
		c.relay(c.body)
	}
}

// forward sends body upstream and returns the status, session id and a single JSON body (SSE is reduced to the response).
func (c *call) forward(body []byte) (status int, session string, out []byte, err error) {
	method := http.MethodPost
	var rd io.Reader
	if body == nil {
		method = http.MethodDelete
	} else {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(c.r.Context(), method, c.server.URL, rd)
	if err != nil {
		return 0, "", nil, err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
	}
	for _, k := range []string{"Mcp-Session-Id", "Mcp-Protocol-Version"} {
		if v := c.r.Header.Get(k); v != "" {
			req.Header.Set(k, v)
		}
	}
	resp, err := c.h.HTTP.Do(req)
	if err != nil {
		return 0, "", nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, maxResp))
	if err != nil {
		return 0, "", nil, err
	}
	if strings.HasPrefix(resp.Header.Get("Content-Type"), "text/event-stream") {
		raw = lastSSEResponse(raw)
	}
	return resp.StatusCode, resp.Header.Get("Mcp-Session-Id"), raw, nil
}

// lastSSEResponse returns the data of the last SSE event that is a JSON-RPC response (has result or error).
func lastSSEResponse(raw []byte) []byte {
	var found []byte
	var data []string
	flush := func() {
		if len(data) == 0 {
			return
		}
		d := []byte(strings.Join(data, "\n"))
		data = nil
		var probe struct {
			Result json.RawMessage `json:"result"`
			Error  json.RawMessage `json:"error"`
		}
		if json.Unmarshal(d, &probe) == nil && (probe.Result != nil || probe.Error != nil) {
			found = d
		}
	}
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), maxResp)
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "data:"):
			data = append(data, strings.TrimPrefix(strings.TrimPrefix(line, "data:"), " "))
		}
	}
	flush()
	return found
}

func (c *call) writeUpstream(status int, session string, body []byte) {
	if session != "" {
		c.w.Header().Set("Mcp-Session-Id", session)
	}
	if len(body) > 0 {
		c.w.Header().Set("Content-Type", "application/json")
	}
	c.w.WriteHeader(status)
	c.w.Write(body)
}

func (c *call) upstreamFailed(tool string, err error) {
	c.audit(c.req.Method, tool, "error", nil, "upstream unreachable")
	c.h.D.Log.Warn("mcp upstream failed", "server", c.server.Name, "err", err.Error())
	writeRPCError(c.w, http.StatusBadGateway, c.req.ID, -32603, "mcp server unreachable", map[string]any{"event_id": c.evt})
}

func (c *call) relay(body []byte) {
	status, session, out, err := c.forward(body)
	if err != nil {
		c.upstreamFailed("", err)
		return
	}
	c.h.D.Metrics.Request(route, "pass")
	c.writeUpstream(status, session, out)
}

func decodeNumbers(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	return dec.Decode(v)
}

func (c *call) toolsList() {
	status, session, out, err := c.forward(c.body)
	if err != nil {
		c.upstreamFailed("", err)
		return
	}
	var resp map[string]any
	if decodeNumbers(out, &resp) != nil {
		c.writeUpstream(status, session, out)
		return
	}
	result, _ := resp["result"].(map[string]any)
	tools, _ := result["tools"].([]any)
	if result == nil {
		c.writeUpstream(status, session, out)
		return
	}
	rule := c.agent.Rule(c.server.Name)
	var visible []map[string]any
	var targets []guard.Target
	hidden := 0
	for _, t := range tools {
		tm, _ := t.(map[string]any)
		name, _ := tm["name"].(string)
		if tm == nil || !rule.Allowed(name) {
			hidden++
			continue
		}
		desc, _ := tm["description"].(string)
		visible = append(visible, tm)
		targets = append(targets, guard.Target{Kind: detector.KindToolDescription, Text: desc})
	}
	if c.h.D.ScanAll(c.r.Context(), c.p, c.where(""), targets) {
		c.unavailable("")
		return
	}
	kept := []any{}
	poisoned := 0
	for i, tm := range visible {
		res := targets[i].Res
		if res.Verdict == detector.Block {
			poisoned++
			name, _ := tm["name"].(string)
			c.h.D.Audit.Log(audit.Entry{Agent: c.agent.ID, Route: route, Server: c.server.Name, Tool: name,
				Action: "tool_poisoning", Verdict: detector.Block, Findings: res.Findings, Detail: "tool removed from tools/list"})
			continue
		}
		kept = append(kept, tm)
	}
	result["tools"] = kept
	c.audit("tools/list", "", detector.Allow, nil,
		fmt.Sprintf("%d tools returned, %d not allowed, %d poisoned", len(kept), hidden, poisoned))
	b, _ := json.Marshal(resp)
	c.writeUpstream(status, session, b)
}

// argString is the value a deny_args regex sees: strings as is, anything else as JSON.
func argString(v any) string {
	if s, ok := v.(string); ok {
		return s
	}
	b, _ := audit.Canonical(v)
	return string(b)
}

func (c *call) toolsCall() {
	var params struct {
		Name      string         `json:"name"`
		Arguments map[string]any `json:"arguments"`
	}
	if decodeNumbers(c.req.Params, &params) != nil || params.Name == "" {
		writeRPCError(c.w, http.StatusOK, c.req.ID, -32602, "tools/call needs params.name", nil)
		return
	}
	tool := params.Name
	if params.Arguments == nil {
		params.Arguments = map[string]any{}
	}
	rule := c.agent.Rule(c.server.Name)

	if !rule.Allowed(tool) {
		c.deny(tool, "tool not allowed", nil)
		return
	}
	flat := map[string]string{}
	for k, v := range params.Arguments {
		flat[k] = argString(v)
	}
	if arg, denied := rule.DeniedArg(flat); denied {
		c.deny(tool, "argument "+arg+" denied by policy", nil)
		return
	}
	argsJSON, _ := audit.Canonical(params.Arguments)
	targets := []guard.Target{{Kind: detector.KindToolArgs, Text: string(argsJSON)}}
	if c.h.D.ScanAll(c.r.Context(), c.p, c.where(tool), targets) {
		c.unavailable(tool)
		return
	}
	if v, f := guard.Worst(targets); v == detector.Block {
		c.deny(tool, "tool arguments blocked by guardrail: "+guard.FindingTypes(f), f)
		return
	}

	if rule.NeedsApproval(tool) {
		sum := sha256.Sum256(argsJSON)
		hash := hex.EncodeToString(sum[:])
		aid := c.r.Header.Get("X-Approval-Id")
		if aid == "" || !c.h.Approvals.Consume(aid, c.agent.ID, c.server.Name, tool, hash) {
			a, created, err := c.h.Approvals.Request(c.agent.ID, c.server.Name, tool, hash, string(argsJSON))
			if err != nil {
				c.deny(tool, err.Error(), nil)
				return
			}
			if created {
				c.h.D.Audit.Log(audit.Entry{Agent: c.agent.ID, Route: route, Server: c.server.Name, Tool: tool,
					Action: "approval_created", Verdict: approvals.Pending, Detail: a.ID + " args " + string(argsJSON)})
			}
			c.audit("tools/call", tool, approvals.Pending, nil, "approval required: "+a.ID)
			writeRPCError(c.w, http.StatusOK, c.req.ID, CodeApprovalRequired, "approval required",
				map[string]any{"approval_id": a.ID, "event_id": c.evt})
			return
		}
		c.h.D.Audit.Log(audit.Entry{Agent: c.agent.ID, Route: route, Server: c.server.Name, Tool: tool,
			Action: "approval_used", Verdict: detector.Allow, Detail: aid})
	}

	status, session, out, err := c.forward(c.body)
	if err != nil {
		c.upstreamFailed(tool, err)
		return
	}
	var resp map[string]any
	result := map[string]any(nil)
	if decodeNumbers(out, &resp) == nil {
		result, _ = resp["result"].(map[string]any)
	}
	if result == nil {
		c.audit("tools/call", tool, detector.Allow, nil, "no result to scan")
		c.writeUpstream(status, session, out)
		return
	}
	var texts []string
	content, _ := result["content"].([]any)
	for _, it := range content {
		if im, ok := it.(map[string]any); ok && im["type"] == "text" {
			if s, ok := im["text"].(string); ok {
				texts = append(texts, s)
			}
		}
	}
	if sc, ok := result["structuredContent"]; ok {
		texts = append(texts, argString(sc))
	}
	rt := []guard.Target{{Kind: detector.KindToolResult, Text: strings.Join(texts, "\n")}}
	if c.h.D.ScanAll(c.r.Context(), c.p, c.where(tool), rt) {
		c.unavailable(tool)
		return
	}
	verdict, findings := guard.Worst(rt)
	switch verdict {
	case detector.Block:
		resp["result"] = map[string]any{
			"content": []any{map[string]any{"type": "text", "text": "blocked by guardrail: " + guard.FindingTypes(findings)}},
			"isError": true,
		}
	case detector.Redact:
		result["content"] = []any{map[string]any{"type": "text", "text": *rt[0].Res.Redacted}}
		delete(result, "structuredContent")
	}
	c.audit("tools/call", tool, verdict, findings, "")
	b, _ := json.Marshal(resp)
	c.writeUpstream(status, session, b)
}
