package policy

import (
	"strings"
	"testing"
)

const valid = `
version: 1
fail_open: false
detector: {url: "http://detector:8081", timeout_ms: 1500}
upstream: {url: "http://mock-llm:9000", api_key_env: "UPSTREAM_API_KEY"}
mcp_servers:
  - {name: tools, url: "http://mock-mcp:9100/mcp"}
agents:
  - id: support-bot
    api_key_sha256: "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08"
    rpm: 60
    mcp:
      tools:
        allow: ["read_file", "search_*", "send_email"]
        require_approval: ["send_email"]
        deny_args:
          path: ["(^|/)\\.\\.(/|$)", "^/etc/", "\\.env$", "id_rsa"]
audit: {path: "/tmp/audit.jsonl", stdout: true}
`

func TestParseValid(t *testing.T) {
	p, err := Parse([]byte(valid))
	if err != nil {
		t.Fatal(err)
	}
	a, ok := p.Agent("support-bot")
	if !ok || a.RPM != 60 {
		t.Fatalf("agent not loaded: %+v", a)
	}
	r := a.Rule("tools")
	for tool, want := range map[string]bool{"read_file": true, "search_docs": true, "run_shell": false} {
		if got := r.Allowed(tool); got != want {
			t.Errorf("Allowed(%s) = %v, want %v", tool, got, want)
		}
	}
	if !r.NeedsApproval("send_email") || r.NeedsApproval("read_file") {
		t.Error("require_approval mismatch")
	}
	for v, deny := range map[string]bool{"../secret": true, "/etc/passwd": true, "app/.env": true, "docs/readme.md": false} {
		if _, got := r.DeniedArg(map[string]string{"path": v}); got != deny {
			t.Errorf("DeniedArg(%s) = %v, want %v", v, got, deny)
		}
	}
	if _, ok := p.Agent("nobody"); ok {
		t.Error("unknown agent found")
	}
}

func TestParseJSON(t *testing.T) {
	js := `{"version":1,"detector":{"url":"http://d:8081"},"agents":[{"id":"a","rpm":5}]}`
	p, err := Parse([]byte(js))
	if err != nil {
		t.Fatal(err)
	}
	if p.Detector.TimeoutMS != DefaultTimeoutMS {
		t.Errorf("timeout default not applied: %d", p.Detector.TimeoutMS)
	}
}

func TestParseInvalid(t *testing.T) {
	cases := []struct{ name, doc, want string }{
		{"empty", "", "empty"},
		{"unknown field", "version: 1\ndetector: {url: http://d}\nbogus: 1\n", "bogus"},
		{"unknown nested field", "version: 1\ndetector: {url: http://d, retries: 3}\n", "retries"},
		{"bad version", "version: 2\ndetector: {url: http://d}\n", "version"},
		{"missing detector", "version: 1\n", "detector.url"},
		{"bad hash", "version: 1\ndetector: {url: http://d}\nagents: [{id: a, api_key_sha256: xyz}]\n", "api_key_sha256"},
		{"dup agent", "version: 1\ndetector: {url: http://d}\nagents: [{id: a}, {id: a}]\n", "duplicate"},
		{"unknown server", "version: 1\ndetector: {url: http://d}\nagents: [{id: a, mcp: {nope: {allow: [x]}}}]\n", "unknown mcp server"},
		{"bad regex", "version: 1\ndetector: {url: http://d}\nmcp_servers: [{name: t, url: http://m}]\nagents: [{id: a, mcp: {t: {deny_args: {p: ['(']}}}}]\n", "deny_args"},
		{"bad glob", "version: 1\ndetector: {url: http://d}\nmcp_servers: [{name: t, url: http://m}]\nagents: [{id: a, mcp: {t: {allow: ['[']}}}]\n", "glob"},
		{"negative rpm", "version: 1\ndetector: {url: http://d}\nagents: [{id: a, rpm: -1}]\n", "rpm"},
		{"bad upstream", "version: 1\ndetector: {url: http://d}\nupstream: {url: 'ftp://x'}\n", "upstream.url"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Parse([]byte(c.doc))
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v", c.want, err)
			}
		})
	}
}

func TestStoreSwap(t *testing.T) {
	p1, _ := Parse([]byte(valid))
	s := NewStore(p1)
	p2, _ := Parse([]byte(`{"version":1,"detector":{"url":"http://other:1"}}`))
	s.Set(p2)
	if s.Get().Detector.URL != "http://other:1" {
		t.Fatal("swap failed")
	}
}
