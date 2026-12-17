// Package detector calls the detector service's POST /v1/scan (docs/API.md section 1).
package detector

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

const (
	KindPrompt          = "prompt"
	KindOutput          = "output"
	KindToolArgs        = "tool_args"
	KindToolResult      = "tool_result"
	KindToolDescription = "tool_description"

	Allow  = "allow"
	Redact = "redact"
	Block  = "block"
)

type Finding struct {
	Type   string  `json:"type"`
	Detail string  `json:"detail,omitempty"`
	Start  int     `json:"start"`
	End    int     `json:"end"`
	Score  float64 `json:"score"`
}

type Result struct {
	Verdict  string    `json:"verdict"`
	Score    float64   `json:"score"`
	Findings []Finding `json:"findings"`
	Redacted *string   `json:"redacted"`
	Model    string    `json:"model"`
}

type Client struct {
	HTTP *http.Client
}

func New() *Client {
	// Per-call deadlines come from the policy (detector.timeout_ms); this is only a ceiling.
	return &Client{HTTP: &http.Client{Timeout: 30 * time.Second}}
}

// Scan returns an error when the detector is unreachable, slow, or answers something unusable.
func (c *Client) Scan(ctx context.Context, baseURL string, timeout time.Duration, kind, text, agent string) (*Result, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	body, _ := json.Marshal(map[string]string{"kind": kind, "text": text, "agent": agent})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(baseURL, "/")+"/v1/scan", bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return nil, fmt.Errorf("detector status %d", resp.StatusCode)
	}
	var r Result
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&r); err != nil {
		return nil, fmt.Errorf("detector response: %w", err)
	}
	switch r.Verdict {
	case Allow, Block:
	case Redact:
		if r.Redacted == nil {
			return nil, fmt.Errorf("detector said redact without redacted text")
		}
	default:
		return nil, fmt.Errorf("detector verdict %q", r.Verdict)
	}
	return &r, nil
}

// Ready reports whether the detector's /readyz answers 200.
func (c *Client) Ready(ctx context.Context, baseURL string) bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, strings.TrimRight(baseURL, "/")+"/readyz", nil)
	if err != nil {
		return false
	}
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false
	}
	resp.Body.Close()
	return resp.StatusCode == http.StatusOK
}
