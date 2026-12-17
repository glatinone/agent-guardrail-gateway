// Package guard holds what the LLM, MCP and admin handlers share: dependencies, detector calls with fail mode, and HTTP helpers.
package guard

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"sync"
	"time"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/audit"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/auth"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/detector"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/metrics"
	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/policy"
)

const MaxBody = 1 << 20

type Deps struct {
	Policy   *policy.Store
	Detector *detector.Client
	Audit    *audit.Logger
	Metrics  *metrics.Registry
	Auth     *auth.Authenticator
	Log      *slog.Logger
}

// Target is one piece of text to scan; Res is filled by ScanAll.
type Target struct {
	Kind string
	Text string
	Res  *detector.Result
}

// Where identifies the request for audit entries written during scanning.
type Where struct {
	Agent, Route, Server, Tool string
}

// ScanAll scans targets concurrently. failClosed is true when the detector failed and the policy is fail-closed.
// With fail_open, a failed scan counts as allow and is audited as detector_unavailable.
func (d *Deps) ScanAll(ctx context.Context, p *policy.Policy, w Where, targets []Target) (failClosed bool) {
	timeout := time.Duration(p.Detector.TimeoutMS) * time.Millisecond
	var wg sync.WaitGroup
	errs := make([]error, len(targets))
	for i := range targets {
		if targets[i].Text == "" {
			targets[i].Res = &detector.Result{Verdict: detector.Allow}
			continue
		}
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			start := time.Now()
			res, err := d.Detector.Scan(ctx, p.Detector.URL, timeout, targets[i].Kind, targets[i].Text, w.Agent)
			d.Metrics.DetectorDuration(time.Since(start))
			if err != nil {
				errs[i] = err
				return
			}
			for _, f := range res.Findings {
				d.Metrics.Finding(f.Type)
			}
			targets[i].Res = res
		}(i)
	}
	wg.Wait()
	for i, err := range errs {
		if err == nil {
			continue
		}
		d.Metrics.DetectorError()
		d.Log.Warn("detector unavailable", "kind", targets[i].Kind, "err", err.Error())
		if !p.FailOpen {
			failClosed = true
			continue
		}
		targets[i].Res = &detector.Result{Verdict: detector.Allow}
		d.Audit.Log(audit.Entry{Agent: w.Agent, Route: w.Route, Server: w.Server, Tool: w.Tool,
			Action: "detector_unavailable", Verdict: detector.Allow, Detail: "fail_open: " + targets[i].Kind + " not scanned: " + err.Error()})
	}
	return failClosed
}

// Worst merges scanned targets into one verdict (block > redact > allow) and all findings.
func Worst(targets []Target) (string, []detector.Finding) {
	verdict := detector.Allow
	findings := []detector.Finding{}
	for _, t := range targets {
		if t.Res == nil {
			continue
		}
		findings = append(findings, t.Res.Findings...)
		switch {
		case t.Res.Verdict == detector.Block:
			verdict = detector.Block
		case t.Res.Verdict == detector.Redact && verdict == detector.Allow:
			verdict = detector.Redact
		}
	}
	return verdict, findings
}

func FindingTypes(fs []detector.Finding) string {
	seen := map[string]bool{}
	out := ""
	for _, f := range fs {
		if !seen[f.Type] {
			if out != "" {
				out += ", "
			}
			out += f.Type
			seen[f.Type] = true
		}
	}
	if out == "" {
		return "policy"
	}
	return out
}

func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(v)
}

var ErrTooLarge = errors.New("request body too large")

// ReadBody reads at most MaxBody bytes.
func ReadBody(w http.ResponseWriter, r *http.Request) ([]byte, error) {
	b, err := io.ReadAll(http.MaxBytesReader(w, r.Body, MaxBody))
	var mbe *http.MaxBytesError
	if errors.As(err, &mbe) {
		return nil, ErrTooLarge
	}
	return b, err
}
