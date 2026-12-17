// Package metrics keeps the gateway's Prometheus series and writes them in the text exposition format.
package metrics

import (
	"fmt"
	"io"
	"net/http"
	"sort"
	"strings"
	"sync"
	"time"
)

var buckets = []float64{0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5}

type Registry struct {
	mu             sync.Mutex
	requests       map[[2]string]uint64 // {route, verdict}
	findings       map[string]uint64
	detectorErrors uint64
	histCounts     []uint64
	histSum        float64
	histTotal      uint64
}

func New() *Registry {
	return &Registry{
		requests:   map[[2]string]uint64{},
		findings:   map[string]uint64{},
		histCounts: make([]uint64, len(buckets)),
	}
}

func (r *Registry) Request(route, verdict string) {
	r.mu.Lock()
	r.requests[[2]string{route, verdict}]++
	r.mu.Unlock()
}

func (r *Registry) Finding(typ string) {
	r.mu.Lock()
	r.findings[typ]++
	r.mu.Unlock()
}

func (r *Registry) DetectorError() {
	r.mu.Lock()
	r.detectorErrors++
	r.mu.Unlock()
}

func (r *Registry) DetectorDuration(d time.Duration) {
	s := d.Seconds()
	r.mu.Lock()
	for i, b := range buckets {
		if s <= b {
			r.histCounts[i]++
		}
	}
	r.histSum += s
	r.histTotal++
	r.mu.Unlock()
}

func esc(v string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(v)
}

func (r *Registry) Write(w io.Writer) {
	r.mu.Lock()
	defer r.mu.Unlock()

	fmt.Fprintln(w, "# HELP guardrail_requests_total Data-path requests by route and verdict.")
	fmt.Fprintln(w, "# TYPE guardrail_requests_total counter")
	keys := make([][2]string, 0, len(r.requests))
	for k := range r.requests {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if keys[i][0] != keys[j][0] {
			return keys[i][0] < keys[j][0]
		}
		return keys[i][1] < keys[j][1]
	})
	for _, k := range keys {
		fmt.Fprintf(w, "guardrail_requests_total{route=\"%s\",verdict=\"%s\"} %d\n", esc(k[0]), esc(k[1]), r.requests[k])
	}

	fmt.Fprintln(w, "# HELP guardrail_findings_total Detector findings by type.")
	fmt.Fprintln(w, "# TYPE guardrail_findings_total counter")
	types := make([]string, 0, len(r.findings))
	for t := range r.findings {
		types = append(types, t)
	}
	sort.Strings(types)
	for _, t := range types {
		fmt.Fprintf(w, "guardrail_findings_total{type=\"%s\"} %d\n", esc(t), r.findings[t])
	}

	fmt.Fprintln(w, "# HELP guardrail_detector_errors_total Detector calls that failed or timed out.")
	fmt.Fprintln(w, "# TYPE guardrail_detector_errors_total counter")
	fmt.Fprintf(w, "guardrail_detector_errors_total %d\n", r.detectorErrors)

	fmt.Fprintln(w, "# HELP guardrail_detector_seconds Detector call latency.")
	fmt.Fprintln(w, "# TYPE guardrail_detector_seconds histogram")
	for i, b := range buckets {
		fmt.Fprintf(w, "guardrail_detector_seconds_bucket{le=\"%g\"} %d\n", b, r.histCounts[i])
	}
	fmt.Fprintf(w, "guardrail_detector_seconds_bucket{le=\"+Inf\"} %d\n", r.histTotal)
	fmt.Fprintf(w, "guardrail_detector_seconds_sum %g\n", r.histSum)
	fmt.Fprintf(w, "guardrail_detector_seconds_count %d\n", r.histTotal)
}

func (r *Registry) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
		r.Write(w)
	})
}
