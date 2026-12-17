package audit

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/detector"
)

func writeEntries(t *testing.T, l *Logger, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		v := "allow"
		if i%2 == 1 {
			v = "block"
		}
		l.Log(Entry{Agent: "bot", Route: "llm", Action: "chat.completions", Verdict: v,
			Findings: []detector.Finding{{Type: "prompt_injection", Detail: "<b>&</b>", Score: 0.97}}})
	}
}

func TestChainVerifyAndTamper(t *testing.T) {
	path := filepath.Join(t.TempDir(), "audit.jsonl")
	var out bytes.Buffer
	l, err := Open(path, &out, "pod-a")
	if err != nil {
		t.Fatal(err)
	}
	writeEntries(t, l, 5)
	if r := l.VerifyFile(); !r.OK || r.Entries != 5 {
		t.Fatalf("fresh chain should verify: %+v", r)
	}
	if strings.Count(out.String(), "\n") != 5 {
		t.Fatal("stdout mirror missing lines")
	}
	if !strings.Contains(out.String(), `"detail":"<b>&</b>"`) {
		t.Fatal("canonical JSON must not HTML-escape")
	}
	l.Close()

	// Resume: new entries continue the same chain.
	l2, err := Open(path, nil, "pod-a")
	if err != nil {
		t.Fatal(err)
	}
	writeEntries(t, l2, 2)
	if r := l2.VerifyFile(); !r.OK || r.Entries != 7 {
		t.Fatalf("resumed chain should verify: %+v", r)
	}
	if ev := l2.Events(3, ""); len(ev) != 3 || ev[0].Seq != 7 {
		t.Fatalf("ring not resumed newest-first: %+v", ev)
	}
	l2.Close()

	data, _ := os.ReadFile(path)
	lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	cases := []struct {
		name   string
		mutate func([]string) []string
		index  int
	}{
		{"verdict flipped", func(ls []string) []string {
			ls[3] = strings.Replace(ls[3], `"verdict":"block"`, `"verdict":"allow"`, 1)
			return ls
		}, 3},
		{"line deleted", func(ls []string) []string { return append(ls[:2:2], ls[3:]...) }, 2},
		{"garbage line", func(ls []string) []string { ls[0] = "{not json"; return ls }, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ls := c.mutate(append([]string{}, lines...))
			r := Verify(strings.NewReader(strings.Join(ls, "\n") + "\n"))
			if r.OK || r.BrokenIndex == nil || *r.BrokenIndex != c.index {
				t.Fatalf("want broken at %d, got %+v", c.index, r)
			}
		})
	}
}

func TestEventsFilterStatsAndTruncate(t *testing.T) {
	l, _ := Open("", nil, "c")
	writeEntries(t, l, 4)
	e := l.Log(Entry{Agent: "x", Verdict: "allow", Detail: strings.Repeat("a", 1000)})
	if len([]rune(e.Detail)) > 303 {
		t.Fatalf("detail not truncated: %d", len(e.Detail))
	}
	if ev := l.Events(100, "block"); len(ev) != 2 {
		t.Fatalf("want 2 block events, got %d", len(ev))
	}
	s := l.Stats()
	if s.Total != 5 || s.ByVerdict["block"] != 2 || s.ByFinding["prompt_injection"] != 4 || s.ByAgent["bot"] != 4 {
		t.Fatalf("stats: %+v", s)
	}
	if r := l.VerifyFile(); r.OK {
		t.Fatal("no path must not report ok")
	}
}

func TestRingWraps(t *testing.T) {
	l, _ := Open("", nil, "c")
	for i := 0; i < RingSize+10; i++ {
		l.Log(Entry{Verdict: "allow"})
	}
	ev := l.Events(1000, "")
	if len(ev) != RingSize || ev[0].Seq != RingSize+10 || ev[len(ev)-1].Seq != 11 {
		t.Fatalf("ring order wrong: first %d last %d len %d", ev[0].Seq, ev[len(ev)-1].Seq, len(ev))
	}
}
