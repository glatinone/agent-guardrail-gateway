// Package audit writes the hash-chained JSON Lines audit log and keeps the in-memory event ring and stats.
//
// hash = sha256(prev + canonical JSON of the entry without "hash"), hex lowercase. Canonical JSON means object keys
// sorted, no insignificant whitespace, UTF-8 without HTML escaping; numbers keep their written form.
package audit

import (
	"bufio"
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/detector"
)

const (
	Genesis   = "0000000000000000000000000000000000000000000000000000000000000000"
	RingSize  = 1000
	maxDetail = 300
)

type Entry struct {
	Seq      uint64             `json:"seq"`
	TS       string             `json:"ts"`
	ID       string             `json:"id"`
	Chain    string             `json:"chain"`
	Agent    string             `json:"agent"`
	Route    string             `json:"route"`
	Server   string             `json:"server"`
	Tool     string             `json:"tool"`
	Action   string             `json:"action"`
	Verdict  string             `json:"verdict"`
	Findings []detector.Finding `json:"findings"`
	Detail   string             `json:"detail"`
	Prev     string             `json:"prev"`
	Hash     string             `json:"hash,omitempty"`
}

type Stats struct {
	Total     uint64            `json:"total"`
	ByVerdict map[string]uint64 `json:"by_verdict"`
	ByFinding map[string]uint64 `json:"by_finding"`
	ByAgent   map[string]uint64 `json:"by_agent"`
}

type Logger struct {
	mu     sync.Mutex
	file   *os.File
	path   string
	stdout io.Writer
	chain  string
	seq    uint64
	prev   string
	size   int64
	ring   []Entry
	next   int
	stats  Stats
}

// Open resumes the chain from an existing file at path (empty path = no file, entries only go to stdout and memory).
func Open(path string, stdout io.Writer, chain string) (*Logger, error) {
	l := &Logger{path: path, stdout: stdout, chain: chain, prev: Genesis,
		stats: Stats{ByVerdict: map[string]uint64{}, ByFinding: map[string]uint64{}, ByAgent: map[string]uint64{}}}
	if path == "" {
		return l, nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, err
	}
	if f, err := os.Open(path); err == nil {
		rd := bufio.NewReader(f)
		for {
			line, err := rd.ReadBytes('\n')
			if len(bytes.TrimSpace(line)) > 0 {
				var e Entry
				if json.Unmarshal(line, &e) == nil && e.Hash != "" {
					l.seq, l.prev = e.Seq, e.Hash
					l.remember(e)
				}
			}
			if err != nil {
				break
			}
		}
		f.Close()
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, err
	}
	l.file, l.size = f, st.Size()
	return l, nil
}

func (l *Logger) Close() error {
	if l.file != nil {
		return l.file.Close()
	}
	return nil
}

func Canonical(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimRight(buf.Bytes(), "\n"), nil
}

func toMap(v any) (map[string]any, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	var m map[string]any
	return m, dec.Decode(&m)
}

// hashOf computes the chain hash of an entry map (its "hash" key is ignored).
func hashOf(m map[string]any) (string, error) {
	cp := make(map[string]any, len(m))
	for k, v := range m {
		if k != "hash" {
			cp[k] = v
		}
	}
	prev, _ := cp["prev"].(string)
	b, err := Canonical(cp)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte(prev), b...))
	return hex.EncodeToString(sum[:]), nil
}

func NewID() string {
	b := make([]byte, 12)
	rand.Read(b)
	return "evt_" + hex.EncodeToString(b)
}

func truncate(s string, n int) string {
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	r := []rune(s)
	return string(r[:n]) + "..."
}

// Log fills seq, ts, id (if empty), chain, prev and hash, appends the line, and returns the stored entry.
func (l *Logger) Log(e Entry) Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.seq++
	e.Seq = l.seq
	e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	if e.ID == "" {
		e.ID = NewID()
	}
	if e.Findings == nil {
		e.Findings = []detector.Finding{}
	}
	for i := range e.Findings {
		e.Findings[i].Detail = truncate(e.Findings[i].Detail, maxDetail)
	}
	e.Detail = truncate(e.Detail, maxDetail)
	e.Chain = l.chain
	e.Prev = l.prev
	e.Hash = ""
	m, err := toMap(e)
	if err == nil {
		e.Hash, err = hashOf(m)
	}
	if err != nil {
		// Entry is built from plain strings and numbers, so this cannot happen in practice.
		panic(fmt.Sprintf("audit: %v", err))
	}
	m["hash"] = e.Hash
	line, _ := Canonical(m)
	line = append(line, '\n')
	if l.file != nil {
		if n, err := l.file.Write(line); err == nil {
			l.size += int64(n)
		} else {
			fmt.Fprintf(os.Stderr, "audit write failed: %v\n", err)
		}
	}
	if l.stdout != nil {
		l.stdout.Write(line)
	}
	l.prev = e.Hash
	l.remember(e)
	return e
}

func (l *Logger) remember(e Entry) {
	if len(l.ring) < RingSize {
		l.ring = append(l.ring, e)
	} else {
		l.ring[l.next] = e
		l.next = (l.next + 1) % RingSize
	}
	l.stats.Total++
	l.stats.ByVerdict[e.Verdict]++
	if e.Agent != "" {
		l.stats.ByAgent[e.Agent]++
	}
	for _, f := range e.Findings {
		l.stats.ByFinding[f.Type]++
	}
}

// Events returns ring entries newest first, optionally filtered by verdict.
func (l *Logger) Events(limit int, verdict string) []Entry {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit <= 0 || limit > RingSize {
		limit = 100
	}
	out := []Entry{}
	n := len(l.ring)
	for i := 0; i < n && len(out) < limit; i++ {
		// Newest is just before l.next once the ring has wrapped, else at the end.
		e := l.ring[(l.next-1-i+2*n)%n]
		if verdict == "" || e.Verdict == verdict {
			out = append(out, e)
		}
	}
	return out
}

func (l *Logger) Stats() Stats {
	l.mu.Lock()
	defer l.mu.Unlock()
	cp := Stats{Total: l.stats.Total, ByVerdict: map[string]uint64{}, ByFinding: map[string]uint64{}, ByAgent: map[string]uint64{}}
	for k, v := range l.stats.ByVerdict {
		cp.ByVerdict[k] = v
	}
	for k, v := range l.stats.ByFinding {
		cp.ByFinding[k] = v
	}
	for k, v := range l.stats.ByAgent {
		cp.ByAgent[k] = v
	}
	return cp
}

type VerifyResult struct {
	OK          bool   `json:"ok"`
	Entries     int    `json:"entries"`
	BrokenIndex *int   `json:"broken_index,omitempty"`
	Reason      string `json:"reason,omitempty"`
}

// Verify checks every line of a chain: hash matches content, prev links to the previous hash, first prev is Genesis.
func Verify(r io.Reader) VerifyResult {
	rd := bufio.NewReader(r)
	prev := Genesis
	i := 0
	broken := func(reason string) VerifyResult {
		idx := i
		return VerifyResult{OK: false, Entries: i, BrokenIndex: &idx, Reason: reason}
	}
	for {
		line, err := rd.ReadBytes('\n')
		if len(bytes.TrimSpace(line)) > 0 {
			dec := json.NewDecoder(bytes.NewReader(line))
			dec.UseNumber()
			var m map[string]any
			if dec.Decode(&m) != nil {
				return broken("not valid JSON")
			}
			got, _ := m["hash"].(string)
			if p, _ := m["prev"].(string); p != prev {
				return broken("prev does not match previous hash")
			}
			want, herr := hashOf(m)
			if herr != nil || got != want {
				return broken("hash mismatch")
			}
			prev = got
			i++
		}
		if errors.Is(err, io.EOF) {
			return VerifyResult{OK: true, Entries: i}
		}
		if err != nil {
			return broken(err.Error())
		}
	}
}

// VerifyFile verifies the logger's file up to the last fully written line.
func (l *Logger) VerifyFile() VerifyResult {
	if l.path == "" {
		return VerifyResult{OK: false, Reason: "audit.path is not set, nothing to verify"}
	}
	l.mu.Lock()
	size := l.size
	l.mu.Unlock()
	f, err := os.Open(l.path)
	if err != nil {
		return VerifyResult{OK: false, Reason: err.Error()}
	}
	defer f.Close()
	return Verify(io.LimitReader(f, size))
}
