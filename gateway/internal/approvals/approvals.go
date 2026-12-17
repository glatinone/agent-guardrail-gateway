// Package approvals holds human approvals for MCP tool calls, bound to agent+server+tool+sha256(args), single use.
package approvals

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"sort"
	"sync"
	"time"
)

const (
	Pending  = "pending"
	Approved = "approved"
	Denied   = "denied"
	Used     = "used"
	Expired  = "expired"

	maxOpen = 1000
)

var (
	ErrNotFound   = errors.New("approval not found")
	ErrNotPending = errors.New("approval is not pending")
	ErrTooMany    = errors.New("too many open approvals")
)

type Approval struct {
	ID        string    `json:"id"`
	Agent     string    `json:"agent"`
	Server    string    `json:"server"`
	Tool      string    `json:"tool"`
	ArgsHash  string    `json:"args_hash"`
	Args      string    `json:"args"`
	Status    string    `json:"status"`
	Created   time.Time `json:"created"`
	Decided   time.Time `json:"decided,omitzero"`
	DecidedBy string    `json:"decided_by,omitempty"`
}

func (a *Approval) matches(agent, server, tool, hash string) bool {
	return a.Agent == agent && a.Server == server && a.Tool == tool && a.ArgsHash == hash
}

type Store struct {
	mu  sync.Mutex
	m   map[string]*Approval
	TTL time.Duration
	Now func() time.Time
}

func New() *Store {
	return &Store{m: map[string]*Approval{}, TTL: time.Hour, Now: time.Now}
}

// expire marks open approvals older than TTL as expired and drops closed ones older than 24h. Caller holds mu.
func (s *Store) expire() {
	now := s.Now()
	for id, a := range s.m {
		age := now.Sub(a.Created)
		if (a.Status == Pending || a.Status == Approved) && age > s.TTL {
			a.Status = Expired
		}
		if a.Status != Pending && a.Status != Approved && age > 24*time.Hour {
			delete(s.m, id)
		}
	}
}

// Consume uses an approved approval if id names one for exactly this call. It reports whether the call may proceed.
func (s *Store) Consume(id, agent, server, tool, hash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	a, ok := s.m[id]
	if !ok || a.Status != Approved || !a.matches(agent, server, tool, hash) {
		return false
	}
	a.Status = Used
	return true
}

// Request returns the open pending approval for this call, or creates one. created is false when it was reused.
func (s *Store) Request(agent, server, tool, hash, args string) (a *Approval, created bool, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	open := 0
	for _, x := range s.m {
		if x.Status == Pending {
			open++
			if x.matches(agent, server, tool, hash) {
				cp := *x
				return &cp, false, nil
			}
		}
	}
	if open >= maxOpen {
		return nil, false, ErrTooMany
	}
	b := make([]byte, 12)
	rand.Read(b)
	a = &Approval{ID: "apr_" + hex.EncodeToString(b), Agent: agent, Server: server, Tool: tool,
		ArgsHash: hash, Args: args, Status: Pending, Created: s.Now()}
	s.m[a.ID] = a
	cp := *a
	return &cp, true, nil
}

func (s *Store) Decide(id string, approve bool, by string) (*Approval, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	a, ok := s.m[id]
	if !ok {
		return nil, ErrNotFound
	}
	if a.Status != Pending {
		return nil, ErrNotPending
	}
	a.Status = Denied
	if approve {
		a.Status = Approved
	}
	a.Decided, a.DecidedBy = s.Now(), by
	cp := *a
	return &cp, nil
}

// List returns approvals newest first, filtered by status when given.
func (s *Store) List(status string) []Approval {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expire()
	out := []Approval{}
	for _, a := range s.m {
		if status == "" || a.Status == status {
			out = append(out, *a)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Created.After(out[j].Created) })
	return out
}
