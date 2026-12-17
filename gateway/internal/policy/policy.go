// Package policy loads, validates and atomically swaps the gateway policy (docs/API.md section 3).
package policy

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"sync/atomic"

	"gopkg.in/yaml.v3"
)

type Policy struct {
	Version    int         `yaml:"version" json:"version"`
	FailOpen   bool        `yaml:"fail_open" json:"fail_open"`
	Detector   Detector    `yaml:"detector" json:"detector"`
	Upstream   Upstream    `yaml:"upstream" json:"upstream"`
	MCPServers []MCPServer `yaml:"mcp_servers" json:"mcp_servers"`
	Agents     []Agent     `yaml:"agents" json:"agents"`
	Audit      Audit       `yaml:"audit" json:"audit"`

	agents  map[string]*Agent
	servers map[string]*MCPServer
}

type Detector struct {
	URL       string `yaml:"url" json:"url"`
	TimeoutMS int    `yaml:"timeout_ms" json:"timeout_ms"`
}

type Upstream struct {
	URL       string `yaml:"url" json:"url"`
	APIKeyEnv string `yaml:"api_key_env" json:"api_key_env"`
}

type MCPServer struct {
	Name string `yaml:"name" json:"name"`
	URL  string `yaml:"url" json:"url"`
}

type Agent struct {
	ID           string             `yaml:"id" json:"id"`
	APIKeySHA256 string             `yaml:"api_key_sha256" json:"api_key_sha256"`
	RPM          int                `yaml:"rpm" json:"rpm"`
	MCP          map[string]MCPRule `yaml:"mcp" json:"mcp"`
}

type MCPRule struct {
	Allow           []string            `yaml:"allow" json:"allow"`
	RequireApproval []string            `yaml:"require_approval" json:"require_approval"`
	DenyArgs        map[string][]string `yaml:"deny_args" json:"deny_args"`

	denyRe map[string][]*regexp.Regexp
}

type Audit struct {
	Path   string `yaml:"path" json:"path"`
	Stdout bool   `yaml:"stdout" json:"stdout"`
}

const DefaultTimeoutMS = 1500

// Parse decodes YAML or JSON (JSON is a YAML subset), rejects unknown fields and validates.
func Parse(data []byte) (*Policy, error) {
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	var p Policy
	if err := dec.Decode(&p); err != nil {
		if errors.Is(err, io.EOF) {
			return nil, errors.New("policy is empty")
		}
		return nil, fmt.Errorf("decode policy: %w", err)
	}
	if err := p.validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

func Load(file string) (*Policy, error) {
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

var hexRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

func checkURL(field, raw string) error {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("%s: %q is not an http(s) URL", field, raw)
	}
	return nil
}

func (p *Policy) validate() error {
	if p.Version != 1 {
		return fmt.Errorf("version: must be 1, got %d", p.Version)
	}
	if err := checkURL("detector.url", p.Detector.URL); err != nil {
		return err
	}
	if p.Detector.TimeoutMS < 0 {
		return errors.New("detector.timeout_ms: must be >= 0")
	}
	if p.Detector.TimeoutMS == 0 {
		p.Detector.TimeoutMS = DefaultTimeoutMS
	}
	if p.Upstream.URL != "" {
		if err := checkURL("upstream.url", p.Upstream.URL); err != nil {
			return err
		}
	}
	p.servers = map[string]*MCPServer{}
	for i := range p.MCPServers {
		s := &p.MCPServers[i]
		if s.Name == "" || strings.ContainsAny(s.Name, "/ ") {
			return fmt.Errorf("mcp_servers[%d].name: required, no '/' or spaces", i)
		}
		if _, dup := p.servers[s.Name]; dup {
			return fmt.Errorf("mcp_servers[%d].name: duplicate %q", i, s.Name)
		}
		if err := checkURL(fmt.Sprintf("mcp_servers[%d].url", i), s.URL); err != nil {
			return err
		}
		p.servers[s.Name] = s
	}
	p.agents = map[string]*Agent{}
	for i := range p.Agents {
		a := &p.Agents[i]
		at := fmt.Sprintf("agents[%d]", i)
		if a.ID == "" {
			return fmt.Errorf("%s.id: required", at)
		}
		if _, dup := p.agents[a.ID]; dup {
			return fmt.Errorf("%s.id: duplicate %q", at, a.ID)
		}
		if a.APIKeySHA256 != "" {
			a.APIKeySHA256 = strings.ToLower(a.APIKeySHA256)
			if !hexRe.MatchString(a.APIKeySHA256) {
				return fmt.Errorf("%s.api_key_sha256: must be 64 hex chars", at)
			}
		}
		if a.RPM < 0 {
			return fmt.Errorf("%s.rpm: must be >= 0", at)
		}
		for srv, rule := range a.MCP {
			if _, ok := p.servers[srv]; !ok {
				return fmt.Errorf("%s.mcp.%s: unknown mcp server", at, srv)
			}
			for _, g := range append(append([]string{}, rule.Allow...), rule.RequireApproval...) {
				if _, err := path.Match(g, ""); err != nil {
					return fmt.Errorf("%s.mcp.%s: bad glob %q", at, srv, g)
				}
			}
			rule.denyRe = map[string][]*regexp.Regexp{}
			for arg, pats := range rule.DenyArgs {
				for _, pat := range pats {
					re, err := regexp.Compile(pat)
					if err != nil {
						return fmt.Errorf("%s.mcp.%s.deny_args.%s: %v", at, srv, arg, err)
					}
					rule.denyRe[arg] = append(rule.denyRe[arg], re)
				}
			}
			a.MCP[srv] = rule
		}
		p.agents[a.ID] = a
	}
	return nil
}

func (p *Policy) Agent(id string) (*Agent, bool) {
	a, ok := p.agents[id]
	return a, ok
}

func (p *Policy) Server(name string) (*MCPServer, bool) {
	s, ok := p.servers[name]
	return s, ok
}

// Rule returns the agent's rule for an MCP server; the zero rule allows nothing.
func (a *Agent) Rule(server string) MCPRule {
	return a.MCP[server]
}

func matchAny(globs []string, name string) bool {
	for _, g := range globs {
		if ok, _ := path.Match(g, name); ok {
			return true
		}
	}
	return false
}

func (r MCPRule) Allowed(tool string) bool       { return matchAny(r.Allow, tool) }
func (r MCPRule) NeedsApproval(tool string) bool { return matchAny(r.RequireApproval, tool) }

// DeniedArg returns the first argument name whose value matches one of its deny regexes.
func (r MCPRule) DeniedArg(args map[string]string) (string, bool) {
	for name, res := range r.denyRe {
		v, ok := args[name]
		if !ok {
			continue
		}
		for _, re := range res {
			if re.MatchString(v) {
				return name, true
			}
		}
	}
	return "", false
}

// Store holds the live policy; readers never see a half-applied swap.
type Store struct{ p atomic.Pointer[Policy] }

func NewStore(p *Policy) *Store {
	s := &Store{}
	s.p.Store(p)
	return s
}

func (s *Store) Get() *Policy  { return s.p.Load() }
func (s *Store) Set(p *Policy) { s.p.Store(p) }
