// Package auth maps a data-path bearer token to a policy agent: API key (sha256 in policy) or JWT (HS256 / RS256 JWKS).
package auth

import (
	"crypto/rsa"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/policy"
)

var ErrUnauthorized = errors.New("unauthorized")

type Authenticator struct {
	Policy   *policy.Store
	HSSecret []byte
	JWKS     *JWKS
}

func BearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if len(h) > 7 && strings.EqualFold(h[:7], "bearer ") {
		return strings.TrimSpace(h[7:])
	}
	return ""
}

func (a *Authenticator) Identify(r *http.Request) (*policy.Agent, error) {
	tok := BearerToken(r)
	if tok == "" {
		return nil, ErrUnauthorized
	}
	p := a.Policy.Get()
	sum := sha256.Sum256([]byte(tok))
	h := []byte(hex.EncodeToString(sum[:]))
	var found *policy.Agent
	for i := range p.Agents {
		ag := &p.Agents[i]
		if ag.APIKeySHA256 != "" && subtle.ConstantTimeCompare(h, []byte(ag.APIKeySHA256)) == 1 {
			found = ag
		}
	}
	if found != nil {
		return found, nil
	}
	if strings.Count(tok, ".") != 2 {
		return nil, ErrUnauthorized
	}
	id, err := a.jwtSubject(tok)
	if err != nil {
		return nil, ErrUnauthorized
	}
	if ag, ok := p.Agent(id); ok {
		return ag, nil
	}
	return nil, ErrUnauthorized
}

func (a *Authenticator) jwtSubject(tok string) (string, error) {
	var methods []string
	if len(a.HSSecret) > 0 {
		methods = append(methods, "HS256")
	}
	if a.JWKS != nil {
		methods = append(methods, "RS256")
	}
	if len(methods) == 0 {
		return "", errors.New("jwt not configured")
	}
	claims := jwt.MapClaims{}
	_, err := jwt.ParseWithClaims(tok, claims, func(t *jwt.Token) (any, error) {
		switch t.Method.Alg() {
		case "HS256":
			return a.HSSecret, nil
		case "RS256":
			kid, _ := t.Header["kid"].(string)
			return a.JWKS.Key(kid)
		}
		return nil, fmt.Errorf("alg %s", t.Method.Alg())
	}, jwt.WithValidMethods(methods), jwt.WithLeeway(30*time.Second))
	if err != nil {
		return "", err
	}
	if sub, _ := claims["sub"].(string); sub != "" {
		return sub, nil
	}
	if azp, _ := claims["azp"].(string); azp != "" {
		return azp, nil
	}
	return "", errors.New("no sub or azp")
}

// JWKS fetches and caches RSA keys; an unknown kid triggers a refetch at most once per MinRefresh.
type JWKS struct {
	URL        string
	HTTP       *http.Client
	TTL        time.Duration
	MinRefresh time.Duration

	mu      sync.Mutex
	keys    map[string]*rsa.PublicKey
	fetched time.Time
	tried   time.Time
}

func NewJWKS(url string) *JWKS {
	return &JWKS{URL: url, HTTP: &http.Client{Timeout: 5 * time.Second}, TTL: 10 * time.Minute, MinRefresh: 30 * time.Second}
}

func (j *JWKS) Key(kid string) (*rsa.PublicKey, error) {
	j.mu.Lock()
	defer j.mu.Unlock()
	now := time.Now()
	k, ok := j.lookup(kid)
	stale := now.Sub(j.fetched) > j.TTL
	if (stale || !ok) && now.Sub(j.tried) > j.MinRefresh {
		j.tried = now
		if keys, err := j.fetch(); err == nil {
			j.keys, j.fetched = keys, now
			k, ok = j.lookup(kid)
		} else if !ok {
			return nil, err
		}
	}
	if !ok {
		return nil, fmt.Errorf("no jwks key for kid %q", kid)
	}
	return k, nil
}

func (j *JWKS) lookup(kid string) (*rsa.PublicKey, bool) {
	if kid == "" && len(j.keys) == 1 {
		for _, k := range j.keys {
			return k, true
		}
	}
	k, ok := j.keys[kid]
	return k, ok
}

func (j *JWKS) fetch() (map[string]*rsa.PublicKey, error) {
	resp, err := j.HTTP.Get(j.URL)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks status %d", resp.StatusCode)
	}
	var doc struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			N   string `json:"n"`
			E   string `json:"e"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&doc); err != nil {
		return nil, err
	}
	keys := map[string]*rsa.PublicKey{}
	for _, k := range doc.Keys {
		if k.Kty != "RSA" {
			continue
		}
		n, err1 := base64.RawURLEncoding.DecodeString(k.N)
		e, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil || len(e) == 0 || len(e) > 4 {
			continue
		}
		keys[k.Kid] = &rsa.PublicKey{N: new(big.Int).SetBytes(n), E: int(new(big.Int).SetBytes(e).Int64())}
	}
	return keys, nil
}
