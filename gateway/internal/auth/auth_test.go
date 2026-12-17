package auth

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"

	"github.com/glatinone/agent-guardrail-gateway/gateway/internal/policy"
)

func sha(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

func TestIdentify(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	jwks := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{"keys": []map[string]string{{
			"kty": "RSA", "kid": "k1",
			"n": base64.RawURLEncoding.EncodeToString(rsaKey.N.Bytes()),
			"e": base64.RawURLEncoding.EncodeToString(big.NewInt(int64(rsaKey.E)).Bytes()),
		}}})
	}))
	defer jwks.Close()

	p, err := policy.Parse([]byte(`{"version":1,"detector":{"url":"http://d:1"},"agents":[
		{"id":"billing-bot","api_key_sha256":"` + sha("key-billing") + `"},
		{"id":"support-bot","api_key_sha256":"` + sha("key-support") + `"},
		{"id":"jwt-only"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	secret := []byte("hs-secret")
	a := &Authenticator{Policy: policy.NewStore(p), HSSecret: secret, JWKS: NewJWKS(jwks.URL)}

	hs := func(c jwt.MapClaims, key []byte) string {
		s, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, c).SignedString(key)
		return s
	}
	rs := func(c jwt.MapClaims, kid string) string {
		tk := jwt.NewWithClaims(jwt.SigningMethodRS256, c)
		tk.Header["kid"] = kid
		s, _ := tk.SignedString(rsaKey)
		return s
	}
	exp := time.Now().Add(time.Hour).Unix()

	cases := []struct {
		name, header, want string
	}{
		{"api key", "Bearer key-billing", "billing-bot"},
		{"api key lowercase scheme", "bearer key-support", "support-bot"},
		{"unknown key", "Bearer nope", ""},
		{"missing header", "", ""},
		{"basic scheme", "Basic a2V5LWJpbGxpbmc=", ""},
		{"jwt hs256 sub", "Bearer " + hs(jwt.MapClaims{"sub": "jwt-only", "exp": exp}, secret), "jwt-only"},
		{"jwt hs256 azp", "Bearer " + hs(jwt.MapClaims{"azp": "support-bot", "exp": exp}, secret), "support-bot"},
		{"jwt wrong secret", "Bearer " + hs(jwt.MapClaims{"sub": "jwt-only", "exp": exp}, []byte("x")), ""},
		{"jwt expired", "Bearer " + hs(jwt.MapClaims{"sub": "jwt-only", "exp": time.Now().Add(-time.Hour).Unix()}, secret), ""},
		{"jwt unknown agent", "Bearer " + hs(jwt.MapClaims{"sub": "ghost", "exp": exp}, secret), ""},
		{"jwt rs256 jwks", "Bearer " + rs(jwt.MapClaims{"sub": "billing-bot", "exp": exp}, "k1"), "billing-bot"},
		{"jwt rs256 unknown kid", "Bearer " + rs(jwt.MapClaims{"sub": "billing-bot", "exp": exp}, "k2"), ""},
		{"jwt alg none", "Bearer eyJhbGciOiJub25lIn0.eyJzdWIiOiJqd3Qtb25seSJ9.", ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r := httptest.NewRequest("POST", "/", nil)
			if c.header != "" {
				r.Header.Set("Authorization", c.header)
			}
			ag, err := a.Identify(r)
			if c.want == "" {
				if err == nil {
					t.Fatalf("want 401, got agent %s", ag.ID)
				}
				return
			}
			if err != nil || ag.ID != c.want {
				t.Fatalf("want %s, got %v %v", c.want, ag, err)
			}
		})
	}
}
