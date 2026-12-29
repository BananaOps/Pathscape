package api

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/bananaops/patchscape/internal/auth"
)

// idp is a minimal OpenID Connect provider: it signs what the test asks for.
type idp struct {
	t      *testing.T
	srv    *httptest.Server
	signer jose.Signer
	key    *rsa.PrivateKey
	mu     sync.Mutex
	codes  map[string]map[string]string // code: nonce, challenge
	groups []string                     // of the next person to sign in
}

func newIDP(t *testing.T) *idp {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: jose.JSONWebKey{Key: key, KeyID: "k1"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	p := &idp{t: t, signer: signer, key: key, codes: map[string]map[string]string{}}
	mux := http.NewServeMux()
	p.srv = httptest.NewServer(mux)
	t.Cleanup(p.srv.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(map[string]any{
			"issuer": p.srv.URL, "authorization_endpoint": p.srv.URL + "/authorize", "token_endpoint": p.srv.URL + "/token",
			"jwks_uri": p.srv.URL + "/keys", "end_session_endpoint": p.srv.URL + "/logout",
			"id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/keys", func(w http.ResponseWriter, r *http.Request) {
		json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		p.mu.Lock()
		c := p.codes[r.Form.Get("code")]
		delete(p.codes, r.Form.Get("code"))
		p.mu.Unlock()
		sum := sha256.Sum256([]byte(r.Form.Get("code_verifier")))
		if c == nil || base64.RawURLEncoding.EncodeToString(sum[:]) != c["challenge"] {
			http.Error(w, `{"error":"invalid_grant"}`, http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		json.NewEncoder(w).Encode(map[string]any{
			"access_token": "opaque", "token_type": "Bearer", "expires_in": 300,
			"id_token": p.sign("patchscape", map[string]any{"nonce": c["nonce"]}),
		})
	})
	return p
}

func (p *idp) sign(aud string, extra map[string]any) string {
	claims := map[string]any{
		"iss": p.srv.URL, "sub": "user-1", "aud": aud, "name": "Ada Example", "email": "ada@example.org",
		"iat": time.Now().Unix(), "exp": time.Now().Add(5 * time.Minute).Unix(), "groups": p.groups,
	}
	for k, v := range extra {
		claims[k] = v
	}
	s, err := jwt.Signed(p.signer).Claims(claims).Serialize()
	if err != nil {
		p.t.Fatal(err)
	}
	return s
}

// authorize stands for the person signing in at the provider: it returns the
// address the provider sends the browser back to.
func (p *idp) authorize(login *url.URL) string {
	q := login.Query()
	code := rand.Text()
	p.mu.Lock()
	p.codes[code] = map[string]string{"nonce": q.Get("nonce"), "challenge": q.Get("code_challenge")}
	p.mu.Unlock()
	return q.Get("redirect_uri") + "?" + url.Values{"code": {code}, "state": {q.Get("state")}}.Encode()
}

func TestSingleSignOn(t *testing.T) {
	p := newIDP(t)
	e := setupWith(t, auth.Config{
		Issuer: p.srv.URL, ClientID: "patchscape", ClientSecret: "secret", Audience: "patchscape-api",
		PublicURL: "self", RoleMap: map[string][]string{"sec-team": {auth.Security}, "all-staff": {auth.Reader}},
	})

	browser := func() *http.Client {
		jar, _ := cookiejar.New(nil)
		return &http.Client{Jar: jar, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	}
	signIn := func(c *http.Client, groups ...string) *http.Response {
		p.groups = groups
		res, err := c.Get(e.url + "/auth/login?next=" + url.QueryEscape("/#/list"))
		if err != nil {
			t.Fatal(err)
		}
		at, _ := url.Parse(res.Header.Get("Location"))
		if res.StatusCode != http.StatusFound || at.Query().Get("code_challenge_method") != "S256" {
			t.Fatalf("login: %d %s", res.StatusCode, at)
		}
		res, err = c.Get(p.authorize(at))
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	me := func(c *http.Client, header map[string]string) (int, auth.Identity) {
		req, _ := http.NewRequest(http.MethodGet, e.url+"/api/v1/me", nil)
		for k, v := range header {
			req.Header.Set(k, v)
		}
		res, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var id auth.Identity
		json.NewDecoder(res.Body).Decode(&id)
		return res.StatusCode, id
	}

	c := browser()
	if res := signIn(c, "sec-team", "other"); res.StatusCode != http.StatusFound || res.Header.Get("Location") != "/#/list" {
		t.Fatalf("callback: %d %s", res.StatusCode, res.Header.Get("Location"))
	}
	if code, id := me(c, nil); code != 200 || id.Via != "session" || id.Name != "Ada Example" || strings.Join(id.Roles, ",") != auth.Security {
		t.Fatalf("me: %d %+v", code, id)
	}

	// A person with no mapped group gets no session.
	stranger := browser()
	if res := signIn(stranger, "other"); res.StatusCode != http.StatusForbidden {
		t.Errorf("no role: %d", res.StatusCode)
	}
	if code, _ := me(stranger, nil); code != 401 {
		t.Errorf("no role must not read: %d", code)
	}

	// A callback with another state is refused.
	res, _ := browser().Get(e.url + "/auth/callback?code=x&state=forged")
	if res.StatusCode != http.StatusBadRequest {
		t.Errorf("forged state: %d", res.StatusCode)
	}

	// Scripts and MCP clients send an access token for the API audience.
	p.groups = []string{"all-staff"}
	if code, id := me(http.DefaultClient, map[string]string{"Authorization": "Bearer " + p.sign("patchscape-api", nil)}); code != 200 || id.Via != "token" || id.Roles[0] != auth.Reader {
		t.Errorf("access token: %d %+v", code, id)
	}
	if code, _ := me(http.DefaultClient, map[string]string{"Authorization": "Bearer " + p.sign("another-app", nil)}); code != 401 {
		t.Errorf("token for another audience: %d", code)
	}
	if code, _ := me(http.DefaultClient, map[string]string{"Authorization": "Bearer reader"}); code != 200 {
		t.Errorf("read token: %d", code)
	}

	// Sign-out from another site is refused; from the interface it works.
	req, _ := http.NewRequest(http.MethodPost, e.url+"/auth/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "cross-site")
	if res, _ := c.Do(req); res.StatusCode != http.StatusForbidden {
		t.Errorf("cross-site logout: %d", res.StatusCode)
	}
	req, _ = http.NewRequest(http.MethodPost, e.url+"/auth/logout", nil)
	req.Header.Set("Sec-Fetch-Site", "same-origin")
	res, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var out struct{ Redirect string }
	json.NewDecoder(res.Body).Decode(&out)
	if !strings.HasPrefix(out.Redirect, p.srv.URL+"/logout?") {
		t.Errorf("logout redirect: %q", out.Redirect)
	}
	if code, _ := me(c, nil); code != 401 {
		t.Errorf("after logout: %d", code)
	}
}
