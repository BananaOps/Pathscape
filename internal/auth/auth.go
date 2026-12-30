// Package auth identifies the people and scripts that read Patchscape: a
// session of the web interface opened with OpenID Connect, an access token of
// the same provider, or the shared read token of local trials.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/bananaops/patchscape/internal/store"
)

// Roles, from the narrowest. Every role can read.
const (
	Reader   = "reader"
	Ops      = "ops"
	Security = "security"
	Admin    = "admin"
)

var roles = []string{Reader, Ops, Security, Admin}

// Identity is who makes a request.
type Identity struct {
	Subject string   `json:"subject"`
	Name    string   `json:"name"`
	Email   string   `json:"email,omitempty"`
	Roles   []string `json:"roles"`
	// Via is session, token or read-token.
	Via string `json:"via"`
}

// Sessions stores the sessions of the web interface.
type Sessions interface {
	CreateSession(ctx context.Context, token string, v store.Session) error
	Session(ctx context.Context, token string) (store.Session, error)
	DeleteSession(ctx context.Context, token string) error
}

// Config holds the settings. Single sign-on is on when Issuer is set.
type Config struct {
	Issuer       string
	ClientID     string
	ClientSecret string
	// PublicURL is the address of Patchscape in a browser, without a trailing
	// slash. The provider sends people back to PublicURL/auth/callback.
	PublicURL string
	// Scopes an MCP client asks the provider for, to call /mcp: shown in the
	// protected resource metadata. Entra ID: api://<application>/<scope>.
	MCPScopes []string
	// Audience of the access tokens sent by scripts and MCP clients.
	// Default: ClientID.
	Audience string
	// RolesClaim names the claim that holds groups or roles, with dots for a
	// nested claim: "groups", "roles", "realm_access.roles".
	RolesClaim string
	// RoleMap gives the Patchscape roles of each value of the claim.
	RoleMap    map[string][]string
	SessionTTL time.Duration
	// ReadToken is the shared token of local trials. Empty: refused.
	ReadToken  string
	HTTPClient *http.Client
}

// Errors of Identify.
var (
	ErrForbidden = errors.New("this account has no Patchscape role")
)

const (
	sessionCookie = "patchscape_session"
	loginCookie   = "patchscape_login"
)

// Auth checks credentials.
type Auth struct {
	cfg      Config
	sessions Sessions
	log      *slog.Logger
	readHash [32]byte
	secure   bool

	mu         sync.Mutex
	verifier   *oidc.IDTokenVerifier
	access     *oidc.IDTokenVerifier
	provider   *oidc.Provider
	oauth      oauth2.Config
	endSession string
}

// ParseRoleMap reads "role=value,role=value": each value of the claim, a
// group name or identifier, gives a role. A value may appear for several roles.
func ParseRoleMap(s string) (map[string][]string, error) {
	m := map[string][]string{}
	for _, kv := range strings.Split(s, ",") {
		if kv = strings.TrimSpace(kv); kv == "" {
			continue
		}
		role, value, ok := strings.Cut(kv, "=")
		role, value = strings.TrimSpace(role), strings.TrimSpace(value)
		if !ok || value == "" || !slices.Contains(roles, role) {
			return nil, fmt.Errorf("role mapping %q: want <%s>=<group or role of the provider>", kv, strings.Join(roles, "|"))
		}
		if !slices.Contains(m[value], role) {
			m[value] = append(m[value], role)
		}
	}
	return m, nil
}

// New checks the settings. It does not reach the provider: discovery happens
// at the first sign-in, so the server starts while the provider is down.
func New(cfg Config, s Sessions, log *slog.Logger) (*Auth, error) {
	a := &Auth{cfg: cfg, sessions: s, log: log, readHash: sha256.Sum256([]byte(cfg.ReadToken))}
	if cfg.Issuer == "" {
		return a, nil
	}
	if cfg.ClientID == "" || cfg.PublicURL == "" {
		return nil, errors.New("single sign-on needs a client identifier and the public address of Patchscape")
	}
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" || u.Path != "" && u.Path != "/" {
		return nil, fmt.Errorf("public address %q: want https://host, with no path", cfg.PublicURL)
	}
	a.cfg.PublicURL = strings.TrimRight(cfg.PublicURL, "/")
	a.secure = u.Scheme == "https"
	if len(cfg.RoleMap) == 0 {
		return nil, errors.New("single sign-on needs a role mapping: nobody could sign in")
	}
	if a.cfg.RolesClaim == "" {
		a.cfg.RolesClaim = "groups"
	}
	if a.cfg.Audience == "" {
		a.cfg.Audience = cfg.ClientID
	}
	if a.cfg.SessionTTL <= 0 {
		a.cfg.SessionTTL = 12 * time.Hour
	}
	if a.cfg.HTTPClient == nil {
		a.cfg.HTTPClient = &http.Client{Timeout: 15 * time.Second}
	}
	return a, nil
}

// SSO tells if single sign-on is configured.
func (a *Auth) SSO() bool { return a.cfg.Issuer != "" }

// Issuer is the OpenID Connect provider, empty without single sign-on.
func (a *Auth) Issuer() string { return a.cfg.Issuer }

// MCPScopes are the scopes an MCP client asks for.
func (a *Auth) MCPScopes() []string { return a.cfg.MCPScopes }

// PublicURL is the address of Patchscape in a browser, empty if unknown.
func (a *Auth) PublicURL() string { return strings.TrimSuffix(a.cfg.PublicURL, "/") }

func (a *Auth) ctx(ctx context.Context) context.Context {
	return oidc.ClientContext(ctx, a.cfg.HTTPClient)
}

// discover reads the configuration of the provider once it answers.
func (a *Auth) discover(ctx context.Context) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.provider != nil {
		return nil
	}
	p, err := oidc.NewProvider(a.ctx(ctx), a.cfg.Issuer)
	if err != nil {
		return fmt.Errorf("identity provider: %w", err)
	}
	var extra struct {
		EndSession string `json:"end_session_endpoint"`
	}
	_ = p.Claims(&extra)
	a.provider, a.endSession = p, extra.EndSession
	a.verifier = p.Verifier(&oidc.Config{ClientID: a.cfg.ClientID})
	a.access = p.Verifier(&oidc.Config{ClientID: a.cfg.Audience})
	a.oauth = oauth2.Config{
		ClientID: a.cfg.ClientID, ClientSecret: a.cfg.ClientSecret, Endpoint: p.Endpoint(),
		RedirectURL: a.cfg.PublicURL + "/auth/callback",
		Scopes:      []string{oidc.ScopeOpenID, "profile", "email"},
	}
	return nil
}

func bearer(r *http.Request) string {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

// Identify returns who makes the request, or nil when nobody is signed in.
// ErrForbidden means a valid identity with no role.
func (a *Auth) Identify(r *http.Request) (*Identity, error) {
	if token := bearer(r); token != "" {
		got := sha256.Sum256([]byte(token))
		if a.cfg.ReadToken != "" && subtle.ConstantTimeCompare(got[:], a.readHash[:]) == 1 {
			return &Identity{Subject: "read-token", Name: "Read token", Roles: []string{Reader}, Via: "read-token"}, nil
		}
		if !a.SSO() || strings.Count(token, ".") != 2 {
			return nil, nil
		}
		if err := a.discover(r.Context()); err != nil {
			return nil, err
		}
		t, err := a.access.Verify(a.ctx(r.Context()), token)
		if err != nil {
			return nil, nil
		}
		claims := map[string]any{}
		if err := t.Claims(&claims); err != nil {
			return nil, nil
		}
		id, err := a.identity(claims)
		if err != nil {
			return nil, err
		}
		id.Via = "token"
		return id, nil
	}
	c, err := r.Cookie(sessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	s, err := a.sessions.Session(r.Context(), c.Value)
	if errors.Is(err, store.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &Identity{Subject: s.Subject, Name: s.Name, Email: s.Email, Roles: s.Roles, Via: "session"}, nil
}

// identity reads the subject, the name and the roles from claims.
func (a *Auth) identity(claims map[string]any) (*Identity, error) {
	str := func(k string) string { v, _ := claims[k].(string); return v }
	id := &Identity{Subject: str("sub"), Email: str("email"), Name: str("name")}
	if id.Name == "" {
		id.Name = str("preferred_username")
	}
	if id.Subject == "" {
		return nil, errors.New("the token has no subject")
	}
	values, ok := claimValues(claims, a.cfg.RolesClaim)
	if !ok {
		// Entra ID leaves out the groups of an account in too many of them.
		if names, _ := claims["_claim_names"].(map[string]any); names[a.cfg.RolesClaim] != nil {
			return nil, fmt.Errorf("%w: the provider left out the claim %q because the account is in too many groups; use application roles and the claim \"roles\"", ErrForbidden, a.cfg.RolesClaim)
		}
	}
	for _, v := range values {
		for _, r := range a.cfg.RoleMap[v] {
			if !slices.Contains(id.Roles, r) {
				id.Roles = append(id.Roles, r)
			}
		}
	}
	if len(id.Roles) == 0 {
		return nil, ErrForbidden
	}
	sort.Slice(id.Roles, func(i, j int) bool { return slices.Index(roles, id.Roles[i]) < slices.Index(roles, id.Roles[j]) })
	return id, nil
}

// claimValues follows a dotted path and returns its strings.
func claimValues(claims map[string]any, path string) ([]string, bool) {
	var v any = claims
	for _, k := range strings.Split(path, ".") {
		m, ok := v.(map[string]any)
		if !ok {
			return nil, false
		}
		if v, ok = m[k]; !ok {
			return nil, false
		}
	}
	switch x := v.(type) {
	case string:
		return strings.Fields(x), true
	case []any:
		var out []string
		for _, e := range x {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out, true
	}
	return nil, false
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

type login struct {
	State    string `json:"s"`
	Nonce    string `json:"n"`
	Verifier string `json:"v"`
	Next     string `json:"x"`
}

// safeNext keeps a return address on this site only.
func safeNext(s string) string {
	if !strings.HasPrefix(s, "/") || strings.HasPrefix(s, "//") || strings.ContainsAny(s, "\\\r\n") {
		return "/"
	}
	return s
}

// Routes adds the sign-in pages under /auth/.
func (a *Auth) Routes(mux *http.ServeMux) {
	mux.HandleFunc("GET /auth/config", func(w http.ResponseWriter, r *http.Request) {
		reply(w, http.StatusOK, map[string]bool{"sso": a.SSO(), "token": a.cfg.ReadToken != ""})
	})
	if !a.SSO() {
		return
	}
	mux.HandleFunc("GET /auth/login", a.login)
	mux.HandleFunc("GET /auth/callback", a.callback)
	mux.HandleFunc("POST /auth/logout", a.logout)
}

func (a *Auth) login(w http.ResponseWriter, r *http.Request) {
	if err := a.discover(r.Context()); err != nil {
		a.log.Error("sign-in", "error", err)
		page(w, http.StatusBadGateway, "Le fournisseur d’identité ne répond pas. Réessayez dans un instant.")
		return
	}
	l := login{State: random(), Nonce: random(), Verifier: oauth2.GenerateVerifier(), Next: safeNext(r.URL.Query().Get("next"))}
	b, _ := json.Marshal(l)
	http.SetCookie(w, &http.Cookie{
		Name: loginCookie, Value: base64.RawURLEncoding.EncodeToString(b), Path: "/auth/", MaxAge: 600,
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, a.oauth.AuthCodeURL(l.State, oidc.Nonce(l.Nonce), oauth2.S256ChallengeOption(l.Verifier)), http.StatusFound)
}

func (a *Auth) callback(w http.ResponseWriter, r *http.Request) {
	var l login
	c, err := r.Cookie(loginCookie)
	if err == nil {
		var b []byte
		if b, err = base64.RawURLEncoding.DecodeString(c.Value); err == nil {
			err = json.Unmarshal(b, &l)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: loginCookie, Path: "/auth/", MaxAge: -1, HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode})
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		a.log.Warn("sign-in refused by the provider", "error", e, "description", q.Get("error_description"))
		page(w, http.StatusForbidden, "Le fournisseur d’identité a refusé la connexion.")
		return
	}
	if err != nil || l.State == "" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(l.State)) != 1 {
		page(w, http.StatusBadRequest, "La connexion a expiré ou a été ouverte ailleurs. Recommencez.")
		return
	}
	if err := a.discover(r.Context()); err != nil {
		a.log.Error("sign-in", "error", err)
		page(w, http.StatusBadGateway, "Le fournisseur d’identité ne répond pas. Réessayez dans un instant.")
		return
	}
	ctx := a.ctx(r.Context())
	tok, err := a.oauth.Exchange(ctx, q.Get("code"), oauth2.VerifierOption(l.Verifier))
	if err != nil {
		a.log.Warn("sign-in: code exchange", "error", err)
		page(w, http.StatusBadGateway, "La connexion n’a pas abouti. Recommencez.")
		return
	}
	raw, _ := tok.Extra("id_token").(string)
	idt, err := a.verifier.Verify(ctx, raw)
	if err != nil || subtle.ConstantTimeCompare([]byte(idt.Nonce), []byte(l.Nonce)) != 1 {
		a.log.Warn("sign-in: invalid ID token", "error", err)
		page(w, http.StatusBadRequest, "La réponse du fournisseur d’identité est invalide.")
		return
	}
	claims := map[string]any{}
	if err := idt.Claims(&claims); err != nil {
		page(w, http.StatusBadRequest, "La réponse du fournisseur d’identité est invalide.")
		return
	}
	// Some providers put groups in the user info only.
	if _, ok := claimValues(claims, a.cfg.RolesClaim); !ok {
		if ui, err := a.provider.UserInfo(ctx, oauth2.StaticTokenSource(tok)); err == nil {
			extra := map[string]any{}
			if ui.Claims(&extra) == nil && extra["sub"] == claims["sub"] {
				for k, v := range extra {
					if _, ok := claims[k]; !ok {
						claims[k] = v
					}
				}
			}
		}
	}
	id, err := a.identity(claims)
	if err != nil {
		a.log.Warn("sign-in refused", "subject", claims["sub"], "error", err)
		msg := "Votre compte n’a aucun rôle dans Patchscape. Demandez à être ajouté à un groupe autorisé."
		if err != ErrForbidden {
			msg += " (" + err.Error() + ")"
		}
		page(w, http.StatusForbidden, msg)
		return
	}
	token := random()
	if err := a.sessions.CreateSession(r.Context(), token, store.Session{
		Subject: id.Subject, Name: id.Name, Email: id.Email, Roles: id.Roles, ExpiresAt: time.Now().Add(a.cfg.SessionTTL),
	}); err != nil {
		a.log.Error("sign-in: session", "error", err)
		page(w, http.StatusInternalServerError, "Erreur interne. Réessayez.")
		return
	}
	a.log.Info("signed in", "subject", id.Subject, "roles", id.Roles)
	http.SetCookie(w, &http.Cookie{
		Name: sessionCookie, Value: token, Path: "/", MaxAge: int(a.cfg.SessionTTL.Seconds()),
		HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode,
	})
	http.Redirect(w, r, l.Next, http.StatusFound)
}

// logout ends the session here, and tells the interface where to end it at
// the provider.
func (a *Auth) logout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(sessionCookie); err == nil && c.Value != "" {
		if err := a.sessions.DeleteSession(r.Context(), c.Value); err != nil {
			a.log.Error("sign-out", "error", err)
		}
	}
	http.SetCookie(w, &http.Cookie{Name: sessionCookie, Path: "/", MaxAge: -1, HttpOnly: true, Secure: a.secure, SameSite: http.SameSiteLaxMode})
	next := "/"
	if a.discover(r.Context()) == nil && a.endSession != "" {
		q := url.Values{"client_id": {a.cfg.ClientID}, "post_logout_redirect_uri": {a.cfg.PublicURL + "/"}}
		next = a.endSession + "?" + q.Encode()
	}
	reply(w, http.StatusOK, map[string]string{"redirect": next})
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

// page shows a message to a person in a browser.
func page(w http.ResponseWriter, code int, msg string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	fmt.Fprintf(w, `<!DOCTYPE html><html lang="fr"><meta charset="utf-8"><title>Patchscape</title>
<body style="font:16px system-ui;max-width:36em;margin:15vh auto;padding:0 1em;color:#10181c">
<h1 style="font-size:1.3em">Patchscape</h1><p>%s</p><p><a href="/">Retour</a></p></body></html>`, html.EscapeString(msg))
}
