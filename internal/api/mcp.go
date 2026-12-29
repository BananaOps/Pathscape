package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/mcp"
)

// Version is the version of the program, given to MCP clients.
var Version = "dev"

// mcpRoutes serves MCP at /mcp. The client sends an access token of the
// OpenID Connect provider, checked like any other: no token of our own. A
// client without one learns where to get it from the protected resource
// metadata (RFC 9728), which names the provider.
func (a *server) mcpRoutes(mux *http.ServeMux, self http.Handler) {
	h := mcp.Handler(Version, func(r *http.Request) mcp.Getter {
		return inProcess{self, r.Header.Get("Authorization")}
	})
	mux.HandleFunc("/mcp", func(w http.ResponseWriter, r *http.Request) {
		// A token, never the session cookie of a browser.
		if bearer(r) == "" {
			a.challenge(w, "missing token")
			return
		}
		id, err := a.auth.Identify(r)
		switch {
		case errors.Is(err, auth.ErrForbidden):
			fail(w, http.StatusForbidden, err.Error())
			return
		case err != nil:
			a.log.Error("identify", "error", err)
			fail(w, http.StatusServiceUnavailable, "identity provider unavailable")
			return
		case id == nil:
			a.challenge(w, "invalid token")
			return
		}
		h.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), identityKey{}, id)))
	})
	metadata := func(w http.ResponseWriter, r *http.Request) {
		if !a.auth.SSO() {
			fail(w, http.StatusNotFound, "no single sign-on: use the read token")
			return
		}
		m := map[string]any{
			"resource":                 a.auth.PublicURL() + "/mcp",
			"authorization_servers":    []string{a.auth.Issuer()},
			"bearer_methods_supported": []string{"header"},
			"resource_name":            "Patchscape",
		}
		if s := a.auth.MCPScopes(); len(s) > 0 {
			m["scopes_supported"] = s
		}
		reply(w, http.StatusOK, m)
	}
	mux.HandleFunc("GET /.well-known/oauth-protected-resource", metadata)
	mux.HandleFunc("GET /.well-known/oauth-protected-resource/mcp", metadata)
}

// challenge refuses a request and says where to sign in (RFC 9728).
func (a *server) challenge(w http.ResponseWriter, why string) {
	if a.auth.SSO() {
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer resource_metadata="%s/.well-known/oauth-protected-resource/mcp", error="invalid_token", error_description=%q`, a.auth.PublicURL(), why))
	} else {
		w.Header().Set("WWW-Authenticate", `Bearer`)
	}
	fail(w, http.StatusUnauthorized, why)
}

// inProcess reads the API inside the server, with the token of the request:
// the same routes and rights as over HTTP, without a network hop.
type inProcess struct {
	h             http.Handler
	authorization string
}

func (g inProcess) Get(ctx context.Context, path string, out any) error {
	return g.Send(ctx, http.MethodGet, path, nil, out)
}

// Send changes the context, marked as coming through MCP.
func (g inProcess) Send(ctx context.Context, method, path string, body, out any) error {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return err
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(context.WithValue(ctx, viaKey{}, "mcp"), method, path, rd)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", g.authorization)
	req.Header.Set("Content-Type", "application/json")
	rec := &recorder{header: http.Header{}, status: http.StatusOK}
	g.h.ServeHTTP(rec, req)
	if rec.status != http.StatusOK {
		return fmt.Errorf("%s: %d %s", path, rec.status, bytes.TrimSpace(rec.body.Bytes()))
	}
	return json.Unmarshal(rec.body.Bytes(), out)
}

type recorder struct {
	header http.Header
	body   bytes.Buffer
	status int
}

func (r *recorder) Header() http.Header         { return r.header }
func (r *recorder) Write(b []byte) (int, error) { return r.body.Write(b) }
func (r *recorder) WriteHeader(code int)        { r.status = code }
