// Package api serves the HTTP API.
package api

import (
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/jira"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
)

// maxReport bounds a report once decompressed.
const maxReport = 256 << 20

type server struct {
	store    *store.Store
	log      *slog.Logger
	auth     *auth.Auth
	rules    triage.Rules
	products Products
	jira     *jira.Client
	memo     memo
}

// New returns the handler. The inventory lists unpatched flaws, so every read
// needs an identity with a role.
// products may be nil: declarations then work, without refresh nor search.
// So may tracker: no ticket is then made.
func New(s *store.Store, log *slog.Logger, au *auth.Auth, rules triage.Rules, products Products, tracker *jira.Client) http.Handler {
	a := &server{store: s, log: log, auth: au, rules: rules, products: products, jira: tracker}
	mux := http.NewServeMux()
	au.Routes(mux)
	mux.HandleFunc("GET /api/v1/me", a.read(func(r *http.Request) (any, error) { return r.Context().Value(identityKey{}), nil }))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(http.StatusNoContent) })
	mux.HandleFunc("GET /readyz", func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
		defer cancel()
		if s.Ping(ctx) != nil {
			fail(w, http.StatusServiceUnavailable, "database unavailable")
			return
		}
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /api/v1/reports", a.report)
	mux.HandleFunc("GET /api/v1/components", a.read(func(r *http.Request) (any, error) { return a.components(r.Context()) }))
	mux.HandleFunc("GET /api/v1/components/{id}/findings", a.read(func(r *http.Request) (any, error) {
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil {
			return nil, store.ErrNotFound
		}
		list, err := s.ComponentFindings(r.Context(), id)
		return a.decideFindings(list), err
	}))
	mux.HandleFunc("GET /api/v1/vulnerabilities", func(w http.ResponseWriter, r *http.Request) {
		a.read(func(r *http.Request) (any, error) {
			f, err := vulnFilterOf(r.URL.Query())
			if err != nil {
				return nil, err
			}
			list, err := a.vulnerabilities(r.Context())
			if err != nil {
				return nil, err
			}
			list, total := f.apply(list)
			w.Header().Set("X-Total-Count", strconv.Itoa(total))
			return list, nil
		})(w, r)
	})
	mux.HandleFunc("GET /api/v1/vulnerabilities/{id}/findings", a.read(func(r *http.Request) (any, error) {
		list, err := s.Affected(r.Context(), strings.ToUpper(r.PathValue("id")))
		return a.decideFindings(list), err
	}))
	mux.HandleFunc("GET /api/v1/inventory", a.read(func(r *http.Request) (any, error) { return a.inventory(r.Context()) }))
	mux.HandleFunc("GET /api/v1/sources", a.read(func(r *http.Request) (any, error) { return s.Sources(r.Context()) }))
	mux.HandleFunc("GET /api/v1/feeds", a.read(func(r *http.Request) (any, error) { return s.Feeds(r.Context()) }))
	mux.HandleFunc("GET /api/v1/triage", a.read(func(r *http.Request) (any, error) { return a.rules, nil }))
	a.productRoutes(mux)
	a.linkRoutes(mux)
	a.contextRoutes(mux)
	a.ticketRoutes(mux)
	a.decisionRoutes(mux)
	a.historyRoutes(mux)
	a.digestRoutes(mux, au.PublicURL())
	a.mcpRoutes(mux, mux)
	// Browsers send the session cookie with every request: refuse changes
	// that come from another site. Collectors and MCP clients send no such
	// headers.
	return http.NewCrossOriginProtection().Handler(compress(mux))
}

type identityKey struct{}

func bearer(r *http.Request) string {
	scheme, token, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return ""
	}
	return strings.TrimSpace(token)
}

func (a *server) read(get func(*http.Request) (any, error)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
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
			fail(w, http.StatusUnauthorized, "missing or invalid credentials")
			return
		}
		r = r.WithContext(context.WithValue(r.Context(), identityKey{}, id))
		v, err := get(r)
		var bad badRequest
		var role badRole
		switch {
		case errors.Is(err, store.ErrNotFound):
			fail(w, http.StatusNotFound, "not found")
			return
		case errors.As(err, &role):
			fail(w, http.StatusForbidden, err.Error())
			return
		case errors.As(err, &bad):
			fail(w, http.StatusBadRequest, bad.Error())
			return
		}
		if err != nil {
			a.log.Error("read", "path", r.URL.Path, "error", err)
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
		reply(w, http.StatusOK, v)
	}
}

func (a *server) report(w http.ResponseWriter, r *http.Request) {
	token := bearer(r)
	if token == "" {
		fail(w, http.StatusUnauthorized, "missing or invalid token")
		return
	}
	source, err := a.store.SourceByToken(r.Context(), token)
	if errors.Is(err, store.ErrNotFound) {
		fail(w, http.StatusUnauthorized, "missing or invalid token")
		return
	}
	if err != nil {
		a.log.Error("authenticate source", "error", err)
		fail(w, http.StatusInternalServerError, "internal error")
		return
	}
	body := io.Reader(r.Body)
	if r.Header.Get("Content-Encoding") == "gzip" {
		z, err := gzip.NewReader(r.Body)
		if err != nil {
			fail(w, http.StatusBadRequest, "invalid gzip body")
			return
		}
		body = z
	}
	limited := &io.LimitedReader{R: body, N: maxReport + 1}
	var report ingest.Report
	if err := json.NewDecoder(limited).Decode(&report); err != nil {
		if limited.N <= 0 {
			fail(w, http.StatusRequestEntityTooLarge, "report too large")
			return
		}
		fail(w, http.StatusBadRequest, "invalid report: "+err.Error())
		return
	}
	if err := report.Validate(); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	if a.products != nil {
		if err := a.products.Recognize(r.Context(), &report); err != nil {
			a.log.Error("recognize products", "source", source, "error", err)
			fail(w, http.StatusInternalServerError, "internal error")
			return
		}
	}
	res, err := a.store.Ingest(r.Context(), source, &report)
	switch {
	case errors.Is(err, store.ErrStale):
		fail(w, http.StatusConflict, err.Error())
	case errors.Is(err, store.ErrEmptyInventory):
		fail(w, http.StatusUnprocessableEntity, err.Error())
	case err != nil:
		a.log.Error("ingest", "source", source, "error", err)
		fail(w, http.StatusInternalServerError, "internal error")
	default:
		a.log.Info("report", "source", source, "status", report.Status, "components", len(report.Components),
			"opened", res.Opened, "reopened", res.Reopened, "closed", res.Closed)
		reply(w, http.StatusOK, res)
	}
}

func reply(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, code int, msg string) {
	reply(w, code, map[string]string{"error": msg})
}
