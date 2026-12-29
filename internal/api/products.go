package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/nvd"
	"github.com/bananaops/patchscape/internal/store"
)

// Products changes the declared products, and is told after each change.
type Products interface {
	Recognize(ctx context.Context, r *ingest.Report) error
	Changed()
	Search(ctx context.Context, words string) ([]nvd.Name, error)
}

var writers = []string{auth.Ops, auth.Security, auth.Admin}

// write is read for a person whose role may change declarations.
func (a *server) write(do func(*http.Request, store.Author) (any, error)) http.HandlerFunc {
	return a.only(writers, errRole, do)
}

// only is read for a person who has one of these roles.
func (a *server) only(roles []string, no error, do func(*http.Request, store.Author) (any, error)) http.HandlerFunc {
	return a.read(func(r *http.Request) (any, error) {
		id := r.Context().Value(identityKey{}).(*auth.Identity)
		if !slices.ContainsFunc(id.Roles, func(x string) bool { return slices.Contains(roles, x) }) {
			return nil, no
		}
		via, _ := r.Context().Value(viaKey{}).(string)
		return do(r, store.Author{Subject: id.Subject, Name: id.Name, Via: via})
	})
}

// badRole says which role is missing.
type badRole string

func (e badRole) Error() string { return string(e) }

var errRole = badRole("your role can only read: ops, security or admin can change declarations, links, context and tickets")

type badRequest struct{ error }

func productInput(r *http.Request, p *store.Product) error {
	var in struct {
		Name, Part, Vendor, Product, Version, Location, Exposure, Owner, Notes string
		EndOfSupport                                                           bool
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&in); err != nil {
		return badRequest{errors.New("invalid body: " + err.Error())}
	}
	trim := strings.TrimSpace
	*p = store.Product{ID: p.ID, Name: trim(in.Name), Part: trim(in.Part), Vendor: strings.ToLower(trim(in.Vendor)),
		Product: strings.ToLower(trim(in.Product)), Version: trim(in.Version), Location: trim(in.Location),
		Exposure: trim(in.Exposure), Owner: trim(in.Owner), Notes: trim(in.Notes), EndOfSupport: in.EndOfSupport}
	if p.Part == "" {
		p.Part = "a"
	}
	if p.Exposure == "" {
		p.Exposure = ingest.UnknownExposure
	}
	switch {
	case p.Name == "" || len(p.Name) > 200:
		return badRequest{errors.New("a name is required, at most 200 characters")}
	case p.Version == "" || len(p.Version) > 100 || strings.ContainsAny(p.Version, " \t\n"):
		return badRequest{errors.New("a version is required, without spaces")}
	case p.Exposure != ingest.Exposed && p.Exposure != ingest.Internal && p.Exposure != ingest.UnknownExposure:
		return badRequest{errors.New("exposure: exposed, internal or unknown")}
	case len(p.Location) > 200 || len(p.Owner) > 200 || len(p.Notes) > 4000:
		return badRequest{errors.New("location, owner or notes too long")}
	}
	if err := p.Key().Validate(); err != nil {
		return badRequest{err}
	}
	return nil
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, store.ErrNotFound
	}
	return id, nil
}

func (a *server) changed() {
	if a.products != nil {
		a.products.Changed()
	}
}

func (a *server) productRoutes(mux *http.ServeMux) {
	s := a.store
	mux.HandleFunc("GET /api/v1/products", a.read(func(r *http.Request) (any, error) { return s.Products(r.Context()) }))
	mux.HandleFunc("GET /api/v1/products/{id}/events", a.read(func(r *http.Request) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		if _, err := s.Product(r.Context(), id); err != nil {
			return nil, err
		}
		return s.ProductEvents(r.Context(), id)
	}))
	mux.HandleFunc("POST /api/v1/products", a.write(func(r *http.Request, by store.Author) (any, error) {
		var p store.Product
		if err := productInput(r, &p); err != nil {
			return nil, err
		}
		p, err := s.SaveProduct(r.Context(), p, by)
		a.changed()
		return p, err
	}))
	mux.HandleFunc("PUT /api/v1/products/{id}", a.write(func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		p := store.Product{ID: id}
		if err := productInput(r, &p); err != nil {
			return nil, err
		}
		p, err = s.SaveProduct(r.Context(), p, by)
		a.changed()
		return p, err
	}))
	mux.HandleFunc("POST /api/v1/products/{id}/confirm", a.write(func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		if err := s.ConfirmProduct(r.Context(), id, by); err != nil {
			return nil, err
		}
		a.changed()
		return s.Product(r.Context(), id)
	}))
	mux.HandleFunc("DELETE /api/v1/products/{id}", a.write(func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		if err := s.DeleteProduct(r.Context(), id, by); err != nil {
			return nil, err
		}
		a.changed()
		return map[string]bool{"deleted": true}, nil
	}))
	mux.HandleFunc("GET /api/v1/cpe", a.write(func(r *http.Request, _ store.Author) (any, error) {
		if a.products == nil {
			return nil, badRequest{errors.New("product search is off")}
		}
		names, err := a.products.Search(r.Context(), r.URL.Query().Get("q"))
		if err != nil {
			return nil, badRequest{err}
		}
		return names, nil
	}))
}
