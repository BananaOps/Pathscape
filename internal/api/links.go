package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/bananaops/patchscape/internal/store"
)

func (a *server) linkRoutes(mux *http.ServeMux) {
	s := a.store
	mux.HandleFunc("GET /api/v1/links", a.read(func(r *http.Request) (any, error) { return s.Links(r.Context()) }))
	mux.HandleFunc("GET /api/v1/links/events", a.read(func(r *http.Request) (any, error) { return s.LinkEvents(r.Context(), 200) }))
	mux.HandleFunc("POST /api/v1/links", a.write(func(r *http.Request, by store.Author) (any, error) {
		var in struct {
			From, To   int64
			Kind, Note string
		}
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
			return nil, badRequest{errors.New("invalid body: " + err.Error())}
		}
		in.Kind, in.Note = strings.TrimSpace(in.Kind), strings.TrimSpace(in.Note)
		switch {
		case in.From == 0 || in.To == 0 || in.From == in.To:
			return nil, badRequest{errors.New("a link joins two different components")}
		case !slices.Contains(store.LinkKinds, in.Kind):
			return nil, badRequest{errors.New("kind: one of " + strings.Join(store.LinkKinds, ", "))}
		case len(in.Note) > 1000:
			return nil, badRequest{errors.New("note too long")}
		}
		l, err := s.AddLink(r.Context(), store.Link{From: in.From, To: in.To, Kind: in.Kind, Note: in.Note}, by)
		if errors.Is(err, store.ErrLinked) {
			return nil, badRequest{err}
		}
		return l, err
	}))
	mux.HandleFunc("POST /api/v1/links/{id}/confirm", a.write(func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		return s.ConfirmLink(r.Context(), id, by)
	}))
	mux.HandleFunc("DELETE /api/v1/links/{id}", a.write(func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		return map[string]bool{"deleted": true}, s.DeleteLink(r.Context(), id, by)
	}))
}
