package api

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"

	"github.com/bananaops/patchscape/internal/store"
)

// viaKey marks a request that comes from an assistant through /mcp. Only
// the server sets it: a client cannot.
type viaKey struct{}

func (a *server) contextRoutes(mux *http.ServeMux) {
	s := a.store
	mux.HandleFunc("PUT /api/v1/components/{id}/context", a.write(func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		var in store.ContextChange
		if err := json.NewDecoder(io.LimitReader(r.Body, 16<<10)).Decode(&in); err != nil {
			return nil, badRequest{errors.New("invalid body: " + err.Error())}
		}
		if in.Owner != nil {
			o := strings.TrimSpace(*in.Owner)
			if len(o) > 200 {
				return nil, badRequest{errors.New("owner too long")}
			}
			in.Owner = &o
		}
		if in.Critical == nil && in.Owner == nil {
			return nil, badRequest{errors.New("nothing to change: give critical or owner")}
		}
		return s.SetContext(r.Context(), id, in, by)
	}))
	mux.HandleFunc("GET /api/v1/components/{id}/context/events", a.read(func(r *http.Request) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		return s.ContextEvents(r.Context(), id)
	}))
}
