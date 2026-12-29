package api

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/jira"
	"github.com/bananaops/patchscape/internal/store"
)

// maxTicketFindings bounds a ticket: past it, nobody can act on it.
const maxTicketFindings = 5000

type ticketInput struct {
	Findings []int64 `json:"findings"`
	Title    string  `json:"title"`
	Note     string  `json:"note"`
}

func (a *server) ticketRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/tickets", a.read(func(r *http.Request) (any, error) {
		list, err := a.store.Tickets(r.Context())
		if err != nil {
			return nil, err
		}
		out := map[string]any{"enabled": a.jira != nil, "project": "", "tickets": list}
		if a.jira != nil {
			out["project"] = a.jira.Project()
		}
		return out, nil
	}))
	mux.HandleFunc("POST /api/v1/tickets/preview", a.write(func(r *http.Request, _ store.Author) (any, error) {
		in, err := a.ticketInput(r)
		if err != nil {
			return nil, err
		}
		d, _, err := a.draft(r.Context(), in)
		return d, err
	}))
	mux.HandleFunc("POST /api/v1/tickets", a.write(a.createTicket))
}

func (a *server) ticketInput(r *http.Request) (ticketInput, error) {
	var in ticketInput
	if a.jira == nil {
		return in, badRequest{errors.New("Jira is not configured")}
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil {
		return in, badRequest{errors.New("invalid body: " + err.Error())}
	}
	slices.Sort(in.Findings)
	in.Findings = slices.Compact(in.Findings)
	switch {
	case len(in.Findings) == 0:
		return in, badRequest{errors.New("a ticket needs at least one finding")}
	case len(in.Findings) > maxTicketFindings:
		return in, badRequest{errors.New("too many findings for one ticket")}
	case len(in.Note) > 4000:
		return in, badRequest{errors.New("note too long")}
	}
	return in, nil
}

// draft writes the ticket from the findings as they are now: the client only
// says which ones, so the text cannot say anything else.
func (a *server) draft(ctx context.Context, in ticketInput) (jira.Draft, []int64, error) {
	list, err := a.store.OpenFindings(ctx, in.Findings)
	if err != nil {
		return jira.Draft{}, nil, err
	}
	if len(list) == 0 {
		return jira.Draft{}, nil, badRequest{errors.New("these findings are closed already")}
	}
	d := a.jira.Draft(a.decideFindings(list), a.auth.PublicURL(), in.Note)
	if t := jira.Title(in.Title); t != "" {
		d.Title = t
	}
	ids := make([]int64, len(list))
	for i, f := range list {
		ids[i] = f.ID
	}
	return d, ids, nil
}

func (a *server) createTicket(r *http.Request, by store.Author) (any, error) {
	in, err := a.ticketInput(r)
	if err != nil {
		return nil, err
	}
	// Once Jira is asked, the answer is recorded even if the person left.
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 60*time.Second)
	defer cancel()
	d, ids, err := a.draft(ctx, in)
	if err != nil {
		return nil, err
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	ref := "patchscape-" + hex.EncodeToString(b)
	id, err := a.store.ReserveTicket(ctx, ref, d.Title, ids, by)
	var taken store.TicketedError
	if errors.As(err, &taken) {
		return nil, badRequest{taken}
	}
	if err != nil {
		return nil, err
	}
	key, err := a.jira.Create(ctx, d, ref)
	var no *jira.RefusedError
	switch {
	case errors.As(err, &no):
		a.log.Warn("ticket refused", "status", no.Status, "error", no.Message)
		if err := a.store.DropTicket(ctx, id); err != nil {
			return nil, err
		}
		return nil, badRequest{no}
	case err != nil:
		// Created or not? The next reading finds out, by its label.
		a.log.Error("ticket not confirmed", "error", err)
		if err := a.store.TicketError(ctx, id, errors.New("Jira did not answer")); err != nil {
			return nil, err
		}
	default:
		if err := a.store.ConfirmTicket(ctx, id, key, a.jira.Browse(key)); err != nil {
			return nil, err
		}
		a.log.Info("ticket", "key", key, "findings", len(ids), "by", strings.TrimSpace(by.Subject))
	}
	return a.store.Ticket(ctx, id)
}
