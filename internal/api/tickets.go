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
	Key      string  `json:"key"` // to link: the key or the address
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
	mux.HandleFunc("POST /api/v1/tickets/link", a.write(a.linkTicket))
	mux.HandleFunc("POST /api/v1/tickets/{id}/unlink", a.write(func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		if err := a.store.UnlinkTicket(r.Context(), id); err != nil {
			return nil, err
		}
		a.log.Info("ticket unlinked", "id", id, "by", by.Subject)
		return map[string]bool{"unlinked": true}, nil
	}))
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
	if slices.ContainsFunc(list, func(f store.Finding) bool { return f.Product != "" }) {
		fixes, err := a.productFixes(ctx)
		if err != nil {
			return jira.Draft{}, nil, err
		}
		for i := range list {
			for _, x := range fixes[list[i].ComponentID] {
				if x.Product == list[i].Product {
					list[i].Upgrade = x.Upgrade
				}
			}
		}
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

func newRef() string {
	b := make([]byte, 8)
	_, _ = rand.Read(b)
	return "patchscape-" + hex.EncodeToString(b)
}

// linkTicket ties findings to a ticket people made themselves, in any
// project our account sees. Nothing is written in Jira.
func (a *server) linkTicket(r *http.Request, by store.Author) (any, error) {
	in, err := a.ticketInput(r)
	if err != nil {
		return nil, err
	}
	key, ok := jira.ParseKey(in.Key)
	if !ok {
		return nil, badRequest{errors.New("give the key of the ticket, such as OPS-123, or its address")}
	}
	open, err := a.store.OpenFindings(r.Context(), in.Findings)
	if err != nil {
		return nil, err
	}
	if len(open) == 0 {
		return nil, badRequest{errors.New("these findings are closed already")}
	}
	ids := make([]int64, len(open))
	for i, f := range open {
		ids[i] = f.ID
	}
	st, err := a.jira.Read(r.Context(), key)
	var no *jira.RefusedError
	switch {
	case errors.Is(err, jira.ErrGone):
		return nil, badRequest{errors.New(key + " does not exist, or the account of Patchscape cannot see it")}
	case errors.As(err, &no):
		return nil, badRequest{no}
	case err != nil:
		a.log.Error("read ticket", "key", key, "error", err)
		return nil, badRequest{errors.New("Jira did not answer, try again")}
	case st.DoneAt != nil:
		return nil, badRequest{errors.New(st.Key + " is done already")}
	}
	id, err := a.store.LinkTicket(r.Context(), store.Ticket{Ref: newRef(), Key: st.Key, URL: a.jira.Browse(st.Key), Title: jira.Title(st.Title), Status: st.Status, Assignee: st.Assignee}, ids, by)
	var taken store.TicketedError
	if errors.As(err, &taken) {
		return nil, badRequest{taken}
	}
	if err != nil {
		return nil, err
	}
	a.log.Info("ticket linked", "key", st.Key, "findings", len(ids), "by", by.Subject)
	return a.store.Ticket(r.Context(), id)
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
	ref := newRef()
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
