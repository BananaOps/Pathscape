package jira

import (
	"context"
	"errors"
	"log/slog"

	"github.com/bananaops/patchscape/internal/store"
)

// Sync reads the state of the tickets that may have changed, and settles
// the creations Jira never confirmed.
func Sync(ctx context.Context, s *store.Store, j *Client, log *slog.Logger) error {
	list, err := s.TicketsToRead(ctx)
	if err != nil {
		return err
	}
	for _, t := range list {
		if t.Key == "" {
			key, err := j.Find(ctx, t.Ref)
			switch {
			case err != nil:
				return errors.Join(err, s.TicketError(ctx, t.ID, err))
			case key == "":
				log.Warn("ticket never created, forgotten", "title", t.Title)
				if err := s.DropTicket(ctx, t.ID); err != nil {
					return err
				}
				continue
			}
			t.Key = key
		}
		st, err := j.Read(ctx, t.Key)
		switch {
		case errors.Is(err, ErrGone):
			t.Missing = true
		case err != nil:
			// Likely the same for the next ones: try again at the next run.
			return errors.Join(err, s.TicketError(ctx, t.ID, err))
		default:
			// Without a date of its own, being done keeps the first one we saw.
			if st.DoneAt != nil && t.DoneAt != nil && st.DoneAt.After(*t.DoneAt) && t.Status == st.Status {
				st.DoneAt = t.DoneAt
			}
			t.Key, t.Status, t.Assignee, t.DoneAt, t.Missing = st.Key, st.Status, st.Assignee, st.DoneAt, false
		}
		t.URL = j.Browse(t.Key)
		if err := s.UpdateTicket(ctx, t); err != nil {
			return err
		}
	}
	return nil
}
