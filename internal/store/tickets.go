package store

import (
	"context"
	"errors"
	"fmt"
	"sort"
	"time"

	"github.com/jackc/pgx/v5"
)

// States of a ticket, from what the tracker says and what the scans prove.
const (
	TicketStillOpen = "still_open" // done in the tracker, yet a later scan sees the flaw
	TicketMissing   = "missing"    // no longer found in the tracker
	TicketToClose   = "to_close"   // every flaw is gone, the ticket is not done
	TicketPending   = "pending"    // the tracker did not confirm the creation
	TicketToVerify  = "to_verify"  // done in the tracker, no scan since
	TicketOpen      = "open"
	TicketDone      = "done" // done, and proven by the scans
)

var ticketOrder = map[string]int{TicketStillOpen: 0, TicketMissing: 1, TicketToClose: 2, TicketPending: 3, TicketToVerify: 4, TicketOpen: 5, TicketDone: 6}

// Ticket is a ticket of the tracker, with what became of its findings.
type Ticket struct {
	ID         int64      `json:"id" db:"id"`
	Ref        string     `json:"-" db:"ref"`
	Key        string     `json:"key" db:"key"`
	URL        string     `json:"url" db:"url"`
	Title      string     `json:"title" db:"title"`
	Status     string     `json:"status" db:"status"`
	Assignee   string     `json:"assignee" db:"assignee"`
	DoneAt     *time.Time `json:"doneAt" db:"done_at"`
	Missing    bool       `json:"-" db:"missing"`
	CheckedAt  *time.Time `json:"checkedAt" db:"checked_at"`
	Error      string     `json:"error" db:"error"`
	CreatedAt  time.Time  `json:"createdAt" db:"created_at"`
	CreatedBy  string     `json:"createdBy" db:"created_by"`
	Findings   int        `json:"findings" db:"findings"`
	Linked     int        `json:"linked" db:"linked"` // tied by hand, can be untied
	Open       int        `json:"open" db:"open"`
	SeenSince  bool       `json:"-" db:"seen_since"`
	Components []string   `json:"components" db:"components"`
	State      string     `json:"state" db:"-"`
}

func (t *Ticket) state() string {
	switch {
	case t.Key == "":
		return TicketPending
	case t.Missing:
		return TicketMissing
	case t.DoneAt == nil && t.Open == 0:
		return TicketToClose
	case t.DoneAt == nil:
		return TicketOpen
	case t.Open == 0:
		return TicketDone
	case t.SeenSince:
		return TicketStillOpen
	}
	return TicketToVerify
}

// TicketedError refuses a second ticket for the same finding.
type TicketedError struct{ Key string }

func (e TicketedError) Error() string {
	if e.Key == "" {
		return "a ticket is being created for some of these findings"
	}
	return "already in ticket " + e.Key
}

// OpenFindings returns those of these findings that are still open.
func (s *Store) OpenFindings(ctx context.Context, ids []int64) ([]Finding, error) {
	return s.findings(ctx, `f.id = ANY($1)`, ids)
}

// ReserveTicket records a ticket before it is asked for, so that neither a
// second click nor a lost answer makes two of them.
func (s *Store) ReserveTicket(ctx context.Context, ref, title string, findings []int64, by Author) (int64, error) {
	var id int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT id FROM findings WHERE id = ANY($1) ORDER BY id FOR UPDATE`, findings); err != nil {
			return err
		}
		if err := free(ctx, tx, findings); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO tickets (ref, title, created_subject, created_by) VALUES ($1, $2, $3, $4) RETURNING id`,
			ref, title, by.Subject, by.label()).Scan(&id); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO ticket_findings (ticket_id, finding_id) SELECT $1, unnest($2::bigint[])`, id, findings)
		return err
	})
	return id, err
}

// free refuses findings that are in a ticket not done yet.
func free(ctx context.Context, tx pgx.Tx, findings []int64) error {
	var key string
	err := tx.QueryRow(ctx, `SELECT t.key FROM tickets t JOIN ticket_findings tf ON tf.ticket_id = t.id
		WHERE tf.finding_id = ANY($1) AND t.done_at IS NULL AND NOT t.missing ORDER BY t.id LIMIT 1`, findings).Scan(&key)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil
	}
	if err != nil {
		return err
	}
	return TicketedError{key}
}

// LinkTicket ties findings to a ticket that exists in the tracker: t holds
// what was just read there. The findings join the ticket if we know it.
func (s *Store) LinkTicket(ctx context.Context, t Ticket, findings []int64, by Author) (int64, error) {
	var id int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `SELECT id FROM findings WHERE id = ANY($1) ORDER BY id FOR UPDATE`, findings); err != nil {
			return err
		}
		// Two links to the same new ticket at once must make one row.
		if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(hashtextextended('ticket ' || $1, 0))`, t.Key); err != nil {
			return err
		}
		if err := free(ctx, tx, findings); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT id FROM tickets WHERE key = $1 ORDER BY id LIMIT 1`, t.Key).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			err = tx.QueryRow(ctx, `INSERT INTO tickets (ref, key, url, title, created_subject, created_by) VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
				t.Ref, t.Key, t.URL, t.Title, by.Subject, by.label()).Scan(&id)
		}
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `UPDATE tickets SET status = $2, assignee = $3, done_at = NULL, missing = false, checked_at = now(), error = '' WHERE id = $1`, id, t.Status, t.Assignee); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO ticket_findings (ticket_id, finding_id, linked) SELECT $1, unnest($2::bigint[]), true ON CONFLICT DO NOTHING`, id, findings)
		return err
	})
	return id, err
}

// UnlinkTicket unties the findings tied by hand to a ticket, and forgets the
// ticket if nothing is left. Nothing changes in the tracker.
func (s *Store) UnlinkTicket(ctx context.Context, id int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `DELETE FROM ticket_findings WHERE ticket_id = $1 AND linked`, id)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		_, err = tx.Exec(ctx, `DELETE FROM tickets t WHERE id = $1 AND NOT EXISTS (SELECT 1 FROM ticket_findings WHERE ticket_id = t.id)`, id)
		return err
	})
}

// ConfirmTicket records the ticket the tracker created.
func (s *Store) ConfirmTicket(ctx context.Context, id int64, key, url string) error {
	_, err := s.pool.Exec(ctx, `UPDATE tickets SET key = $2, url = $3, error = '' WHERE id = $1`, id, key, url)
	return err
}

// DropTicket forgets a ticket the tracker never created.
func (s *Store) DropTicket(ctx context.Context, id int64) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM tickets WHERE id = $1 AND key = ''`, id)
	return err
}

// TicketError records why the state of a ticket could not be read.
func (s *Store) TicketError(ctx context.Context, id int64, cause error) error {
	_, err := s.pool.Exec(ctx, `UPDATE tickets SET error = $2 WHERE id = $1`, id, cause.Error())
	return err
}

// UpdateTicket records the state read in the tracker.
func (s *Store) UpdateTicket(ctx context.Context, t Ticket) error {
	_, err := s.pool.Exec(ctx, `UPDATE tickets SET key = $2, url = $3, status = $4, assignee = $5, done_at = $6, missing = $7, checked_at = now(), error = '' WHERE id = $1`,
		t.ID, t.Key, t.URL, t.Status, t.Assignee, t.DoneAt, t.Missing)
	return err
}

// Tickets lists every ticket, those that need a person first.
func (s *Store) Tickets(ctx context.Context) ([]Ticket, error) {
	return s.tickets(ctx, `true`)
}

// Ticket returns one ticket.
func (s *Store) Ticket(ctx context.Context, id int64) (Ticket, error) {
	list, err := s.tickets(ctx, fmt.Sprintf(`t.id = %d`, id))
	if err != nil {
		return Ticket{}, err
	}
	if len(list) == 0 {
		return Ticket{}, ErrNotFound
	}
	return list[0], nil
}

// TicketsToRead lists the tickets whose state may still change: a done one
// can be opened again for a month, and one that went missing can come back
// with the rights of our account.
func (s *Store) TicketsToRead(ctx context.Context) ([]Ticket, error) {
	return s.tickets(ctx, `(NOT t.missing OR t.created_at > now() - interval '90 days') AND (t.key <> '' OR t.created_at < now() - interval '2 minutes') AND (t.done_at IS NULL OR t.done_at > now() - interval '30 days')`)
}

func (s *Store) tickets(ctx context.Context, where string) ([]Ticket, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT t.id, t.ref, t.key, t.url, t.title, t.status, t.assignee, t.done_at, t.missing, t.checked_at, t.error, t.created_at, t.created_by,
			count(f.id)::int AS findings, (count(f.id) FILTER (WHERE tf.linked))::int AS linked, (count(f.id) FILTER (WHERE f.closed_at IS NULL))::int AS open,
			coalesce(bool_or(f.closed_at IS NULL AND f.last_seen > t.done_at), false) AS seen_since,
			coalesce(array_agg(DISTINCT c.name) FILTER (WHERE c.id IS NOT NULL), '{}') AS components
		FROM tickets t LEFT JOIN ticket_findings tf ON tf.ticket_id = t.id
		LEFT JOIN findings f ON f.id = tf.finding_id LEFT JOIN targets g ON g.id = f.target_id LEFT JOIN components c ON c.id = g.component_id
		WHERE `+where+` GROUP BY t.id ORDER BY t.id DESC`)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByName[Ticket])
	for i := range list {
		list[i].State = list[i].state()
	}
	sort.SliceStable(list, func(i, j int) bool { return ticketOrder[list[i].State] < ticketOrder[list[j].State] })
	return list, err
}
