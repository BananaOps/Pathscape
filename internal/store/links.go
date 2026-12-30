package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

// LinkKinds are the kinds of link a person may draw.
var LinkKinds = []string{"http", "data", "queue", "admin", "other"}

// ErrLinked is returned for a link that already exists.
var ErrLinked = errors.New("these components are already linked")

// Link says that one component calls another.
type Link struct {
	ID        int64     `json:"id" db:"id"`
	From      int64     `json:"from" db:"from_id"`
	To        int64     `json:"to" db:"to_id"`
	Kind      string    `json:"kind" db:"kind"`
	Note      string    `json:"note" db:"note"`
	CreatedAt time.Time `json:"createdAt" db:"created_at"`
	CreatedBy string    `json:"createdBy" db:"created_by"`
	// The last time a person said the link still holds.
	ConfirmedAt time.Time `json:"confirmedAt" db:"confirmed_at"`
	ConfirmedBy string    `json:"confirmedBy" db:"confirmed_by"`
}

// LinkEvent is one change of a link.
type LinkEvent struct {
	At     time.Time       `json:"at" db:"at"`
	LinkID int64           `json:"linkId" db:"link_id"`
	Name   string          `json:"name" db:"name"`
	Action string          `json:"action" db:"action"`
	Via    string          `json:"via" db:"via"`
	Data   json.RawMessage `json:"data" db:"data"`
}

const linksSQL = `SELECT id, from_id, to_id, kind, note, created_at, created_by, confirmed_at, confirmed_by FROM links`

// Links lists the links.
func (s *Store) Links(ctx context.Context) ([]Link, error) {
	rows, err := s.pool.Query(ctx, linksSQL+` ORDER BY id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Link])
}

func linkEvent(ctx context.Context, tx pgx.Tx, l Link, by Author, action string) error {
	var names struct{ From, To string }
	if err := tx.QueryRow(ctx, `SELECT (SELECT s.name || '/' || c.key FROM components c JOIN sources s ON s.id = c.source_id WHERE c.id = $1),
		(SELECT s.name || '/' || c.key FROM components c JOIN sources s ON s.id = c.source_id WHERE c.id = $2)`, l.From, l.To).Scan(&names.From, &names.To); err != nil {
		return err
	}
	b, err := json.Marshal(map[string]any{"link": l, "from": names.From, "to": names.To})
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO link_events (link_id, subject, name, action, data, via) VALUES ($1, $2, $3, $4, $5, $6)`, l.ID, by.Subject, by.Name, action, b, by.Via)
	return err
}

// AddLink draws a link between two components that exist.
func (s *Store) AddLink(ctx context.Context, l Link, by Author) (Link, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM components WHERE id IN ($1, $2)`, l.From, l.To).Scan(&n); err != nil {
			return err
		}
		if n != 2 {
			return ErrNotFound
		}
		rows, err := tx.Query(ctx, `INSERT INTO links (from_id, to_id, kind, note, created_by, confirmed_by) VALUES ($1, $2, $3, $4, $5, $5)
			RETURNING id, from_id, to_id, kind, note, created_at, created_by, confirmed_at, confirmed_by`, l.From, l.To, l.Kind, l.Note, by.label())
		if err != nil {
			return err
		}
		l, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Link])
		var pe *pgconn.PgError
		if errors.As(err, &pe) && pe.Code == "23505" {
			return ErrLinked
		}
		if err != nil {
			return err
		}
		return linkEvent(ctx, tx, l, by, "created")
	})
	return l, err
}

// ConfirmLink records that a link still holds.
func (s *Store) ConfirmLink(ctx context.Context, id int64, by Author) (Link, error) {
	var l Link
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `UPDATE links SET confirmed_at = now(), confirmed_by = $2 WHERE id = $1
			RETURNING id, from_id, to_id, kind, note, created_at, created_by, confirmed_at, confirmed_by`, id, by.label())
		if err != nil {
			return err
		}
		l, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Link])
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		return linkEvent(ctx, tx, l, by, "confirmed")
	})
	return l, err
}

// DeleteLink removes a link; its history stays.
func (s *Store) DeleteLink(ctx context.Context, id int64, by Author) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, linksSQL+` WHERE id = $1`, id)
		if err != nil {
			return err
		}
		l, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Link])
		if errors.Is(err, pgx.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := linkEvent(ctx, tx, l, by, "deleted"); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `DELETE FROM links WHERE id = $1`, id)
		return err
	})
}

// LinkEvents returns the last changes of links, most recent first.
func (s *Store) LinkEvents(ctx context.Context, limit int) ([]LinkEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, link_id, CASE WHEN name = '' THEN subject ELSE name END AS name, action, via, data
		FROM link_events ORDER BY at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[LinkEvent])
}
