package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Context is what people know about a component.
type Context struct {
	ComponentID int64     `json:"componentId" db:"component_id"`
	Critical    bool      `json:"critical" db:"critical"`
	Owner       string    `json:"owner" db:"owner"`
	UpdatedAt   time.Time `json:"updatedAt" db:"updated_at"`
	UpdatedBy   string    `json:"updatedBy" db:"updated_by"`
}

// ContextChange says what to change; nil leaves a value as it is.
type ContextChange struct {
	Critical *bool   `json:"critical"`
	Owner    *string `json:"owner"`
}

// ContextEvent is a change of context, with who made it and how.
type ContextEvent struct {
	At   time.Time       `json:"at" db:"at"`
	Name string          `json:"name" db:"name"`
	Via  string          `json:"via" db:"via"`
	Data json.RawMessage `json:"data" db:"data"`
}

// SetContext changes the context of a component and records the change.
func (s *Store) SetContext(ctx context.Context, id int64, ch ContextChange, by Author) (Context, error) {
	var out Context
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var ok bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM components WHERE id = $1)`, id).Scan(&ok); err != nil {
			return err
		}
		if !ok {
			return ErrNotFound
		}
		var before Context
		err := tx.QueryRow(ctx, `SELECT critical, owner FROM component_context WHERE component_id = $1 FOR UPDATE`, id).Scan(&before.Critical, &before.Owner)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		after := before
		if ch.Critical != nil {
			after.Critical = *ch.Critical
		}
		if ch.Owner != nil {
			after.Owner = *ch.Owner
		}
		rows, err := tx.Query(ctx, `INSERT INTO component_context (component_id, critical, owner, updated_at, updated_by) VALUES ($1, $2, $3, now(), $4)
			ON CONFLICT (component_id) DO UPDATE SET critical = $2, owner = $3, updated_at = now(), updated_by = $4
			RETURNING component_id, critical, owner, updated_at, updated_by`, id, after.Critical, after.Owner, by.label())
		if err != nil {
			return err
		}
		if out, err = pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Context]); err != nil {
			return err
		}
		if before.Critical == after.Critical && before.Owner == after.Owner {
			return nil // nothing changed: no event
		}
		data, _ := json.Marshal(map[string]any{
			"before": map[string]any{"critical": before.Critical, "owner": before.Owner},
			"after":  map[string]any{"critical": after.Critical, "owner": after.Owner},
		})
		_, err = tx.Exec(ctx, `INSERT INTO context_events (component_id, subject, name, via, data) VALUES ($1, $2, $3, $4, $5)`, id, by.Subject, by.Name, by.Via, data)
		return err
	})
	return out, err
}

// ContextEvents lists the changes of context of a component, newest first.
func (s *Store) ContextEvents(ctx context.Context, id int64) ([]ContextEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, name, via, data FROM context_events WHERE component_id = $1 ORDER BY at DESC, id DESC LIMIT 100`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[ContextEvent])
}
