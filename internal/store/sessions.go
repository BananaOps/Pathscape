package store

import (
	"context"
	"crypto/sha256"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// Session is a person signed in to the web interface.
type Session struct {
	Subject   string    `db:"subject"`
	Name      string    `db:"name"`
	Email     string    `db:"email"`
	Roles     []string  `db:"roles"`
	ExpiresAt time.Time `db:"expires_at"`
}

func sessionHash(token string) []byte {
	h := sha256.Sum256([]byte(token))
	return h[:]
}

// CreateSession stores a session under the hash of its token, and drops
// expired ones.
func (s *Store) CreateSession(ctx context.Context, token string, v Session) error {
	if _, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE expires_at < now()`); err != nil {
		return err
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO sessions (token_hash, subject, name, email, roles, expires_at) VALUES ($1, $2, $3, $4, $5, $6)`,
		sessionHash(token), v.Subject, v.Name, v.Email, v.Roles, v.ExpiresAt)
	return err
}

// Session returns a session that has not expired, or ErrNotFound.
func (s *Store) Session(ctx context.Context, token string) (Session, error) {
	rows, err := s.pool.Query(ctx, `SELECT subject, name, email, roles, expires_at FROM sessions WHERE token_hash = $1 AND expires_at > now()`, sessionHash(token))
	if err != nil {
		return Session{}, err
	}
	v, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Session])
	if errors.Is(err, pgx.ErrNoRows) {
		return Session{}, ErrNotFound
	}
	return v, err
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.pool.Exec(ctx, `DELETE FROM sessions WHERE token_hash = $1`, sessionHash(token))
	return err
}
