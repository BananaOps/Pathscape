package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// KEV is one entry of the catalogue of Known Exploited Vulnerabilities.
type KEV struct {
	CVE        string
	DateAdded  time.Time
	DueDate    *time.Time
	Ransomware bool
	Vendor     string
	Product    string
	Name       string
}

// EPSS is the probability that a vulnerability is exploited in 30 days.
type EPSS struct {
	CVE        string
	Score      float32
	Percentile float32
}

// ErrShrunk: a feed lost more than half of its entries at once, which is far
// more likely a broken download than a real change.
var ErrShrunk = errors.New("the feed has less than half the entries of the last one")

// replace swaps the whole content of a feed table in one transaction.
func (s *Store) replace(ctx context.Context, feed, table string, version string, cols []string, rows [][]any) error {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var before int
		if err := tx.QueryRow(ctx, `SELECT coalesce((SELECT entries FROM feeds WHERE name = $1 AND last_success IS NOT NULL), 0)`, feed).Scan(&before); err != nil {
			return err
		}
		if len(rows) == 0 || len(rows) < before/2 {
			return fmt.Errorf("%w: %d entries, %d before", ErrShrunk, len(rows), before)
		}
		if _, err := tx.Exec(ctx, `DELETE FROM `+table); err != nil {
			return err
		}
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{table}, cols, pgx.CopyFromRows(rows)); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO feeds (name, last_attempt, last_success, version, entries, error) VALUES ($1, now(), now(), $2, $3, '')
			ON CONFLICT (name) DO UPDATE SET last_attempt = now(), last_success = now(), version = $2, entries = $3, error = ''`, feed, version, len(rows))
		return err
	})
	if err != nil {
		s.FeedFailed(ctx, feed, err)
	}
	return err
}

func (s *Store) ReplaceKEV(ctx context.Context, version string, list []KEV) error {
	rows := make([][]any, len(list))
	for i, k := range list {
		rows[i] = []any{k.CVE, k.DateAdded, k.DueDate, k.Ransomware, k.Vendor, k.Product, k.Name}
	}
	return s.replace(ctx, "kev", "kev", version, []string{"cve_id", "date_added", "due_date", "ransomware", "vendor", "product", "name"}, rows)
}

func (s *Store) ReplaceEPSS(ctx context.Context, version string, list []EPSS) error {
	rows := make([][]any, len(list))
	for i, e := range list {
		rows[i] = []any{e.CVE, e.Score, e.Percentile}
	}
	return s.replace(ctx, "epss", "epss", version, []string{"cve_id", "score", "percentile"}, rows)
}

// EOLRelease is a release cycle of a product, from endoflife.date.
type EOLRelease struct {
	Product string
	CPE     []string
	Release string
	EOLFrom *time.Time
	IsEOL   bool
	LTS     bool
	Latest  string
}

func (s *Store) ReplaceEOL(ctx context.Context, version string, list []EOLRelease) error {
	rows := make([][]any, len(list))
	for i, e := range list {
		rows[i] = []any{e.Product, e.CPE, e.Release, e.EOLFrom, e.IsEOL, e.LTS, e.Latest}
	}
	return s.replace(ctx, "endoflife", "eol_releases", version, []string{"product", "cpe", "release", "eol_from", "is_eol", "lts", "latest"}, rows)
}

// FeedFailed records a failed download. The data of the last success stays.
func (s *Store) FeedFailed(ctx context.Context, feed string, cause error) {
	_, _ = s.pool.Exec(ctx, `INSERT INTO feeds (name, last_attempt, error) VALUES ($1, now(), $2)
		ON CONFLICT (name) DO UPDATE SET last_attempt = now(), error = $2`, feed, cause.Error())
}

// Feed is the health of a public feed.
type Feed struct {
	Name        string     `json:"name" db:"name"`
	LastAttempt time.Time  `json:"lastAttempt" db:"last_attempt"`
	LastSuccess *time.Time `json:"lastSuccess" db:"last_success"`
	Version     string     `json:"version" db:"version"`
	Entries     int        `json:"entries" db:"entries"`
	Error       string     `json:"error" db:"error"`
}

func (s *Store) Feeds(ctx context.Context) ([]Feed, error) {
	rows, err := s.pool.Query(ctx, `SELECT name, last_attempt, last_success, version, entries, error FROM feeds ORDER BY name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Feed])
}

// WithFeedLock runs f only if no other replica is refreshing the feeds.
func (s *Store) WithFeedLock(ctx context.Context, f func() error) (bool, error) {
	return s.withLock(ctx, feedLock, f)
}

// WithTicketLock does the same for reading the tickets back.
func (s *Store) WithTicketLock(ctx context.Context, f func() error) (bool, error) {
	return s.withLock(ctx, ticketLock, f)
}

func (s *Store) withLock(ctx context.Context, id int, f func() error) (bool, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock($1)`, id).Scan(&ok); err != nil || !ok {
		return false, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock($1)`, id) //nolint:errcheck
	return true, f()
}

// ClaimDigest claims a weekly slot: false if another server, or an earlier
// run, has it. A claim whose send failed can be claimed again.
func (s *Store) ClaimDigest(ctx context.Context, slot time.Time) (bool, error) {
	tag, err := s.pool.Exec(ctx, `INSERT INTO digests (slot) VALUES ($1)
		ON CONFLICT (slot) DO UPDATE SET claimed_at = now(), error = ''
		WHERE digests.sent_at IS NULL AND digests.error <> ''`, slot)
	return tag.RowsAffected() == 1, err
}

// DigestDone records the result of a send.
func (s *Store) DigestDone(ctx context.Context, slot time.Time, cause error) error {
	if cause != nil {
		_, err := s.pool.Exec(ctx, `UPDATE digests SET error = $2 WHERE slot = $1`, slot, cause.Error())
		return err
	}
	_, err := s.pool.Exec(ctx, `UPDATE digests SET sent_at = now(), error = '' WHERE slot = $1`, slot)
	return err
}

// FindingsSince lists the open findings opened since a time.
func (s *Store) FindingsSince(ctx context.Context, since time.Time) ([]Finding, error) {
	return s.findings(ctx, "f.opened_at >= $1", since)
}
