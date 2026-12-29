package store

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// States of an acceptance.
const (
	AcceptanceActive  = "active"
	AcceptanceExpired = "expired"
	AcceptanceRevoked = "revoked"
)

// Acceptance is a risk a person accepted, for a time and with a reason.
type Acceptance struct {
	ID        int64      `json:"id" db:"id"`
	Reason    string     `json:"reason" db:"reason"`
	Until     time.Time  `json:"until" db:"until"`
	CreatedAt time.Time  `json:"createdAt" db:"created_at"`
	CreatedBy string     `json:"createdBy" db:"created_by"`
	RevokedAt *time.Time `json:"revokedAt" db:"revoked_at"`
	RevokedBy string     `json:"revokedBy" db:"revoked_by"`
	State     string     `json:"state" db:"state"`
	Findings  int        `json:"findings" db:"findings"`
	Open      int        `json:"open" db:"open"`
	// Exploited counts the open flaws that became exploited since: the
	// acceptance no longer holds for them.
	Exploited       int      `json:"exploited" db:"exploited"`
	Components      []string `json:"components" db:"components"`
	Vulnerabilities []string `json:"vulnerabilities" db:"vulnerabilities"`
}

// ErrAccepted refuses to accept the same finding twice.
var ErrAccepted = errors.New("some of these findings are accepted already")

// Accept records that a person accepts the risk of these open findings.
func (s *Store) Accept(ctx context.Context, findings []int64, reason string, until time.Time, by Author) (int64, error) {
	var id int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The lock keeps two people from accepting the same finding at once.
		if _, err := tx.Exec(ctx, `SELECT id FROM findings WHERE id = ANY($1) ORDER BY id FOR UPDATE`, findings); err != nil {
			return err
		}
		var taken bool
		if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM accepted_findings WHERE finding_id = ANY($1))`, findings).Scan(&taken); err != nil {
			return err
		}
		if taken {
			return ErrAccepted
		}
		if err := tx.QueryRow(ctx, `INSERT INTO acceptances (reason, until, created_subject, created_by) VALUES ($1, $2, $3, $4) RETURNING id`,
			reason, until, by.Subject, by.label()).Scan(&id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `INSERT INTO acceptance_findings (acceptance_id, finding_id, kev)
			SELECT $1, f.id, k.cve_id IS NOT NULL FROM findings f LEFT JOIN kev k ON k.cve_id = f.vulnerability_id
			WHERE f.id = ANY($2) AND f.closed_at IS NULL`, id, findings)
		if err == nil && tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return err
	})
	return id, err
}

// Revoke ends an acceptance before its date.
func (s *Store) Revoke(ctx context.Context, id int64, by Author) error {
	tag, err := s.pool.Exec(ctx, `UPDATE acceptances SET revoked_at = now(), revoked_subject = $2, revoked_by = $3 WHERE id = $1 AND revoked_at IS NULL`, id, by.Subject, by.label())
	if err == nil && tag.RowsAffected() == 0 {
		return ErrNotFound
	}
	return err
}

// Acceptances lists every acceptance, those in force first: the ended ones
// are the trace for the audit.
func (s *Store) Acceptances(ctx context.Context) ([]Acceptance, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT a.id, a.reason, a.until, a.created_at, a.created_by, a.revoked_at, a.revoked_by,
			CASE WHEN a.revoked_at IS NOT NULL THEN 'revoked' WHEN a.until <= now() THEN 'expired' ELSE 'active' END AS state,
			count(f.id)::int AS findings, (count(f.id) FILTER (WHERE f.closed_at IS NULL))::int AS open,
			(count(f.id) FILTER (WHERE f.closed_at IS NULL AND NOT af.kev AND k.cve_id IS NOT NULL))::int AS exploited,
			coalesce(array_agg(DISTINCT c.name) FILTER (WHERE c.id IS NOT NULL), '{}') AS components,
			coalesce(array_agg(DISTINCT f.vulnerability_id) FILTER (WHERE f.id IS NOT NULL), '{}') AS vulnerabilities
		FROM acceptances a LEFT JOIN acceptance_findings af ON af.acceptance_id = a.id
		LEFT JOIN findings f ON f.id = af.finding_id LEFT JOIN targets t ON t.id = f.target_id LEFT JOIN components c ON c.id = t.component_id
		LEFT JOIN kev k ON k.cve_id = f.vulnerability_id
		GROUP BY a.id ORDER BY (a.revoked_at IS NULL AND a.until > now()) DESC, a.until, a.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Acceptance])
}

// Recent is a flaw of a component whose risk became known lately.
type Recent struct {
	Vulnerability string     `db:"vulnerability"`
	Title         string     `db:"title"`
	ComponentID   int64      `db:"component_id"`
	Component     string     `db:"component"`
	Location      string     `db:"location"`
	Source        string     `db:"source"`
	Exposure      string     `db:"exposure"`
	Reached       bool       `db:"reached"`
	Critical      bool       `db:"critical"`
	KEV           bool       `db:"kev"`
	KEVAdded      *time.Time `db:"kev_added"`
	EPSS          *float64   `db:"epss"`
	Fixable       bool       `db:"fixable"`
	OpenedAt      time.Time  `db:"opened_at"`
	Accepted      bool       `db:"accepted"`
	// Ticketed: every finding is in a ticket that is not done.
	Ticketed bool `db:"ticketed"`
	// First: it came with the first inventory of its source, so it is new
	// to us only.
	First bool `db:"first"`
}

// RecentFindings returns the open flaws found, or known as exploited, since a
// date. What a source brings within first of its first report is marked.
func (s *Store) RecentFindings(ctx context.Context, since time.Time, first time.Duration) ([]Recent, error) {
	rows, err := s.pool.Query(ctx, `
		WITH began AS (SELECT source_id, min(finished_at) + make_interval(secs => $2) AS until FROM scans GROUP BY source_id),
		live AS (SELECT DISTINCT tf.finding_id FROM ticket_findings tf JOIN tickets t ON t.id = tf.ticket_id WHERE t.done_at IS NULL AND NOT t.missing),
		g AS (
			SELECT t.component_id, f.vulnerability_id, max(k.date_added)::timestamptz AS kev_added, bool_or(k.cve_id IS NOT NULL) AS kev,
				bool_or(f.fixed <> '') AS fixable, min(f.opened_at) AS opened_at,
				bool_and(x.finding_id IS NOT NULL) AS accepted, bool_and(l.finding_id IS NOT NULL) AS ticketed
			FROM findings f JOIN targets t ON t.id = f.target_id
			LEFT JOIN kev k ON k.cve_id = f.vulnerability_id
			LEFT JOIN accepted_findings x ON x.finding_id = f.id LEFT JOIN live l ON l.finding_id = f.id
			WHERE f.closed_at IS NULL AND t.gone_at IS NULL
			GROUP BY 1, 2
			HAVING greatest(min(f.opened_at), max(k.date_added)::timestamptz) >= $1
		)
		SELECT v.id AS vulnerability, v.title, c.id AS component_id, c.name AS component, c.location, s.name AS source, c.exposure,
			r.id IS NOT NULL AS reached, coalesce(cc.critical, false) AS critical, g.kev, g.kev_added, e.score::float8 AS epss, g.fixable, g.opened_at, g.accepted, g.ticketed,
			coalesce(greatest(g.opened_at, g.kev_added) <= b.until, false) AS first
		FROM g JOIN vulnerabilities v ON v.id = g.vulnerability_id JOIN components c ON c.id = g.component_id JOIN sources s ON s.id = c.source_id
		LEFT JOIN began b ON b.source_id = c.source_id LEFT JOIN reached r ON r.id = c.id
		LEFT JOIN component_context cc ON cc.component_id = c.id LEFT JOIN epss e ON e.cve_id = v.id
		ORDER BY v.id, c.name, c.id`, since, first.Seconds())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Recent])
}
