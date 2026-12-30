package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Opening is a time during which a component had a vulnerability. The rest is
// what is known today: the past of exposure or of KEV is not kept.
type Opening struct {
	Vulnerability string     `db:"vulnerability"`
	Source        string     `db:"source"`
	Location      string     `db:"location"`
	Exposure      string     `db:"exposure"`
	Reached       bool       `db:"reached"`
	Critical      bool       `db:"critical"`
	KEV           bool       `db:"kev"`
	EPSS          *float64   `db:"epss"`
	Fixable       bool       `db:"fixable"`
	Accepted      bool       `db:"accepted"`
	From          time.Time  `db:"since"`
	Until         *time.Time `db:"until"`
}

// Openings returns every opening that was still going on after a time, from
// the evidence kept for the audit.
func (s *Store) Openings(ctx context.Context, after time.Time) ([]Opening, error) {
	rows, err := s.pool.Query(ctx, `
		WITH place AS MATERIALIZED (
			SELECT t.id AS target_id, c.id AS component_id, s.name AS source, c.location, c.exposure, r.id IS NOT NULL AS reached, coalesce(x.critical, false) AS critical
			FROM targets t JOIN components c ON c.id = t.component_id JOIN sources s ON s.id = c.source_id
			LEFT JOIN reached r ON r.id = c.id LEFT JOIN component_context x ON x.component_id = c.id
		), span AS (
			-- An opening ends at the next event of the finding, if there is one.
			SELECT finding_id, event, at AS since, lead(at) OVER (PARTITION BY finding_id ORDER BY id) AS until FROM finding_events
		), one AS MATERIALIZED (
			SELECT f.vulnerability_id, p.source, p.location, p.exposure, p.reached, p.critical, p.component_id, o.since, o.until,
				bool_or(f.fixed <> '') AS fixable, bool_and(af.finding_id IS NOT NULL) AS accepted
			FROM span o JOIN findings f ON f.id = o.finding_id JOIN place p ON p.target_id = f.target_id
			LEFT JOIN accepted_findings af ON af.finding_id = f.id
			WHERE o.event <> 'closed' AND (o.until IS NULL OR o.until > $1)
			GROUP BY 1, 2, 3, 4, 5, 6, 7, 8, 9
		)
		SELECT one.vulnerability_id AS vulnerability, one.source, one.location, one.exposure, one.reached, one.critical,
			k.cve_id IS NOT NULL AS kev, e.score::float8 AS epss, one.fixable, one.accepted, one.since, one.until
		FROM one LEFT JOIN kev k ON k.cve_id = one.vulnerability_id LEFT JOIN epss e ON e.cve_id = one.vulnerability_id`, after)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Opening])
}

// FirstReport is when a source first described a component: the one of the
// declared products exists before it has any.
type FirstReport struct {
	Source string    `db:"source"`
	At     time.Time `db:"at"`
}

func (s *Store) FirstReports(ctx context.Context) ([]FirstReport, error) {
	rows, err := s.pool.Query(ctx, `SELECT s.name AS source, min(n.finished_at) AS at
		FROM scans n JOIN sources s ON s.id = n.source_id WHERE n.status <> 'failed' AND n.components > 0 GROUP BY s.name ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[FirstReport])
}
