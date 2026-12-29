package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Component is a row of the list of components.
type Component struct {
	ID           int64     `json:"id" db:"id"`
	Source       string    `json:"source" db:"source"`
	Name         string    `json:"name" db:"name"`
	Kind         string    `json:"kind" db:"kind"`
	Location     string    `json:"location" db:"location"`
	Versions     []string  `json:"versions" db:"versions"`
	EndOfSupport bool      `json:"endOfSupport" db:"end_of_support"`
	LastSeen     time.Time `json:"lastSeen" db:"last_seen"`
	// Verified is false if any part of the component has not been scanned in
	// its running version. "0 CVE" means nothing in that case.
	Verified   bool       `json:"verified" db:"verified"`
	VerifiedAt *time.Time `json:"verifiedAt" db:"verified_at"`
	Critical   int        `json:"critical" db:"critical"`
	High       int        `json:"high" db:"high"`
	Medium     int        `json:"medium" db:"medium"`
	Low        int        `json:"low" db:"low"`
	Unknown    int        `json:"unknown" db:"unknown"`
}

const componentsSQL = `
	SELECT c.id, s.name AS source, c.name, c.kind, c.location, c.last_seen,
		coalesce((SELECT array_agg(t.version ORDER BY t.name) FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL), '{}') AS versions,
		coalesce((SELECT bool_or(t.end_of_support) FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL), false) AS end_of_support,
		coalesce((SELECT bool_and(t.verified) FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL), false) AS verified,
		(SELECT CASE WHEN bool_and(t.verified_at IS NOT NULL) THEN min(t.verified_at) END FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL) AS verified_at,
		coalesce(n.critical, 0) AS critical, coalesce(n.high, 0) AS high, coalesce(n.medium, 0) AS medium,
		coalesce(n.low, 0) AS low, coalesce(n.unknown, 0) AS unknown
	FROM components c JOIN sources s ON s.id = c.source_id
	LEFT JOIN (
		-- A vulnerability counts once for each component, at its worst severity.
		SELECT component_id, count(*) FILTER (WHERE worst = 1) AS critical, count(*) FILTER (WHERE worst = 2) AS high,
			count(*) FILTER (WHERE worst = 3) AS medium, count(*) FILTER (WHERE worst = 4) AS low, count(*) FILTER (WHERE worst = 5) AS unknown
		FROM (SELECT t.component_id, f.vulnerability_id,
				min(array_position(ARRAY['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'], f.severity)) AS worst
			FROM findings f JOIN targets t ON t.id = f.target_id WHERE f.closed_at IS NULL GROUP BY 1, 2) v
		GROUP BY component_id) n ON n.component_id = c.id
	WHERE c.gone_at IS NULL`

func (s *Store) Components(ctx context.Context) ([]Component, error) {
	rows, err := s.pool.Query(ctx, componentsSQL+` ORDER BY critical DESC, high DESC, c.name, c.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Component])
}

// Finding is an open vulnerability of a component.
type Finding struct {
	ComponentID   int64     `json:"componentId" db:"component_id"`
	Component     string    `json:"component" db:"component"`
	Location      string    `json:"location" db:"location"`
	Target        string    `json:"target" db:"target"`
	Vulnerability string    `json:"vulnerability" db:"vulnerability"`
	Title         string    `json:"title" db:"title"`
	Link          string    `json:"link" db:"link"`
	Package       string    `json:"package" db:"package"`
	Installed     string    `json:"installed" db:"installed"`
	Fixed         string    `json:"fixed" db:"fixed"`
	Severity      string    `json:"severity" db:"severity"`
	Score         *float64  `json:"score" db:"score"`
	OpenedAt      time.Time `json:"openedAt" db:"opened_at"`
	LastSeen      time.Time `json:"lastSeen" db:"last_seen"`
}

const findingsSQL = `
	SELECT c.id AS component_id, c.name AS component, c.location, t.name AS target, v.id AS vulnerability, v.title, v.link,
		f.package, f.installed, f.fixed, f.severity, f.score, f.opened_at, f.last_seen
	FROM findings f JOIN targets t ON t.id = f.target_id JOIN components c ON c.id = t.component_id
	JOIN vulnerabilities v ON v.id = f.vulnerability_id
	WHERE f.closed_at IS NULL AND `

func (s *Store) findings(ctx context.Context, where string, arg any) ([]Finding, error) {
	rows, err := s.pool.Query(ctx, findingsSQL+where+`
		ORDER BY array_position(ARRAY['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'], f.severity), v.id, c.name, t.name, f.package`, arg)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Finding])
}

func (s *Store) ComponentFindings(ctx context.Context, id int64) ([]Finding, error) {
	var ok bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM components WHERE id = $1)`, id).Scan(&ok); err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrNotFound
	}
	return s.findings(ctx, `c.id = $1`, id)
}

// Affected answers "does this CVE concern us?".
func (s *Store) Affected(ctx context.Context, vulnerability string) ([]Finding, error) {
	return s.findings(ctx, `v.id = $1`, vulnerability)
}

// Source is the health of a connector.
type Source struct {
	Name        string     `json:"name" db:"name"`
	Status      *string    `json:"status" db:"status"`
	Error       *string    `json:"error" db:"error"`
	LastScan    *time.Time `json:"lastScan" db:"last_scan"`
	LastSuccess *time.Time `json:"lastSuccess" db:"last_success"`
	Components  int        `json:"components" db:"components"`
	Unverified  int        `json:"unverified" db:"unverified"`
}

func (s *Store) Sources(ctx context.Context) ([]Source, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT s.name, l.status, l.error, l.finished_at AS last_scan,
			(SELECT max(finished_at) FROM scans WHERE source_id = s.id AND status = 'success') AS last_success,
			(SELECT count(*) FROM components WHERE source_id = s.id AND gone_at IS NULL) AS components,
			(SELECT count(*) FROM components c WHERE c.source_id = s.id AND c.gone_at IS NULL AND NOT
				coalesce((SELECT bool_and(t.verified) FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL), false)) AS unverified
		FROM sources s LEFT JOIN LATERAL (SELECT status, error, finished_at FROM scans WHERE source_id = s.id ORDER BY id DESC LIMIT 1) l ON true
		ORDER BY s.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Source])
}

// Vulnerability is an open vulnerability of the inventory, with its reach.
type Vulnerability struct {
	ID         string    `json:"id" db:"id"`
	Title      string    `json:"title" db:"title"`
	Link       string    `json:"link" db:"link"`
	Severity   string    `json:"severity" db:"severity"`
	Score      *float64  `json:"score" db:"score"`
	Components int       `json:"components" db:"components"`
	Fixable    bool      `json:"fixable" db:"fixable"`
	OpenedAt   time.Time `json:"openedAt" db:"opened_at"`
}

// Vulnerabilities lists open vulnerabilities, the worst and widest first.
func (s *Store) Vulnerabilities(ctx context.Context) ([]Vulnerability, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT v.id, v.title, v.link,
			(ARRAY['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'])[min(array_position(ARRAY['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'], f.severity))] AS severity,
			max(f.score) AS score, count(DISTINCT t.component_id)::int AS components,
			bool_or(f.fixed <> '') AS fixable, min(f.opened_at) AS opened_at
		FROM findings f JOIN targets t ON t.id = f.target_id JOIN vulnerabilities v ON v.id = f.vulnerability_id
		WHERE f.closed_at IS NULL
		GROUP BY v.id
		ORDER BY min(array_position(ARRAY['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'], f.severity)), components DESC, max(f.score) DESC NULLS LAST, v.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Vulnerability])
}
