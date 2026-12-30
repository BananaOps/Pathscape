package store

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"
)

// Component is a row of the list of components.
type Component struct {
	ID        int64    `json:"id" db:"id"`
	Source    string   `json:"source" db:"source"`
	Name      string   `json:"name" db:"name"`
	Kind      string   `json:"kind" db:"kind"`
	Location  string   `json:"location" db:"location"`
	Exposure  string   `json:"exposure" db:"exposure"`
	ExposedBy []string `json:"exposedBy" db:"exposed_by"`
	// Reached: Internet reaches it through links drawn by people.
	Reached bool `json:"reached" db:"reached"`
	// Context given by people: the business depends on it, its owner.
	BusinessCritical bool     `json:"businessCritical" db:"business_critical"`
	Owner            string   `json:"owner" db:"owner"`
	Versions         []string `json:"versions" db:"versions"`
	// Products recognized in the component, as "name version".
	Products     []string  `json:"products" db:"products"`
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
	// Filled from the triage rules, not stored.
	Level    string     `json:"level" db:"-"`
	Reasons  []string   `json:"reasons" db:"-"`
	Deadline *time.Time `json:"deadline" db:"-"`
	KEV      int        `json:"kev" db:"-"`
	// Accepted counts the vulnerabilities whose risk is accepted: they no
	// longer count in the level, the deadline nor KEV.
	Accepted int            `json:"accepted" db:"-"`
	Levels   map[string]int `json:"levels" db:"-"`
	// For each product in the component, the version that closes its CVEs.
	ProductFixes []ProductFix `json:"productFixes" db:"-"`
}

const componentsSQL = `
	SELECT c.id, s.name AS source, c.name, c.kind, c.location, c.exposure, c.exposed_by, c.last_seen,
		EXISTS (SELECT 1 FROM reached r WHERE r.id = c.id) AS reached,
		coalesce(x.critical, false) AS business_critical, coalesce(x.owner, '') AS owner,
		coalesce((SELECT array_agg(t.version ORDER BY t.name) FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL AND t.product = ''), '{}') AS versions,
		coalesce((SELECT array_agg(t.name || ' ' || t.version ORDER BY t.name) FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL AND t.product <> ''), '{}') AS products,
		coalesce((SELECT bool_or(t.end_of_support OR coalesce(ts.eol, false)) FROM targets t LEFT JOIN target_support ts ON ts.target_id = t.id WHERE t.component_id = c.id AND t.gone_at IS NULL), false) AS end_of_support,
		coalesce((SELECT bool_and(t.verified) FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL), false) AS verified,
		(SELECT CASE WHEN bool_and(t.verified_at IS NOT NULL) THEN min(t.verified_at) END FROM targets t WHERE t.component_id = c.id AND t.gone_at IS NULL) AS verified_at,
		coalesce(n.critical, 0) AS critical, coalesce(n.high, 0) AS high, coalesce(n.medium, 0) AS medium,
		coalesce(n.low, 0) AS low, coalesce(n.unknown, 0) AS unknown
	FROM components c JOIN sources s ON s.id = c.source_id
	LEFT JOIN component_context x ON x.component_id = c.id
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
	ID          int64  `json:"id" db:"id"`
	ComponentID int64  `json:"componentId" db:"component_id"`
	Component   string `json:"component" db:"component"`
	Location    string `json:"location" db:"location"`
	// Source tells apart two components of the same name, one in each cluster.
	Source string `json:"source" db:"source"`
	Target string `json:"target" db:"target"`
	// Product is set when the target is a product recognized or declared.
	Product       string     `json:"product,omitempty" db:"product"`
	Vulnerability string     `json:"vulnerability" db:"vulnerability"`
	Title         string     `json:"title" db:"title"`
	Link          string     `json:"link" db:"link"`
	Package       string     `json:"package" db:"package"`
	Installed     string     `json:"installed" db:"installed"`
	Fixed         string     `json:"fixed" db:"fixed"`
	Severity      string     `json:"severity" db:"severity"`
	Score         *float64   `json:"score" db:"score"`
	OpenedAt      time.Time  `json:"openedAt" db:"opened_at"`
	LastSeen      time.Time  `json:"lastSeen" db:"last_seen"`
	KEV           bool       `json:"kev" db:"kev"`
	KEVAdded      *time.Time `json:"kevAdded" db:"kev_added"`
	EPSS          *float64   `json:"epss" db:"epss"`
	Percentile    *float64   `json:"epssPercentile" db:"epss_percentile"`
	EndOfSupport  bool       `json:"-" db:"end_of_support"`
	Exposure      string     `json:"exposure" db:"exposure"`
	Reached       bool       `json:"reached" db:"reached"`
	Critical      bool       `json:"businessCritical" db:"business_critical"`
	Owner         string     `json:"owner" db:"owner"`
	// TicketID is the last ticket made for this finding.
	TicketID *int64 `json:"ticketId" db:"ticket_id"`
	// The acceptance in force, if any.
	AcceptanceID   *int64     `json:"acceptanceId" db:"acceptance_id"`
	AcceptedUntil  *time.Time `json:"acceptedUntil" db:"accepted_until"`
	AcceptedBy     *string    `json:"acceptedBy" db:"accepted_by"`
	AcceptedReason *string    `json:"acceptedReason" db:"accepted_reason"`
	// Filled from the triage rules, not stored.
	Level    string     `json:"level" db:"-"`
	Reasons  []string   `json:"reasons" db:"-"`
	Deadline *time.Time `json:"deadline" db:"-"`
	// Upgrade of the product, filled for the text of a ticket.
	Upgrade *Upgrade `json:"-" db:"-"`
}

const findingsSQL = `
	SELECT f.id, c.id AS component_id, c.name AS component, c.location, (SELECT s.name FROM sources s WHERE s.id = c.source_id) AS source, t.name AS target, t.product, v.id AS vulnerability, v.title, v.link,
		f.package, f.installed, f.fixed, f.severity, f.score, f.opened_at, f.last_seen,
		k.cve_id IS NOT NULL AS kev, k.date_added::timestamptz AS kev_added, e.score::float8 AS epss, e.percentile::float8 AS epss_percentile, (t.end_of_support OR coalesce(ts.eol, false)) AS end_of_support, c.exposure, EXISTS (SELECT 1 FROM reached r WHERE r.id = c.id) AS reached,
		coalesce((SELECT x.critical FROM component_context x WHERE x.component_id = c.id), false) AS business_critical,
		coalesce((SELECT x.owner FROM component_context x WHERE x.component_id = c.id), '') AS owner,
		(SELECT max(tf.ticket_id) FROM ticket_findings tf WHERE tf.finding_id = f.id) AS ticket_id,
		af.acceptance_id, af.until AS accepted_until, af.created_by AS accepted_by, af.reason AS accepted_reason
	FROM findings f JOIN targets t ON t.id = f.target_id JOIN components c ON c.id = t.component_id
	LEFT JOIN target_support ts ON ts.target_id = t.id LEFT JOIN accepted_findings af ON af.finding_id = f.id
	JOIN vulnerabilities v ON v.id = f.vulnerability_id
	LEFT JOIN kev k ON k.cve_id = v.id LEFT JOIN epss e ON e.cve_id = v.id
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
	ID         string     `json:"id" db:"id"`
	Title      string     `json:"title" db:"title"`
	Link       string     `json:"link" db:"link"`
	Severity   string     `json:"severity" db:"severity"`
	Score      *float64   `json:"score" db:"score"`
	Components int        `json:"components" db:"components"`
	Fixable    bool       `json:"fixable" db:"fixable"`
	OpenedAt   time.Time  `json:"openedAt" db:"opened_at"`
	KEV        bool       `json:"kev" db:"kev"`
	KEVAdded   *time.Time `json:"kevAdded" db:"kev_added"`
	Ransomware bool       `json:"ransomware" db:"ransomware"`
	EPSS       *float64   `json:"epss" db:"epss"`
	Percentile *float64   `json:"epssPercentile" db:"epss_percentile"`
	// The widest exposure among the components it reaches.
	Exposure string `json:"exposure" db:"exposure"`
	Reached  bool   `json:"reached" db:"reached"`
	Critical bool   `json:"businessCritical" db:"business_critical"`
	// Accepted: on every component it reaches. Otherwise exposure and the
	// rest speak of the others only.
	Accepted bool `json:"accepted" db:"accepted"`
	// Filled from the triage rules, not stored.
	Level   string   `json:"level" db:"-"`
	Reasons []string `json:"reasons" db:"-"`
}

// Vulnerabilities lists open vulnerabilities, the worst and widest first.
func (s *Store) Vulnerabilities(ctx context.Context) ([]Vulnerability, error) {
	rows, err := s.pool.Query(ctx, `
		WITH place AS MATERIALIZED (
			-- What each target brings: few rows, worked out once.
			SELECT t.id AS target_id, c.id AS component_id, c.exposure, r.id IS NOT NULL AS reached, coalesce(x.critical, false) AS critical
			FROM targets t JOIN components c ON c.id = t.component_id
			LEFT JOIN reached r ON r.id = c.id LEFT JOIN component_context x ON x.component_id = c.id
		), one AS MATERIALIZED (
			-- One row for each vulnerability of a component.
			SELECT f.vulnerability_id, p.component_id,
				min(array_position(ARRAY['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'], f.severity)) AS severity, max(f.score) AS score,
				bool_or(f.fixed <> '') AS fixable, min(f.opened_at) AS opened_at,
				min(CASE p.exposure WHEN 'exposed' THEN 1 WHEN 'unknown' THEN 2 ELSE 3 END) AS exposure, bool_or(p.reached) AS reached, bool_or(p.critical) AS critical, bool_and(af.finding_id IS NOT NULL) AS accepted
			FROM findings f JOIN place p ON p.target_id = f.target_id LEFT JOIN accepted_findings af ON af.finding_id = f.id
			WHERE f.closed_at IS NULL GROUP BY f.vulnerability_id, p.component_id
		), g AS MATERIALIZED (
			SELECT vulnerability_id, min(severity) AS severity, max(score) AS score, count(*)::int AS components, bool_or(fixable) AS fixable,
				min(opened_at) AS opened_at, coalesce(min(exposure) FILTER (WHERE NOT accepted), min(exposure)) AS exposure,
				coalesce(bool_or(reached) FILTER (WHERE NOT accepted), bool_or(reached)) AS reached,
				coalesce(bool_or(critical) FILTER (WHERE NOT accepted), bool_or(critical)) AS critical, bool_and(accepted) AS accepted
			FROM one GROUP BY vulnerability_id
		)
		SELECT v.id, v.title, v.link, (ARRAY['CRITICAL','HIGH','MEDIUM','LOW','UNKNOWN'])[g.severity] AS severity,
			g.score, g.components, g.fixable, g.opened_at,
			k.cve_id IS NOT NULL AS kev, k.date_added::timestamptz AS kev_added, coalesce(k.ransomware, false) AS ransomware,
			e.score::float8 AS epss, e.percentile::float8 AS epss_percentile,
			(ARRAY['exposed','unknown','internal'])[g.exposure] AS exposure, g.reached, g.critical AS business_critical, g.accepted
		FROM g JOIN vulnerabilities v ON v.id = g.vulnerability_id
		LEFT JOIN kev k ON k.cve_id = v.id LEFT JOIN epss e ON e.cve_id = v.id
		ORDER BY g.severity, g.components DESC, g.score DESC NULLS LAST, v.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Vulnerability])
}

// Facts are the open flaws of the inventory, reduced to what triage reads.
type Facts struct {
	ComponentID int64      `db:"component_id"`
	KEV         bool       `db:"kev"`
	KEVAdded    *time.Time `db:"kev_added"`
	EPSS        *float64   `db:"epss"`
	Fixable     bool       `db:"fixable"`
	OpenedAt    time.Time  `db:"opened_at"`
	Accepted    bool       `db:"accepted"`
}

// OpenFacts returns one row for each open vulnerability of each component.
func (s *Store) OpenFacts(ctx context.Context) ([]Facts, error) {
	rows, err := s.pool.Query(ctx, `
		SELECT t.component_id, k.cve_id IS NOT NULL AS kev, k.date_added::timestamptz AS kev_added, max(e.score)::float8 AS epss,
			bool_or(f.fixed <> '') AS fixable, min(f.opened_at) AS opened_at, bool_and(af.finding_id IS NOT NULL) AS accepted
		FROM findings f JOIN targets t ON t.id = f.target_id LEFT JOIN accepted_findings af ON af.finding_id = f.id
		LEFT JOIN kev k ON k.cve_id = f.vulnerability_id LEFT JOIN epss e ON e.cve_id = f.vulnerability_id
		WHERE f.closed_at IS NULL AND t.gone_at IS NULL
		GROUP BY t.component_id, f.vulnerability_id, k.cve_id, k.date_added`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Facts])
}

// ProductTarget is a product running in a component.
type ProductTarget struct {
	ComponentID int64  `json:"componentId" db:"component_id"`
	Component   string `json:"component" db:"component"`
	Kind        string `json:"kind" db:"kind"`
	Location    string `json:"location" db:"location"`
	Source      string `json:"source" db:"source"`
	Exposure    string `json:"exposure" db:"exposure"`
	Reached     bool   `json:"reached" db:"reached"`
	Critical    bool   `json:"businessCritical" db:"business_critical"`
	Name        string `json:"name" db:"name"`
	Version     string `json:"version" db:"version"`
	Product     string `json:"product" db:"product"`
	Verified    bool   `json:"verified" db:"verified"`
	// From endoflife.date, when it knows the product; EndOfSupport also
	// holds the flag of a declared product.
	Release      *string    `json:"release" db:"release"`
	EOLFrom      *time.Time `json:"eolFrom" db:"eol_from"`
	Latest       *string    `json:"latest" db:"latest"`
	EndOfSupport bool       `json:"endOfSupport" db:"end_of_support"`
	EOLProduct   *string    `json:"-" db:"eol_product"`
}

// ProductTargets lists the products recognized or declared in running
// components.
func (s *Store) ProductTargets(ctx context.Context) ([]ProductTarget, error) {
	rows, err := s.pool.Query(ctx, `SELECT c.id AS component_id, c.name AS component, c.kind, c.location, s.name AS source, c.exposure,
			EXISTS (SELECT 1 FROM reached r WHERE r.id = c.id) AS reached,
			coalesce((SELECT x.critical FROM component_context x WHERE x.component_id = c.id), false) AS business_critical,
			t.name, t.version, t.product, t.verified, ts.release, ts.eol_from::timestamptz AS eol_from, ts.latest,
			(t.end_of_support OR coalesce(ts.eol, false)) AS end_of_support, ts.eol_product
		FROM targets t JOIN components c ON c.id = t.component_id JOIN sources s ON s.id = c.source_id
		LEFT JOIN target_support ts ON ts.target_id = t.id
		WHERE t.product <> '' AND t.gone_at IS NULL AND c.gone_at IS NULL
		ORDER BY t.product, t.version, c.name`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[ProductTarget])
}

// Branch is a release cycle of a product in service, from endoflife.date.
type Branch struct {
	CPE     string     `db:"cpe"`     // part:vendor:product
	Product string     `db:"product"` // its name on endoflife.date
	Release string     `db:"release"`
	EOLFrom *time.Time `db:"eol_from"`
	EOL     bool       `db:"eol"`
	LTS     bool       `db:"lts"`
	Latest  string     `db:"latest"`
}

// Branches lists every cycle of the products in service.
func (s *Store) Branches(ctx context.Context) ([]Branch, error) {
	rows, err := s.pool.Query(ctx, `SELECT p.product AS cpe, e.product, e.release, e.eol_from::timestamptz AS eol_from,
			(e.is_eol OR coalesce(e.eol_from <= current_date, false)) AS eol, e.lts, e.latest
		FROM (SELECT DISTINCT product FROM targets WHERE product <> '' AND gone_at IS NULL) p
		JOIN eol_releases e ON e.cpe @> ARRAY[p.product]`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Branch])
}

// Upgrade is the version to move to when a branch is no longer supported, or
// not for long. Until is empty when its end is not announced.
type Upgrade struct {
	Release string     `json:"release"`
	Version string     `json:"version"`
	Until   *time.Time `json:"until,omitempty"`
}

// ProductFindings lists the open findings of products.
func (s *Store) ProductFindings(ctx context.Context) ([]Finding, error) {
	return s.findings(ctx, "t.gone_at IS NULL AND t.product <> $1", "")
}

// ProductFix is, for a product in a component, the version that closes its
// CVEs.
type ProductFix struct {
	Name    string `json:"name"`
	Product string `json:"product"`
	Version string `json:"version"`
	Fix     string `json:"fix"`
	CVEs    int    `json:"cves"`
	Unfixed int    `json:"unfixed"`
	// Support of the version, from endoflife.date when it knows it.
	EndOfSupport bool       `json:"endOfSupport"`
	EOLFrom      *time.Time `json:"eolFrom,omitempty"`
	Latest       string     `json:"latest,omitempty"`
	Upgrade      *Upgrade   `json:"upgrade,omitempty"`
}

// Advice is the version to install: of a supported branch first, else the one
// that closes the CVEs.
func (f ProductFix) Advice() string {
	if f.Upgrade != nil {
		return f.Upgrade.Version
	}
	return f.Fix
}
