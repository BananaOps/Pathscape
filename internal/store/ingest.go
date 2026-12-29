package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/jackc/pgx/v5"
)

var (
	// ErrStale: a more recent report was already received.
	ErrStale = errors.New("a more recent report was already received from this source")
	// ErrEmptyInventory: the source suddenly reports nothing at all.
	ErrEmptyInventory = errors.New("the report is successful but empty, while this source has known components")
)

// Result counts what a report changed.
type Result struct {
	ScanID   int64 `json:"scanId"`
	Opened   int64 `json:"opened"`
	Reopened int64 `json:"reopened"`
	Closed   int64 `json:"closed"`
}

// Ingest applies a report. Findings are closed on evidence only:
//   - the target was scanned in its running version and the flaw is not there, or
//   - a complete inventory no longer contains the target.
//
// A failed scan, a partial inventory or a target that is not scanned yet never
// closes anything.
func (s *Store) Ingest(ctx context.Context, source int64, r *ingest.Report) (Result, error) {
	return s.ingest(ctx, source, r, false)
}

func (s *Store) ingest(ctx context.Context, source int64, r *ingest.Report, allowEmpty bool) (Result, error) {
	var res Result
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// One report at a time for each source.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM sources WHERE id = $1 FOR UPDATE`, source); err != nil {
			return err
		}
		var last *time.Time
		if err := tx.QueryRow(ctx, `SELECT max(started_at) FROM scans WHERE source_id = $1 AND status <> 'failed'`, source).Scan(&last); err != nil {
			return err
		}
		if r.Status != ingest.Failed && last != nil && r.StartedAt.Before(*last) {
			return ErrStale
		}
		if r.Status == ingest.Success && len(r.Components) == 0 && !allowEmpty {
			var known bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM components WHERE source_id = $1 AND gone_at IS NULL)`, source).Scan(&known); err != nil {
				return err
			}
			if known {
				return ErrEmptyInventory
			}
		}
		if err := tx.QueryRow(ctx, `INSERT INTO scans (source_id, started_at, finished_at, status, error, components)
			VALUES ($1, $2, $3, $4, $5, $6) RETURNING id`,
			source, r.StartedAt, r.FinishedAt, r.Status, r.Error, len(r.Components)).Scan(&res.ScanID); err != nil {
			return err
		}
		if r.Status == ingest.Failed {
			return nil
		}
		return apply(ctx, tx, source, r, &res)
	})
	return res, err
}

func apply(ctx context.Context, tx pgx.Tx, source int64, r *ingest.Report, res *Result) error {
	if _, err := tx.Exec(ctx, `
		CREATE TEMP TABLE in_components (key text, name text, kind text, location text, exposure text, exposed_by text[]) ON COMMIT DROP;
		CREATE TEMP TABLE in_targets (key text, name text, version text, scanned boolean, scanned_at timestamptz, os text, eos boolean, product text) ON COMMIT DROP;
		CREATE TEMP TABLE in_findings (key text, target text, vulnerability text, package text, installed text, fixed text, severity text, score double precision, title text, link text) ON COMMIT DROP;
	`); err != nil {
		return err
	}
	var components, targets, findings [][]any
	for _, c := range r.Components {
		via := c.ExposedBy
		if via == nil {
			via = []string{}
		}
		components = append(components, []any{c.Key, c.Name, c.Kind, c.Location, c.Exposure, via})
		for _, t := range c.Targets {
			at := t.ScannedAt
			if at == nil {
				at = &r.FinishedAt
			}
			targets = append(targets, []any{c.Key, t.Name, t.Version, t.Scanned, at, t.OS, t.EndOfSupport, t.Product})
			for _, f := range t.Findings {
				findings = append(findings, []any{c.Key, t.Name, f.Vulnerability, f.Package, f.Installed, f.Fixed, f.Severity, f.Score, f.Title, f.Link})
			}
		}
	}
	for _, in := range []struct {
		table   string
		columns []string
		rows    [][]any
	}{
		{"in_components", []string{"key", "name", "kind", "location", "exposure", "exposed_by"}, components},
		{"in_targets", []string{"key", "name", "version", "scanned", "scanned_at", "os", "eos", "product"}, targets},
		{"in_findings", []string{"key", "target", "vulnerability", "package", "installed", "fixed", "severity", "score", "title", "link"}, findings},
	} {
		if _, err := tx.CopyFrom(ctx, pgx.Identifier{in.table}, in.columns, pgx.CopyFromRows(in.rows)); err != nil {
			return fmt.Errorf("load %s: %w", in.table, err)
		}
	}

	at, scan := r.FinishedAt, res.ScanID
	steps := []struct {
		sql   string
		args  []any
		count *int64
	}{
		{`INSERT INTO components (source_id, key, name, kind, location, exposure, exposed_by, first_seen, last_seen)
			SELECT $1, key, name, kind, location, exposure, exposed_by, $2, $2 FROM in_components
			ON CONFLICT (source_id, key) DO UPDATE SET name = excluded.name, kind = excluded.kind,
				location = excluded.location, exposure = excluded.exposure, exposed_by = excluded.exposed_by,
				last_seen = excluded.last_seen, gone_at = NULL`, []any{source, at}, nil},
		// A target keeps its last verification date, but loses its verified
		// state as soon as the running version has not been scanned.
		{`INSERT INTO targets (component_id, name, version, os, end_of_support, verified, verified_at, product)
			SELECT c.id, t.name, t.version, t.os, t.eos, t.scanned, CASE WHEN t.scanned THEN t.scanned_at END, t.product
			FROM in_targets t JOIN components c ON c.source_id = $1 AND c.key = t.key
			ON CONFLICT (component_id, name) DO UPDATE SET version = excluded.version, gone_at = NULL, product = excluded.product,
				verified = excluded.verified,
				verified_at = coalesce(excluded.verified_at, targets.verified_at),
				os = CASE WHEN excluded.verified THEN excluded.os ELSE targets.os END,
				end_of_support = CASE WHEN excluded.verified THEN excluded.end_of_support ELSE targets.end_of_support END`, []any{source}, nil},
		{`INSERT INTO vulnerabilities (id, title, link)
			SELECT DISTINCT ON (vulnerability) vulnerability, title, link FROM in_findings
			ORDER BY vulnerability, title DESC, link DESC
			ON CONFLICT (id) DO UPDATE SET title = coalesce(nullif(excluded.title, ''), vulnerabilities.title),
				link = coalesce(nullif(excluded.link, ''), vulnerabilities.link)`, nil, nil},
		// One finding for each package, even if the image holds several copies.
		{`CREATE TEMP TABLE seen ON COMMIT DROP AS
			SELECT DISTINCT ON (t.id, f.vulnerability, f.package) t.id AS target_id, f.*
			FROM in_findings f
			JOIN components c ON c.source_id = $1 AND c.key = f.key
			JOIN targets t ON t.component_id = c.id AND t.name = f.target
			ORDER BY t.id, f.vulnerability, f.package, f.score DESC NULLS LAST, f.installed`, []any{source}, nil},
		{`INSERT INTO finding_events (finding_id, scan_id, at, event, installed)
			SELECT f.id, $1, $2, 'reopened', s.installed FROM findings f JOIN seen s
			ON s.target_id = f.target_id AND s.vulnerability = f.vulnerability_id AND s.package = f.package
			WHERE f.closed_at IS NOT NULL`, []any{scan, at}, &res.Reopened},
		{`UPDATE findings f SET last_seen = $1, installed = s.installed, fixed = s.fixed, severity = s.severity, score = s.score,
				opened_at = CASE WHEN f.closed_at IS NULL THEN f.opened_at ELSE $1 END, closed_at = NULL, close_reason = NULL
			FROM seen s WHERE s.target_id = f.target_id AND s.vulnerability = f.vulnerability_id AND s.package = f.package`, []any{at}, nil},
		{`WITH new AS (
			INSERT INTO findings (target_id, vulnerability_id, package, installed, fixed, severity, score, first_seen, opened_at, last_seen)
			SELECT target_id, vulnerability, package, installed, fixed, severity, score, $2, $2, $2 FROM seen
			ON CONFLICT (target_id, vulnerability_id, package) DO NOTHING RETURNING id, installed)
			INSERT INTO finding_events (finding_id, scan_id, at, event, installed) SELECT id, $1, $2, 'opened', installed FROM new`, []any{scan, at}, &res.Opened},
		// Evidence 1: the running version was scanned and the flaw is not there.
		{closeSQL(`JOIN components c ON c.id = t.component_id AND c.source_id = $1
			JOIN in_targets i ON i.key = c.key AND i.name = t.name AND i.scanned
			WHERE NOT EXISTS (SELECT 1 FROM seen s WHERE s.target_id = f.target_id AND s.vulnerability = f.vulnerability_id AND s.package = f.package)`, "not_found"),
			[]any{source, scan, at}, &res.Closed},
	}
	for i, step := range steps {
		tag, err := tx.Exec(ctx, step.sql, step.args...)
		if err != nil {
			return fmt.Errorf("apply step %d: %w", i, err)
		}
		if step.count != nil {
			*step.count += tag.RowsAffected()
		}
	}
	if r.Status != ingest.Success {
		return nil
	}

	// Evidence 2: the inventory is complete and the target is not in it.
	if _, err := tx.Exec(ctx, `UPDATE components c SET gone_at = $2 WHERE source_id = $1 AND gone_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM in_components i WHERE i.key = c.key)`, source, at); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE targets t SET gone_at = $2, verified = false FROM components c
		WHERE c.id = t.component_id AND c.source_id = $1 AND t.gone_at IS NULL
		AND NOT EXISTS (SELECT 1 FROM in_targets i WHERE i.key = c.key AND i.name = t.name)`, source, at); err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, closeSQL(`JOIN components c ON c.id = t.component_id AND c.source_id = $1
		WHERE t.gone_at IS NOT NULL`, "removed"), source, scan, at)
	res.Closed += tag.RowsAffected()
	return err
}

// closeSQL closes the open findings that a condition selects and records why.
func closeSQL(where, reason string) string {
	return `WITH closed AS (
		UPDATE findings SET closed_at = $3, close_reason = '` + reason + `' WHERE id IN (
			SELECT f.id FROM findings f JOIN targets t ON t.id = f.target_id ` + where + ` AND f.closed_at IS NULL)
		RETURNING id, installed)
		INSERT INTO finding_events (finding_id, scan_id, at, event, reason, installed)
		SELECT id, $2, $3, 'closed', '` + reason + `', installed FROM closed`
}
