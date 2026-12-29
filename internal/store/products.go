package store

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/nvd"
)

// DeclaredSource is the source of the declared products. It has no token:
// nothing can send reports in its name.
const DeclaredSource = "declared"

// Product is a declaration.
type Product struct {
	ID           int64     `json:"id" db:"id"`
	Name         string    `json:"name" db:"name"`
	Part         string    `json:"part" db:"part"`
	Vendor       string    `json:"vendor" db:"vendor"`
	Product      string    `json:"product" db:"product"`
	Version      string    `json:"version" db:"version"`
	Location     string    `json:"location" db:"location"`
	Exposure     string    `json:"exposure" db:"exposure"`
	EndOfSupport bool      `json:"endOfSupport" db:"end_of_support"`
	Owner        string    `json:"owner" db:"owner"`
	Notes        string    `json:"notes" db:"notes"`
	ConfirmedAt  time.Time `json:"confirmedAt" db:"confirmed_at"`
	ConfirmedBy  string    `json:"confirmedBy" db:"confirmed_by"`
	UpdatedAt    time.Time `json:"updatedAt" db:"updated_at"`
	// State of the CVE lookup of this product.
	NVDSuccess *time.Time `json:"nvdSuccess" db:"nvd_success"`
	NVDError   string     `json:"nvdError" db:"nvd_error"`
	CVEs       int        `json:"cves" db:"cves"`
	// The component it appears as, once the first refresh ran.
	ComponentID *int64 `json:"componentId" db:"component_id"`
}

// Key is the CPE product of a declaration.
func (p Product) Key() nvd.Product {
	return nvd.Product{Part: p.Part, Vendor: p.Vendor, Product: p.Product}
}

// Author is who changes a declaration.
type Author struct {
	Subject, Name string
	// Via is how the change came: empty for the interface, "mcp" for an
	// assistant.
	Via string
}

// label is how a person is shown: their name, or their subject.
func (a Author) label() string {
	if a.Name != "" {
		return a.Name
	}
	return a.Subject
}

const productsSQL = `
	SELECT p.id, p.name, p.part, p.vendor, p.product, p.version, p.location, p.exposure, p.end_of_support,
		p.owner, p.notes, p.confirmed_at, p.confirmed_by, p.updated_at,
		n.last_success AS nvd_success, coalesce(n.error, '') AS nvd_error,
		(SELECT count(*)::int FROM nvd_cves c WHERE (c.part, c.vendor, c.product) = (p.part, p.vendor, p.product)) AS cves,
		(SELECT c.id FROM components c JOIN sources s ON s.id = c.source_id
			WHERE s.name = '` + DeclaredSource + `' AND c.key = 'product/' || p.id AND c.gone_at IS NULL) AS component_id
	FROM products p LEFT JOIN nvd_products n ON (n.part, n.vendor, n.product) = (p.part, p.vendor, p.product)`

// Products lists the declarations.
func (s *Store) Products(ctx context.Context) ([]Product, error) {
	rows, err := s.pool.Query(ctx, productsSQL+` ORDER BY p.name, p.id`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[Product])
}

func (s *Store) product(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, id int64) (Product, error) {
	rows, err := q.Query(ctx, productsSQL+` WHERE p.id = $1`, id)
	if err != nil {
		return Product{}, err
	}
	p, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByName[Product])
	if errors.Is(err, pgx.ErrNoRows) {
		return Product{}, ErrNotFound
	}
	return p, err
}

// Product returns one declaration.
func (s *Store) Product(ctx context.Context, id int64) (Product, error) {
	return s.product(ctx, s.pool, id)
}

func event(ctx context.Context, tx pgx.Tx, id int64, by Author, action string, data any) error {
	b, err := json.Marshal(data)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `INSERT INTO product_events (product_id, subject, name, action, data) VALUES ($1, $2, $3, $4, $5)`, id, by.Subject, by.Name, action, b)
	return err
}

// SaveProduct creates a declaration when p.ID is zero, or replaces it. Saving
// confirms the version.
func (s *Store) SaveProduct(ctx context.Context, p Product, by Author) (Product, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		action := "created"
		var before any
		if p.ID == 0 {
			if err := tx.QueryRow(ctx, `INSERT INTO products (name, part, vendor, product, version, location, exposure, end_of_support, owner, notes, confirmed_at, confirmed_by)
				VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, now(), $11) RETURNING id`,
				p.Name, p.Part, p.Vendor, p.Product, p.Version, p.Location, p.Exposure, p.EndOfSupport, p.Owner, p.Notes, by.label()).Scan(&p.ID); err != nil {
				return err
			}
		} else {
			old, err := s.product(ctx, tx, p.ID)
			if err != nil {
				return err
			}
			action, before = "updated", old
			if _, err := tx.Exec(ctx, `UPDATE products SET name = $2, part = $3, vendor = $4, product = $5, version = $6, location = $7,
				exposure = $8, end_of_support = $9, owner = $10, notes = $11, confirmed_at = now(), confirmed_by = $12, updated_at = now() WHERE id = $1`,
				p.ID, p.Name, p.Part, p.Vendor, p.Product, p.Version, p.Location, p.Exposure, p.EndOfSupport, p.Owner, p.Notes, by.label()); err != nil {
				return err
			}
		}
		after, err := s.product(ctx, tx, p.ID)
		if err != nil {
			return err
		}
		p = after
		return event(ctx, tx, p.ID, by, action, map[string]any{"before": before, "after": declaration(after)})
	})
	return p, err
}

// declaration keeps what a person declared, for the history.
func declaration(p Product) map[string]any {
	return map[string]any{"name": p.Name, "part": p.Part, "vendor": p.Vendor, "product": p.Product, "version": p.Version,
		"location": p.Location, "exposure": p.Exposure, "endOfSupport": p.EndOfSupport, "owner": p.Owner, "notes": p.Notes}
}

// ConfirmProduct records that a person checked the version.
func (s *Store) ConfirmProduct(ctx context.Context, id int64, by Author) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE products SET confirmed_at = now(), confirmed_by = $2 WHERE id = $1`, id, by.label())
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return ErrNotFound
		}
		return event(ctx, tx, id, by, "confirmed", map[string]any{})
	})
}

// DeleteProduct removes a declaration. Its findings close at the next refresh.
func (s *Store) DeleteProduct(ctx context.Context, id int64, by Author) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		old, err := s.product(ctx, tx, id)
		if err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `DELETE FROM products WHERE id = $1`, id); err != nil {
			return err
		}
		return event(ctx, tx, id, by, "deleted", map[string]any{"before": declaration(old)})
	})
}

// ProductEvent is one change of a declaration.
type ProductEvent struct {
	At      time.Time       `json:"at" db:"at"`
	Subject string          `json:"subject" db:"subject"`
	Name    string          `json:"name" db:"name"`
	Action  string          `json:"action" db:"action"`
	Data    json.RawMessage `json:"data" db:"data"`
}

// ProductEvents returns the history of a declaration, the latest first.
func (s *Store) ProductEvents(ctx context.Context, id int64) ([]ProductEvent, error) {
	rows, err := s.pool.Query(ctx, `SELECT at, subject, name, action, data FROM product_events WHERE product_id = $1 ORDER BY at DESC, id DESC`, id)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowToStructByName[ProductEvent])
}

// NVDState is what is known of the CVE lookup of a product.
type NVDState struct {
	LastSuccess *time.Time
}

// NVDProduct returns the state of a product, zero if never looked up.
func (s *Store) NVDProduct(ctx context.Context, p nvd.Product) (NVDState, error) {
	var st NVDState
	err := s.pool.QueryRow(ctx, `SELECT last_success FROM nvd_products WHERE (part, vendor, product) = ($1, $2, $3)`, p.Part, p.Vendor, p.Product).Scan(&st.LastSuccess)
	if errors.Is(err, pgx.ErrNoRows) {
		return NVDState{}, nil
	}
	return st, err
}

// SaveNVD stores the CVEs of a product: all of them when full, else the
// changes since the last success. Rejected CVEs are removed.
func (s *Store) SaveNVD(ctx context.Context, p nvd.Product, cves []nvd.CVE, full bool, at time.Time) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO nvd_products (part, vendor, product, last_attempt, last_success, error) VALUES ($1, $2, $3, $4, $4, '')
			ON CONFLICT (part, vendor, product) DO UPDATE SET last_attempt = $4, last_success = $4, error = ''`, p.Part, p.Vendor, p.Product, at); err != nil {
			return err
		}
		if full {
			if _, err := tx.Exec(ctx, `DELETE FROM nvd_cves WHERE (part, vendor, product) = ($1, $2, $3)`, p.Part, p.Vendor, p.Product); err != nil {
				return err
			}
		}
		for _, c := range cves {
			var err error
			if c.Rejected {
				_, err = tx.Exec(ctx, `DELETE FROM nvd_cves WHERE (part, vendor, product, cve_id) = ($1, $2, $3, $4)`, p.Part, p.Vendor, p.Product, c.ID)
			} else {
				_, err = tx.Exec(ctx, `INSERT INTO nvd_cves (part, vendor, product, cve_id, title, severity, score, last_modified, configurations)
					VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
					ON CONFLICT (part, vendor, product, cve_id) DO UPDATE SET title = excluded.title, severity = excluded.severity,
						score = excluded.score, last_modified = excluded.last_modified, configurations = excluded.configurations`,
					p.Part, p.Vendor, p.Product, c.ID, c.Title, c.Severity, c.Score, c.LastModified, c.Config)
			}
			if err != nil {
				return err
			}
		}
		return nil
	})
}

// NVDFailed records a failed lookup; the last CVEs stay.
func (s *Store) NVDFailed(ctx context.Context, p nvd.Product, cause error, at time.Time) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO nvd_products (part, vendor, product, last_attempt, error) VALUES ($1, $2, $3, $4, $5)
		ON CONFLICT (part, vendor, product) DO UPDATE SET last_attempt = $4, error = $5`, p.Part, p.Vendor, p.Product, at, cause.Error())
	return err
}

// NVDCVEs returns the stored CVEs of a product.
func (s *Store) NVDCVEs(ctx context.Context, p nvd.Product) ([]nvd.CVE, error) {
	rows, err := s.pool.Query(ctx, `SELECT cve_id, title, severity, score, last_modified, configurations FROM nvd_cves
		WHERE (part, vendor, product) = ($1, $2, $3)`, p.Part, p.Vendor, p.Product)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (nvd.CVE, error) {
		var c nvd.CVE
		var conf []byte
		err := r.Scan(&c.ID, &c.Title, &c.Severity, &c.Score, &c.LastModified, &conf)
		c.Config = conf
		return c, err
	})
}

// DeclaredSourceID returns the source of declared products, created on first
// use with a token nobody knows.
func (s *Store) DeclaredSourceID(ctx context.Context) (int64, error) {
	var id int64
	err := s.pool.QueryRow(ctx, `SELECT id FROM sources WHERE name = $1`, DeclaredSource).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := s.SetSource(ctx, DeclaredSource, ""); err != nil {
			return 0, err
		}
		return s.DeclaredSourceID(ctx)
	}
	return id, err
}

// IngestDeclared applies the report of the declared products. Unlike a
// connector, it may be empty: deleting the last declaration is legitimate.
func (s *Store) IngestDeclared(ctx context.Context, r *ingest.Report) (Result, error) {
	id, err := s.DeclaredSourceID(ctx)
	if err != nil {
		return Result{}, err
	}
	return s.ingest(ctx, id, r, true)
}

// WithProductLock runs f unless another replica is refreshing the products.
func (s *Store) WithProductLock(ctx context.Context, f func() error) (bool, error) {
	conn, err := s.pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	var ok bool
	if err := conn.QueryRow(ctx, `SELECT pg_try_advisory_lock(7265419)`).Scan(&ok); err != nil || !ok {
		return false, err
	}
	defer conn.Exec(context.Background(), `SELECT pg_advisory_unlock(7265419)`)
	return true, f()
}

// SeeProducts records that running components hold these products.
func (s *Store) SeeProducts(ctx context.Context, ps []nvd.Product, at time.Time) error {
	for _, p := range ps {
		if _, err := s.pool.Exec(ctx, `INSERT INTO recognized_products (part, vendor, product, last_seen) VALUES ($1, $2, $3, $4)
			ON CONFLICT (part, vendor, product) DO UPDATE SET last_seen = greatest(recognized_products.last_seen, $4)`,
			p.Part, p.Vendor, p.Product, at); err != nil {
			return err
		}
	}
	return nil
}

// RecognizedProducts returns the products seen running since a time.
func (s *Store) RecognizedProducts(ctx context.Context, since time.Time) ([]nvd.Product, error) {
	rows, err := s.pool.Query(ctx, `SELECT part, vendor, product FROM recognized_products WHERE last_seen >= $1 ORDER BY 1, 2, 3`, since)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(r pgx.CollectableRow) (nvd.Product, error) {
		var p nvd.Product
		return p, r.Scan(&p.Part, &p.Vendor, &p.Product)
	})
}
