// Package products turns the declared products into a report of the
// "declared" source, with the CVEs NVD gives for each declared version.
package products

import (
	"context"
	"fmt"
	"log/slog"
	"sort"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/nvd"
	"github.com/bananaops/patchscape/internal/store"
)

// Refresh periods of the CVEs of a product.
const (
	fresh     = 20 * time.Hour       // asked again after this
	changeMax = 110 * 24 * time.Hour // beyond, NVD refuses a change query: ask for all
	// A recognized product counts as verified while its CVEs are this recent,
	// and is still looked up this long after a component last ran it.
	recognizedMaxAge = 7 * 24 * time.Hour
)

// Service refreshes the declared products.
type Service struct {
	Store *store.Store
	NVD   *nvd.Client
	Log   *slog.Logger
	// MaxAge is how long a declaration stays verified after a person
	// confirmed it. Zero: forever.
	MaxAge time.Duration
	// Catalogue recognizes products in images. Nil: none.
	Catalogue *Catalogue
	kick      chan struct{}
}

// New returns a service.
func New(s *store.Store, c *nvd.Client, log *slog.Logger, maxAge time.Duration) *Service {
	return &Service{Store: s, NVD: c, Log: log, MaxAge: maxAge, kick: make(chan struct{}, 1)}
}

// Changed asks for a refresh soon, without waiting for it.
func (s *Service) Changed() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Search looks up product names in the CPE dictionary.
func (s *Service) Search(ctx context.Context, words string) ([]nvd.Name, error) {
	return s.NVD.Search(ctx, words)
}

// Run refreshes at start, after each change, and every few hours.
func (s *Service) Run(ctx context.Context) {
	tick := time.NewTicker(4 * time.Hour)
	defer tick.Stop()
	for {
		if _, err := s.Store.WithProductLock(ctx, func() error { return s.Refresh(ctx) }); err != nil && ctx.Err() == nil {
			s.Log.Error("declared products", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-s.kick:
		case <-tick.C:
		}
	}
}

// Refresh looks up the CVEs of products that need it, then sends the report.
func (s *Service) Refresh(ctx context.Context) error {
	list, err := s.Store.Products(ctx)
	if err != nil {
		return err
	}
	now := time.Now().UTC()
	seen, err := s.Store.RecognizedProducts(ctx, now.Add(-recognizedMaxAge))
	if err != nil {
		return err
	}
	keys := seen
	for _, p := range list {
		keys = append(keys, p.Key())
	}
	known := map[nvd.Product]bool{}
	for _, k := range keys {
		if _, done := known[k]; done {
			continue
		}
		st, err := s.Store.NVDProduct(ctx, k)
		if err != nil {
			return err
		}
		known[k] = st.LastSuccess != nil
		if st.LastSuccess != nil && now.Sub(*st.LastSuccess) < fresh {
			continue
		}
		var since *time.Time
		if st.LastSuccess != nil && now.Sub(*st.LastSuccess) < changeMax {
			t := st.LastSuccess.Add(-time.Hour)
			since = &t
		}
		cves, err := s.NVD.CVEs(ctx, k, since)
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			s.Log.Warn("NVD", "product", k.Match(), "error", err)
			if err := s.Store.NVDFailed(ctx, k, err, now); err != nil {
				return err
			}
			continue
		}
		if err := s.Store.SaveNVD(ctx, k, cves, since == nil, now); err != nil {
			return err
		}
		known[k] = true
		s.Log.Info("NVD", "product", k.Match(), "cves", len(cves), "full", since == nil)
	}

	r := &ingest.Report{StartedAt: now, Status: ingest.Success}
	cache := map[nvd.Product][]nvd.CVE{}
	for _, p := range list {
		k := p.Key()
		t := ingest.Target{Name: k.Vendor + ":" + k.Product, Version: p.Version, EndOfSupport: p.EndOfSupport, Product: k.Part + ":" + k.Vendor + ":" + k.Product}
		// A declared version counts as scanned while NVD answered for it and
		// a person confirmed it recently enough.
		if known[k] && (s.MaxAge <= 0 || now.Sub(p.ConfirmedAt) <= s.MaxAge) {
			cves, ok := cache[k]
			if !ok {
				if cves, err = s.Store.NVDCVEs(ctx, k); err != nil {
					return err
				}
				cache[k] = cves
			}
			at := p.ConfirmedAt
			t.Scanned, t.ScannedAt = true, &at
			for _, c := range cves {
				if hit, fixed := nvd.Affects(c.Config, k, p.Version, ""); hit {
					t.Findings = append(t.Findings, ingest.Finding{
						Vulnerability: c.ID, Package: k.Product, Installed: p.Version, Fixed: fixed,
						Severity: c.Severity, Score: c.Score, Title: c.Title, Link: "https://nvd.nist.gov/vuln/detail/" + c.ID,
					})
				}
			}
			sort.Slice(t.Findings, func(i, j int) bool { return t.Findings[i].Vulnerability < t.Findings[j].Vulnerability })
		}
		exposure := p.Exposure
		var via []string
		if exposure == ingest.Exposed || exposure == ingest.Internal {
			via = []string{fmt.Sprintf("declared by %s", strings.TrimSpace(p.ConfirmedBy))}
		}
		r.Components = append(r.Components, ingest.Component{
			Key: fmt.Sprintf("product/%d", p.ID), Name: p.Name, Kind: "Product", Location: p.Location,
			Exposure: exposure, ExposedBy: via, Targets: []ingest.Target{t},
		})
	}
	r.FinishedAt = time.Now().UTC()
	if err := r.Validate(); err != nil {
		return err
	}
	res, err := s.Store.IngestDeclared(ctx, r)
	if err != nil {
		return err
	}
	s.Log.Info("declared products", "products", len(list), "opened", res.Opened, "reopened", res.Reopened, "closed", res.Closed)
	return nil
}
