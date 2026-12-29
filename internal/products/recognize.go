package products

import (
	"context"
	"sort"
	"time"

	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/nvd"
)

// wanted is a product found in a component, and how to match its CVEs.
type wanted struct {
	name     string
	products []nvd.Product
	version  string
	edition  string
	scanned  bool
	at       *time.Time
}

// Recognize adds to each component of a report a target for every product it
// runs, recognized from an image by the catalogue or named by the component,
// with the CVEs NVD gives for its version. A product whose CVEs were never
// fetched gets no target yet: it is fetched soon, and shows from the next
// report on. Scanners rarely see these CVEs, which concern the application
// itself rather than the packages of its image.
func (s *Service) Recognize(ctx context.Context, r *ingest.Report) error {
	if s == nil || r.Status != ingest.Success {
		return nil
	}
	now := time.Now().UTC()
	var all []nvd.Product
	type state struct {
		known bool
		at    *time.Time
		cves  []nvd.CVE
	}
	states := map[nvd.Product]*state{}
	lookup := func(k nvd.Product) (*state, error) {
		if st, ok := states[k]; ok {
			return st, nil
		}
		st := &state{}
		states[k] = st
		all = append(all, k)
		n, err := s.Store.NVDProduct(ctx, k)
		if err != nil || n.LastSuccess == nil {
			return st, err
		}
		st.known, st.at = true, n.LastSuccess
		st.cves, err = s.Store.NVDCVEs(ctx, k)
		return st, err
	}
	missing := false
	for ci := range r.Components {
		c := &r.Components[ci]
		var ws []wanted
		names := map[string]bool{}
		for _, t := range c.Targets {
			names[t.Name] = true
			if s.Catalogue == nil || t.Product != "" {
				continue
			}
			if m, ok := s.Catalogue.Match(t.Version); ok {
				ws = append(ws, wanted{name: m.Entry.Name, products: m.Entry.products, version: m.Version, edition: m.Edition})
			}
		}
		for _, p := range c.Products {
			k, err := ParseProduct(p.Product)
			if err != nil || p.Version == "" {
				s.Log.Warn("product named by a component", "component", c.Key, "product", p.Product, "error", err)
				continue
			}
			ws = append(ws, wanted{name: k.Vendor + ":" + k.Product, products: []nvd.Product{k}, version: p.Version})
		}
		for _, w := range ws {
			if names[w.name] {
				continue
			}
			names[w.name] = true
			t := ingest.Target{Name: w.name, Version: w.version, Product: w.products[0].Part + ":" + w.products[0].Vendor + ":" + w.products[0].Product}
			ready, verified := false, true
			hits := map[string]ingest.Finding{}
			for _, k := range w.products {
				st, err := lookup(k)
				if err != nil {
					return err
				}
				if !st.known {
					missing = true
					continue
				}
				ready = true
				if now.Sub(*st.at) > recognizedMaxAge {
					verified = false
				}
				if t.ScannedAt == nil || st.at.Before(*t.ScannedAt) {
					t.ScannedAt = st.at
				}
				for _, cv := range st.cves {
					if _, dup := hits[cv.ID]; dup {
						continue
					}
					if hit, fixed := nvd.Affects(cv.Config, k, w.version, w.edition); hit {
						hits[cv.ID] = ingest.Finding{
							Vulnerability: cv.ID, Package: k.Product, Installed: w.version, Fixed: fixed,
							Severity: cv.Severity, Score: cv.Score, Title: cv.Title, Link: "https://nvd.nist.gov/vuln/detail/" + cv.ID,
						}
					}
				}
			}
			if !ready {
				continue
			}
			t.Scanned = verified
			for _, f := range hits {
				t.Findings = append(t.Findings, f)
			}
			sort.Slice(t.Findings, func(i, j int) bool { return t.Findings[i].Vulnerability < t.Findings[j].Vulnerability })
			c.Targets = append(c.Targets, t)
		}
	}
	if err := s.Store.SeeProducts(ctx, all, now); err != nil {
		return err
	}
	if missing {
		s.Changed()
	}
	return nil
}
