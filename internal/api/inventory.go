package api

import (
	"context"
	"sort"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/nvd"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
)

// ProductUse is a component that runs a version of a product.
type ProductUse struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Location string `json:"location"`
	Source   string `json:"source"`
	Exposure string `json:"exposure"`
	Verified bool   `json:"verified"`
}

// ProductCVE is an open CVE of a version of a product.
type ProductCVE struct {
	ID         string   `json:"id"`
	Title      string   `json:"title"`
	Severity   string   `json:"severity"`
	Score      *float64 `json:"score"`
	Fixed      string   `json:"fixed"`
	KEV        bool     `json:"kev"`
	EPSS       *float64 `json:"epss"`
	Level      string   `json:"level"`
	Components int      `json:"components"`
}

// ProductVersion is one version of a product in service.
type ProductVersion struct {
	Version string `json:"version"`
	// Fix is the first version that closes every open CVE that has a fix;
	// Unfixed counts those without one.
	Fix     string `json:"fix"`
	Fixable int    `json:"fixable"`
	Unfixed int    `json:"unfixed"`
	Level   string `json:"level"`
	// Support, from endoflife.date: the cycle, the date its support ends and
	// its latest version. Unknown when endoflife.date does not list it.
	Release      string     `json:"release,omitempty"`
	EOLFrom      *time.Time `json:"eolFrom,omitempty"`
	Latest       string     `json:"latest,omitempty"`
	EndOfSupport bool       `json:"endOfSupport"`
	// Upgrade is where to go when this support is over, or ends soon.
	Upgrade *store.Upgrade `json:"upgrade,omitempty"`
	eol     string
	Uses    []ProductUse `json:"uses"`
	CVEs    []ProductCVE `json:"cves"`
}

// InventoryProduct is a product in service: recognized in images, or
// declared by a person.
type InventoryProduct struct {
	Product    string           `json:"product"` // part:vendor:product
	Name       string           `json:"name"`
	Declared   bool             `json:"declared"`
	Recognized bool             `json:"recognized"`
	Level      string           `json:"level"`
	Components int              `json:"components"`
	CVEs       int              `json:"cves"`
	Versions   []ProductVersion `json:"versions"`
}

// fixOf returns the first version that fixes all the given fixed versions:
// the highest of them.
func fixOf(fixed []string) string {
	best := ""
	for _, f := range fixed {
		if f != "" && (best == "" || nvd.Compare(f, best) > 0) {
			best = f
		}
	}
	return best
}

// title makes a name of a CPE product: "nexus_repository_manager" gives
// "Nexus Repository Manager".
func title(product string) string {
	f := strings.Split(product, ":")
	words := strings.Fields(strings.NewReplacer("_", " ", "-", " ").Replace(f[len(f)-1]))
	for i, w := range words {
		words[i] = strings.ToUpper(w[:1]) + w[1:]
	}
	return strings.Join(words, " ")
}

func worse(a, b string) string {
	if a == "" {
		return b
	}
	x, _ := levelIndex(a)
	y, _ := levelIndex(b)
	if y < x {
		return b
	}
	return a
}

// inventory groups the products in service by product and version.
func (a *server) inventory(ctx context.Context) ([]InventoryProduct, error) {
	return remember(ctx, a, "inventory", a.workInventory)
}

func (a *server) workInventory(ctx context.Context) ([]InventoryProduct, error) {
	targets, err := a.store.ProductTargets(ctx)
	if err != nil {
		return nil, err
	}
	fs, err := a.store.ProductFindings(ctx)
	if err != nil {
		return nil, err
	}
	fs = a.decideFindings(fs)
	list, err := a.store.Branches(ctx)
	if err != nil {
		return nil, err
	}
	branches := map[string][]store.Branch{}
	for _, b := range list {
		branches[b.CPE] = append(branches[b.CPE], b)
	}

	type key struct{ product, version string }
	type use struct {
		comp    int64
		product string
	}
	versionOf := map[use]string{}
	products := map[string]*InventoryProduct{}
	versions := map[key]*ProductVersion{}
	var order []string
	for _, t := range targets {
		p := products[t.Product]
		if p == nil {
			p = &InventoryProduct{Product: t.Product, Level: triage.None.String()}
			products[t.Product] = p
			order = append(order, t.Product)
		}
		if t.Source == store.DeclaredSource {
			p.Declared = true
		} else {
			p.Recognized = true
		}
		// The catalogue's name beats one made from the CPE.
		if !strings.Contains(t.Name, ":") && t.Source != store.DeclaredSource {
			p.Name = t.Name
		} else if p.Name == "" {
			p.Name = title(t.Product)
		}
		k := key{t.Product, t.Version}
		v := versions[k]
		if v == nil {
			v = &ProductVersion{Version: t.Version, Level: triage.None.String(), Uses: []ProductUse{}, CVEs: []ProductCVE{}}
			versions[k] = v
		}
		if t.Release != nil {
			v.Release, v.EOLFrom, v.eol = *t.Release, t.EOLFrom, *t.EOLProduct
		}
		if t.Latest != nil {
			v.Latest = *t.Latest
		}
		v.EndOfSupport = v.EndOfSupport || t.EndOfSupport
		// Past its support, it has a level even with no CVE, as its component.
		v.Level = worse(v.Level, a.rules.Component(contextOf(t.Exposure, t.Reached, t.Critical, t.EndOfSupport)).Level.String())
		comp := t.Component
		v.Uses = append(v.Uses, ProductUse{ID: t.ComponentID, Name: comp, Kind: t.Kind, Location: t.Location, Source: t.Source, Exposure: t.Exposure, Verified: t.Verified})
		versionOf[use{t.ComponentID, t.Product}] = t.Version
	}

	cves := map[key]map[string]*ProductCVE{}
	for _, f := range fs {
		ver, ok := versionOf[use{f.ComponentID, f.Product}]
		if !ok {
			continue
		}
		k := key{f.Product, ver}
		m := cves[k]
		if m == nil {
			m = map[string]*ProductCVE{}
			cves[k] = m
		}
		c := m[f.Vulnerability]
		if c == nil {
			c = &ProductCVE{ID: f.Vulnerability, Title: f.Title, Severity: f.Severity, Score: f.Score, Fixed: f.Fixed, KEV: f.KEV, EPSS: f.EPSS}
			m[f.Vulnerability] = c
		}
		c.Level = worse(c.Level, f.Level)
		c.Components++
	}

	out := make([]InventoryProduct, 0, len(order))
	for _, id := range order {
		p := products[id]
		seen := map[int64]bool{}
		all := map[string]bool{}
		for k, v := range versions {
			if k.product != id {
				continue
			}
			var fixed []string
			for _, c := range cves[k] {
				v.CVEs = append(v.CVEs, *c)
				v.Level = worse(v.Level, c.Level)
				all[c.ID] = true
				if c.Fixed != "" {
					fixed = append(fixed, c.Fixed)
					v.Fixable++
				} else {
					v.Unfixed++
				}
			}
			v.Fix = fixOf(fixed)
			v.Upgrade = upgradeOf(v, v.eol, branches[id], a.rules.SupportWarning.Duration, time.Now())
			sort.Slice(v.CVEs, func(i, j int) bool {
				a, _ := levelIndex(v.CVEs[i].Level)
				b, _ := levelIndex(v.CVEs[j].Level)
				if a != b {
					return a < b
				}
				return v.CVEs[i].ID > v.CVEs[j].ID
			})
			for _, u := range v.Uses {
				seen[u.ID] = true
			}
			p.Level = worse(p.Level, v.Level)
			p.Versions = append(p.Versions, *v)
		}
		sort.Slice(p.Versions, func(i, j int) bool { return nvd.Compare(p.Versions[i].Version, p.Versions[j].Version) > 0 })
		p.Components, p.CVEs = len(seen), len(all)
		out = append(out, *p)
	}
	sort.SliceStable(out, func(i, j int) bool {
		a, _ := levelIndex(out[i].Level)
		b, _ := levelIndex(out[j].Level)
		if a != b {
			return a < b
		}
		if out[i].CVEs != out[j].CVEs {
			return out[i].CVEs > out[j].CVEs
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

// productFixes returns, for each component, its products and the version
// that closes their CVEs.
func (a *server) productFixes(ctx context.Context) (map[int64][]store.ProductFix, error) {
	inv, err := a.inventory(ctx)
	if err != nil {
		return nil, err
	}
	out := map[int64][]store.ProductFix{}
	for _, p := range inv {
		for _, v := range p.Versions {
			for _, u := range v.Uses {
				out[u.ID] = append(out[u.ID], store.ProductFix{Name: p.Name, Product: p.Product, Version: v.Version, Fix: v.Fix, CVEs: len(v.CVEs), Unfixed: v.Unfixed,
					EndOfSupport: v.EndOfSupport, EOLFrom: v.EOLFrom, Latest: v.Latest, Upgrade: v.Upgrade})
			}
		}
	}
	return out, nil
}
