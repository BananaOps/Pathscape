package api

import (
	"context"
	"errors"
	"sort"
	"sync"
	"time"

	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
)

// contextOf returns what is known of a component. Exposure comes from the
// source; criticality from people.
func contextOf(exposure string, reached, critical, endOfSupport bool) triage.Context {
	x := exposure
	if x != triage.Exposed && x != triage.Internal {
		x = triage.Unknown
	}
	return triage.Context{Exposure: x, Reached: reached, Critical: critical, EndOfSupport: endOfSupport}
}

func (a *server) components(ctx context.Context) ([]store.Component, error) {
	return remember(ctx, a, "components", a.workComponents)
}

func (a *server) workComponents(ctx context.Context) ([]store.Component, error) {
	var (
		list                []store.Component
		facts               []store.Facts
		fixes               map[int64][]store.ProductFix
		err, errFacts, errX error
		wg                  sync.WaitGroup
	)
	wg.Go(func() { facts, errFacts = a.store.OpenFacts(ctx) })
	wg.Go(func() { fixes, errX = a.productFixes(ctx) })
	list, err = a.store.Components(ctx)
	wg.Wait()
	if err := errors.Join(err, errFacts, errX); err != nil {
		return nil, err
	}
	type agg struct {
		d        triage.Decision
		deadline *time.Time
		kev      int
		accepted int
		levels   map[string]int
		exposure string
		reached  bool
		critical bool
	}
	by := make(map[int64]*agg, len(list))
	for i := range list {
		c := &list[i]
		by[c.ID] = &agg{d: a.rules.Component(contextOf(c.Exposure, c.Reached, c.BusinessCritical, c.EndOfSupport)), levels: map[string]int{}, exposure: c.Exposure, reached: c.Reached, critical: c.BusinessCritical}
	}
	for _, f := range facts {
		g := by[f.ComponentID]
		if g == nil {
			continue
		}
		d := a.rules.Finding(triage.Facts{KEV: f.KEV, EPSS: f.EPSS, Fixable: f.Fixable, Accepted: f.Accepted}, contextOf(g.exposure, g.reached, g.critical, false))
		g.d = triage.Worse(g.d, d)
		g.levels[d.Level.String()]++
		if f.Accepted {
			g.accepted++
		} else if f.KEV {
			g.kev++
		}
		if dl := a.rules.Deadline(d.Level, triage.Since(f.OpenedAt, f.KEVAdded)); dl != nil && (g.deadline == nil || dl.Before(*g.deadline)) {
			g.deadline = dl
		}
	}
	for i := range list {
		c, g := &list[i], by[list[i].ID]
		c.ProductFixes = fixes[c.ID]
		if c.ProductFixes == nil {
			c.ProductFixes = []store.ProductFix{}
		}
		c.Level, c.Reasons, c.Deadline, c.KEV, c.Accepted, c.Levels = g.d.Level.String(), g.d.Reasons, g.deadline, g.kev, g.accepted, g.levels
		if c.Reasons == nil {
			c.Reasons = []string{}
		}
	}
	rank := func(c *store.Component) int { l, _ := levelIndex(c.Level); return l }
	sort.SliceStable(list, func(i, j int) bool {
		a, b := &list[i], &list[j]
		if rank(a) != rank(b) {
			return rank(a) < rank(b)
		}
		if a.KEV != b.KEV {
			return a.KEV > b.KEV
		}
		return a.Critical > b.Critical
	})
	return list, nil
}

func levelIndex(name string) (int, bool) {
	for l := triage.Urgent; l <= triage.None; l++ {
		if l.String() == name {
			return int(l), true
		}
	}
	return int(triage.None), false
}

func (a *server) decideFindings(list []store.Finding) []store.Finding {
	for i := range list {
		f := &list[i]
		d := a.rules.Finding(triage.Facts{KEV: f.KEV, EPSS: f.EPSS, Fixable: f.Fixed != "", Accepted: f.AcceptanceID != nil}, contextOf(f.Exposure, f.Reached, f.Critical, f.EndOfSupport))
		f.Level, f.Reasons, f.Deadline = d.Level.String(), d.Reasons, a.rules.Deadline(d.Level, triage.Since(f.OpenedAt, f.KEVAdded))
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, _ := levelIndex(list[i].Level)
		b, _ := levelIndex(list[j].Level)
		return a < b
	})
	return list
}

func (a *server) vulnerabilities(ctx context.Context) ([]store.Vulnerability, error) {
	return remember(ctx, a, "vulnerabilities", a.workVulnerabilities)
}

func (a *server) workVulnerabilities(ctx context.Context) ([]store.Vulnerability, error) {
	list, err := a.store.Vulnerabilities(ctx)
	if err != nil {
		return nil, err
	}
	for i := range list {
		v := &list[i]
		d := a.rules.Finding(triage.Facts{KEV: v.KEV, EPSS: v.EPSS, Fixable: v.Fixable, Accepted: v.Accepted}, contextOf(v.Exposure, v.Reached, v.Critical, false))
		v.Level, v.Reasons = d.Level.String(), d.Reasons
	}
	sort.SliceStable(list, func(i, j int) bool {
		a, _ := levelIndex(list[i].Level)
		b, _ := levelIndex(list[j].Level)
		return a < b
	})
	return list, nil
}
