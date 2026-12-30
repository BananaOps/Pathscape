package api

import (
	"context"
	"net/http"
	"sort"
	"time"

	"github.com/bananaops/patchscape/internal/digest"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
)

// Digest computes the weekly summary, as GET /api/v1/digest shows it.
func Digest(ctx context.Context, s *store.Store, rules triage.Rules, publicURL string) (digest.Summary, error) {
	return (&server{store: s, rules: rules}).digest(ctx, publicURL)
}

func (a *server) digest(ctx context.Context, publicURL string) (digest.Summary, error) {
	now := time.Now()
	out := digest.Summary{At: now, Levels: map[string]int{}, Top: []digest.Item{}, URL: publicURL}
	list, err := a.components(ctx)
	if err != nil {
		return out, err
	}
	var hot []store.Component
	for _, c := range list {
		out.Levels[c.Level]++
		if c.Deadline != nil && c.Deadline.Before(now) {
			out.Overdue++
		}
		if c.EndOfSupport {
			out.EndOfSupport++
		}
		if c.Level == "urgent" || c.Level == "high" {
			hot = append(hot, c)
		}
	}
	// Most pressing first: level, then deadline, then exploited flaws.
	sort.SliceStable(hot, func(i, j int) bool {
		a, b := hot[i], hot[j]
		x, _ := levelIndex(a.Level)
		y, _ := levelIndex(b.Level)
		if x != y {
			return x < y
		}
		if (a.Deadline == nil) != (b.Deadline == nil) {
			return a.Deadline != nil
		}
		if a.Deadline != nil && !a.Deadline.Equal(*b.Deadline) {
			return a.Deadline.Before(*b.Deadline)
		}
		return a.KEV > b.KEV
	})
	for _, c := range hot[:min(5, len(hot))] {
		it := digest.Item{ID: c.ID, Name: c.Name, Source: c.Source, Location: c.Location, Level: c.Level, KEV: c.KEV,
			CVEs: c.Critical + c.High + c.Medium + c.Low + c.Unknown, Deadline: c.Deadline, Fixes: []string{}}
		for _, f := range c.ProductFixes {
			if to := f.Advice(); to != "" {
				it.Fixes = append(it.Fixes, f.Name+" "+f.Version+" → "+to)
			}
		}
		out.Top = append(out.Top, it)
	}
	fresh, err := a.store.FindingsSince(ctx, now.AddDate(0, 0, -7))
	if err != nil {
		return out, err
	}
	for _, f := range a.decideFindings(fresh) {
		switch f.Level {
		case "urgent":
			out.NewUrgent++
		case "high":
			out.NewHigh++
		}
	}
	return out, nil
}

func (a *server) digestRoutes(mux *http.ServeMux, publicURL string) {
	mux.HandleFunc("GET /api/v1/digest", a.read(func(r *http.Request) (any, error) {
		s, err := a.digest(r.Context(), publicURL)
		if err != nil {
			return nil, err
		}
		return struct {
			digest.Summary
			Text string `json:"text"`
		}{s, s.Plain()}, nil
	}))
}
