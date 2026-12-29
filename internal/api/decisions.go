package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
)

// Accepting a risk is a decision of security, not of those who fix, and
// never of an assistant.
var accepters = []string{auth.Security, auth.Admin}

var errAccept = badRole("only the roles security and admin can accept a risk")

func (a *server) decisionRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/recent", a.read(func(r *http.Request) (any, error) { return a.recent(r.Context(), r) }))
	mux.HandleFunc("GET /api/v1/acceptances", a.read(func(r *http.Request) (any, error) { return a.store.Acceptances(r.Context()) }))
	mux.HandleFunc("POST /api/v1/acceptances", a.only(accepters, errAccept, a.accept))
	mux.HandleFunc("POST /api/v1/acceptances/{id}/revoke", a.only(accepters, errAccept, func(r *http.Request, by store.Author) (any, error) {
		id, err := pathID(r)
		if err != nil {
			return nil, err
		}
		if err := a.store.Revoke(r.Context(), id, by); err != nil {
			return nil, err
		}
		a.log.Info("acceptance revoked", "id", id, "by", by.Subject)
		return map[string]bool{"revoked": true}, nil
	}))
}

func (a *server) accept(r *http.Request, by store.Author) (any, error) {
	if by.Via != "" {
		return nil, errAccept
	}
	var in struct {
		Findings []int64   `json:"findings"`
		Reason   string    `json:"reason"`
		Until    time.Time `json:"until"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 256<<10)).Decode(&in); err != nil {
		return nil, badRequest{errors.New("invalid body: " + err.Error())}
	}
	slices.Sort(in.Findings)
	in.Findings, in.Reason = slices.Compact(in.Findings), strings.TrimSpace(in.Reason)
	latest := time.Now().Add(a.rules.AcceptMax.Duration)
	switch {
	case len(in.Findings) == 0 || len(in.Findings) > maxTicketFindings:
		return nil, badRequest{errors.New("give between 1 and " + strconv.Itoa(maxTicketFindings) + " findings")}
	case in.Reason == "" || len(in.Reason) > 2000:
		return nil, badRequest{errors.New("a reason is required, at most 2000 characters")}
	case !in.Until.After(time.Now()):
		return nil, badRequest{errors.New("the end date must be in the future")}
	case in.Until.After(latest):
		return nil, badRequest{errors.New("the end date must be before " + latest.Format(time.DateOnly))}
	}
	id, err := a.store.Accept(r.Context(), in.Findings, in.Reason, in.Until, by)
	switch {
	case errors.Is(err, store.ErrAccepted):
		return nil, badRequest{err}
	case errors.Is(err, store.ErrNotFound):
		return nil, badRequest{errors.New("these findings are closed already")}
	case err != nil:
		return nil, err
	}
	a.log.Info("risk accepted", "id", id, "findings", len(in.Findings), "until", in.Until, "by", by.Subject)
	return map[string]int64{"id": id}, nil
}

// RecentUse is a component a recent risk reaches.
type RecentUse struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	Location string `json:"location"`
	Source   string `json:"source"`
}

// RecentRisk is a CVE found lately, or known as exploited lately.
type RecentRisk struct {
	ID       string     `json:"id"`
	Title    string     `json:"title"`
	Level    string     `json:"level"`
	Deadline *time.Time `json:"deadline"`
	KEV      bool       `json:"kev"`
	EPSS     *float64   `json:"epss"`
	Fixable  bool       `json:"fixable"`
	// Exploited: found before, its exploitation is what is new.
	Exploited  bool        `json:"exploited"`
	Day        string      `json:"day"`
	Components []RecentUse `json:"components"`
	// How many of these components are in a ticket, or accepted.
	Ticketed int `json:"ticketed"`
	Accepted int `json:"accepted"`
	at       time.Time
}

// RecentRisks is a page of them. Total counts what the filters keep, First
// what they hide because it came with the first inventory of a source.
type RecentRisks struct {
	List  []*RecentRisk `json:"list"`
	Total int           `json:"total"`
	First int           `json:"first"`
}

const maxRecent, maxRecentDays = 200, 90

// recent takes days (7), level (the least urgent one to show), open=1 to
// leave out what is in a ticket or accepted, and first=1 to include the first
// inventory of each source.
func (a *server) recent(ctx context.Context, r *http.Request) (RecentRisks, error) {
	q, out := r.URL.Query(), RecentRisks{List: []*RecentRisk{}}
	days := 7
	if s := q.Get("days"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > maxRecentDays {
			return out, badRequest{fmt.Errorf("days: between 1 and %d", maxRecentDays)}
		}
		days = n
	}
	least := int(triage.None)
	if s := q.Get("level"); s != "" {
		n, ok := levelIndex(s)
		if !ok {
			return out, badRequest{errors.New("level: urgent, high, planned or watch")}
		}
		least = n
	}
	// One list for the longest time, whatever the number of days asked for.
	rows, err := remember(ctx, a, "recent", func(ctx context.Context) ([]store.Recent, error) {
		return a.store.RecentFindings(ctx, time.Now().AddDate(0, 0, -maxRecentDays), a.rules.FirstInventory.Duration)
	})
	if err != nil {
		return out, err
	}
	by, first := map[string]*RecentRisk{}, map[string]bool{}
	since, open := time.Now().AddDate(0, 0, -days), q.Get("open") == "1"
	for _, f := range rows {
		known := triage.Since(f.OpenedAt, f.KEVAdded)
		if known.Before(since) {
			continue
		}
		if open && (f.Accepted || f.Ticketed) {
			continue
		}
		d := a.rules.Finding(triage.Facts{KEV: f.KEV, EPSS: f.EPSS, Fixable: f.Fixable, Accepted: f.Accepted}, contextOf(f.Exposure, f.Reached, f.Critical, false))
		if int(d.Level) > least {
			continue
		}
		if f.First && q.Get("first") != "1" {
			first[f.Vulnerability] = true
			continue
		}
		x := by[f.Vulnerability]
		if x == nil {
			x = &RecentRisk{ID: f.Vulnerability, Title: f.Title, KEV: f.KEV, EPSS: f.EPSS, Exploited: true, at: known}
			by[x.ID] = x
			out.List = append(out.List, x)
		}
		x.Level = worse(x.Level, d.Level.String())
		if dl := a.rules.Deadline(d.Level, known); dl != nil && (x.Deadline == nil || dl.Before(*x.Deadline)) {
			x.Deadline = dl
		}
		x.Fixable = x.Fixable || f.Fixable
		x.Exploited = x.Exploited && known.After(f.OpenedAt)
		if known.After(x.at) {
			x.at = known
		}
		x.Components = append(x.Components, RecentUse{f.ComponentID, f.Component, f.Location, f.Source})
		if f.Ticketed {
			x.Ticketed++
		}
		if f.Accepted {
			x.Accepted++
		}
	}
	for _, x := range out.List {
		x.Day = x.at.UTC().Format(time.DateOnly)
	}
	// The last day first, and within a day the most pressing first.
	sort.SliceStable(out.List, func(i, j int) bool {
		x, y := out.List[i], out.List[j]
		if x.Day != y.Day {
			return x.Day > y.Day
		}
		k, _ := levelIndex(x.Level)
		l, _ := levelIndex(y.Level)
		if k != l {
			return k < l
		}
		return len(x.Components) > len(y.Components)
	})
	out.Total, out.First = len(out.List), len(first)
	out.List = out.List[:min(len(out.List), maxRecent)]
	return out, nil
}
