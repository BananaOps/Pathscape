package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
)

// HistoryPoint counts the CVEs open at the end of a day, a week or a month;
// the last one is now. A CVE counts once, at its worst level.
type HistoryPoint struct {
	// First and last day, included, in UTC.
	From   string         `json:"from"`
	To     string         `json:"to"`
	Levels map[string]int `json:"levels"`
	Total  int            `json:"total"`
	// CVEs that were not open at the end of the period before, and those
	// that no longer are. Zero for the first point, which has none before.
	Opened int `json:"opened"`
	Closed int `json:"closed"`
	// Sources whose first report came in this period: their CVEs are new to
	// Patchscape only.
	Joined []string `json:"joined"`
}

// How many periods each step shows: the longest spans less than historyKept.
var historySteps = map[string]int{"day": 30, "week": 13, "month": 12}

const historyKept = 400 * 24 * time.Hour

func (a *server) historyRoutes(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/history", a.read(func(r *http.Request) (any, error) {
		q := r.URL.Query()
		step := q.Get("step")
		if step == "" {
			step = "day"
		}
		if historySteps[step] == 0 {
			return nil, badRequest{errors.New("step must be day, week or month")}
		}
		// Kept whole, and cut at each request: the periods move with the clock.
		facts, err := remember(r.Context(), a, "history", a.workHistory)
		if err != nil {
			return nil, err
		}
		return facts.points(step, q.Get("source"), q.Get("location"), time.Now()), nil
	}))
}

type opening struct {
	vulnerability, source, location string
	level                           triage.Level
	from                            time.Time
	until                           *time.Time
}

type history struct {
	openings []opening
	firsts   []store.FirstReport
}

func (a *server) workHistory(ctx context.Context) (*history, error) {
	list, err := a.store.Openings(ctx, time.Now().Add(-historyKept))
	if err != nil {
		return nil, err
	}
	firsts, err := a.store.FirstReports(ctx)
	if err != nil {
		return nil, err
	}
	h := &history{openings: make([]opening, len(list)), firsts: firsts}
	for i, o := range list {
		d := a.rules.Finding(triage.Facts{KEV: o.KEV, EPSS: o.EPSS, Fixable: o.Fixable, Accepted: o.Accepted}, contextOf(o.Exposure, o.Reached, o.Critical, false))
		h.openings[i] = opening{o.Vulnerability, o.Source, o.Location, d.Level, o.From, o.Until}
	}
	return h, nil
}

// periods returns the starts of the last n periods, then the end of the last.
func periods(step string, now time.Time) []time.Time {
	n := historySteps[step]
	y, m, d := now.UTC().Date()
	at := make([]time.Time, n+1)
	for i := range at {
		back := n - 1 - i
		switch step {
		case "month":
			at[i] = time.Date(y, m-time.Month(back), 1, 0, 0, 0, 0, time.UTC)
		case "week": // From Monday.
			monday := d - (int(now.UTC().Weekday())+6)%7
			at[i] = time.Date(y, m, monday-7*back, 0, 0, 0, 0, time.UTC)
		default:
			at[i] = time.Date(y, m, d-back, 0, 0, 0, 0, time.UTC)
		}
	}
	return at
}

func (h *history) points(step, source, location string, now time.Time) []HistoryPoint {
	at := periods(step, now)
	// Before the first report nothing is known: that is not zero CVE.
	start := len(at) - 1
	joined := make([][]string, len(at)-1)
	for _, f := range h.firsts {
		if source != "" && f.Source != source {
			continue
		}
		i := 0
		for i < len(joined)-1 && !f.At.Before(at[i+1]) {
			i++
		}
		start = min(start, i)
		if !f.At.Before(at[i]) {
			joined[i] = append(joined[i], f.Source)
		}
	}
	at, joined = at[start:], joined[start:]
	n := len(joined)

	levels := map[string][]triage.Level{}
	for _, o := range h.openings {
		if source != "" && o.source != source || location != "" && o.location != location {
			continue
		}
		l := levels[o.vulnerability]
		if l == nil {
			l = make([]triage.Level, n)
			for i := range l {
				l[i] = triage.None
			}
			levels[o.vulnerability] = l
		}
		for i := range l {
			// The last point is now: whatever is not closed is open.
			open := o.until == nil
			if i < n-1 {
				open = o.from.Before(at[i+1]) && (open || !o.until.Before(at[i+1]))
			}
			if open {
				l[i] = min(l[i], o.level)
			}
		}
	}

	out := make([]HistoryPoint, n)
	for i := range out {
		p := &out[i]
		*p = HistoryPoint{From: at[i].Format(time.DateOnly), To: at[i+1].AddDate(0, 0, -1).Format(time.DateOnly), Levels: map[string]int{}, Joined: joined[i]}
		if p.Joined == nil {
			p.Joined = []string{}
		}
		for l := triage.Urgent; l < triage.None; l++ {
			p.Levels[l.String()] = 0
		}
		for _, l := range levels {
			was, is := i > 0 && l[i-1] != triage.None, l[i] != triage.None
			if is {
				p.Levels[l[i].String()]++
				p.Total++
			}
			if i > 0 && is && !was {
				p.Opened++
			}
			if was && !is {
				p.Closed++
			}
		}
	}
	return out
}
