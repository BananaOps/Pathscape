package api

import (
	"context"
	"reflect"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/store"
)

func TestPeriods(t *testing.T) {
	// A Thursday, the day after the end of a month.
	now := time.Date(2026, 1, 1, 23, 30, 0, 0, time.UTC)
	for step, want := range map[string][3]string{
		"day":   {"2025-12-03", "2026-01-01", "2026-01-02"},
		"week":  {"2025-10-06", "2025-12-29", "2026-01-05"},
		"month": {"2025-02-01", "2026-01-01", "2026-02-01"},
	} {
		at := periods(step, now)
		n := len(at)
		got := [3]string{at[0].Format(time.DateOnly), at[n-2].Format(time.DateOnly), at[n-1].Format(time.DateOnly)}
		if got != want || n != historySteps[step]+1 {
			t.Errorf("%s: %d dates, %v, want %v", step, n, got, want)
		}
	}
}

func TestHistory(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	const a, b, c = "CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"
	y, m, d := time.Now().UTC().Date()
	on := func(ago int, r ingest.Report) ingest.Report {
		r.StartedAt = time.Date(y, m, d-ago, 0, 0, 0, 0, time.UTC)
		r.FinishedAt = r.StartedAt
		return r
	}
	var none []HistoryPoint
	if e.get("/api/v1/history", "reader", &none); none == nil || len(none) != 0 {
		t.Fatalf("no report yet, so nothing is known: %+v", none)
	}
	e.want("5 days ago", on(5, success(targets{"web": target("1", true, a, b), "db": target("1", true, a)})), 3, 0, 0)
	e.want("4 days ago, one of two components is fixed", on(4, success(targets{"web": target("2", true, b), "db": target("1", true, a)})), 0, 0, 1)
	e.want("3 days ago, failed", on(3, ingest.Report{Status: ingest.Failed, Error: "down"}), 0, 0, 0)
	e.want("2 days ago, the other too", on(2, success(targets{"web": target("2", true, b), "db": target("2", true)})), 0, 0, 1)
	other, err := func() (string, error) {
		var s *store.Store
		s, err := store.Open(ctx, e.db.Config().ConnString())
		if err != nil {
			return "", err
		}
		defer s.Close()
		return s.SetSource(ctx, "cluster-b", "")
	}()
	if err != nil {
		t.Fatal(err)
	}
	if code, _ := e.post(on(1, success(targets{"api": target("1", true, c)})), other); code != 200 {
		t.Fatalf("second source: %d", code)
	}
	e.want("today, it is back", on(0, success(targets{"web": target("2", true, b), "db": target("3", true, a)})), 0, 1, 0)

	read := func(query string) (total, opened, closed []int, joined [][]string, last HistoryPoint) {
		t.Helper()
		var list []HistoryPoint
		if code := e.get("/api/v1/history"+query, "reader", &list); code != 200 || len(list) == 0 {
			t.Fatalf("%s: status %d, %d points", query, code, len(list))
		}
		for _, p := range list {
			sum := 0
			for _, n := range p.Levels {
				sum += n
			}
			if sum != p.Total {
				t.Errorf("%s: levels do not add up: %+v", query, p)
			}
			total, opened, closed, joined = append(total, p.Total), append(opened, p.Opened), append(closed, p.Closed), append(joined, p.Joined)
		}
		return total, opened, closed, joined, list[len(list)-1]
	}
	total, opened, closed, joined, last := read("")
	no := []string{}
	for what, x := range map[string][2]any{
		"total":  {total, []int{2, 2, 2, 1, 2, 3}},
		"opened": {opened, []int{0, 0, 0, 0, 1, 1}},
		"closed": {closed, []int{0, 0, 0, 1, 0, 0}},
		"joined": {joined, [][]string{{"cluster-a"}, no, no, no, {"cluster-b"}, no}},
	} {
		if !reflect.DeepEqual(x[0], x[1]) {
			t.Errorf("%s: %v, want %v", what, x[0], x[1])
		}
	}
	if total, _, _, _, _ := read("?source=cluster-b"); !reflect.DeepEqual(total, []int{1, 1}) {
		t.Errorf("a source starts at its own first report: %v", total)
	}
	if total, _, _, _, _ := read("?location=elsewhere"); total[len(total)-1] != 0 {
		t.Errorf("location: %v", total)
	}

	// The last point says the same as the list of CVEs, exploited ones too.
	if _, err := e.db.Exec(ctx, `INSERT INTO kev (cve_id, date_added) VALUES ($1, now())`, a); err != nil {
		t.Fatal(err)
	}
	want := map[string]int{"urgent": 0, "high": 0, "planned": 0, "watch": 0}
	var vulns []store.Vulnerability
	e.get("/api/v1/vulnerabilities", "reader", &vulns)
	for _, v := range vulns {
		want[v.Level]++
	}
	for _, step := range []string{"day", "week", "month"} {
		if _, _, _, _, last = read("?step=" + step); !reflect.DeepEqual(last.Levels, want) || want["urgent"] != 1 {
			t.Errorf("%s: last point %v, list of CVEs %v", step, last.Levels, want)
		}
	}
	if code := e.get("/api/v1/history?step=year", "reader", nil); code != 400 {
		t.Errorf("unknown step: %d", code)
	}
}
