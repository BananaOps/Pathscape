package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/jira"
	"github.com/bananaops/patchscape/internal/jira/jiratest"
	"github.com/bananaops/patchscape/internal/store"
)

// people opens a session for each role and returns a way to post as them.
func people(t *testing.T, e *env) func(role, path string, in, out any) (int, string) {
	t.Helper()
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	for _, role := range []string{"ops", "security", "reader"} {
		if err := s.CreateSession(ctx, "tk-"+role, store.Session{Subject: "u-" + role, Name: "Bob Example", Roles: []string{role}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	return func(role, path string, in, out any) (int, string) {
		t.Helper()
		b, _ := json.Marshal(in)
		req, _ := http.NewRequest("POST", e.url+path, bytes.NewReader(b))
		req.AddCookie(&http.Cookie{Name: "patchscape_session", Value: "tk-" + role})
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if out != nil && res.StatusCode == 200 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Fatal(err)
			}
		}
		return res.StatusCode, string(raw)
	}
}

// Accepting a risk quiets a flaw for a time. It closes nothing, covers only
// what the person saw, and stops when the flaw becomes exploited.
func TestAcceptances(t *testing.T) {
	e := setup(t)
	send := people(t, e)
	ctx := context.Background()
	const a, b = "CVE-0000-0001", "CVE-0000-0002"
	e.want("scan", success(targets{"web": target("1", true, a, b)}), 2, 0, 0)

	findings := func(cve string) []store.Finding {
		t.Helper()
		var l []store.Finding
		e.get("/api/v1/vulnerabilities/"+cve+"/findings", "reader", &l)
		return l
	}
	component := func() store.Component {
		t.Helper()
		var l []store.Component
		e.get("/api/v1/components", "reader", &l)
		return l[0]
	}
	if _, err := e.db.Exec(ctx, `INSERT INTO kev (cve_id, date_added, ransomware) VALUES ($1, '2020-01-01', false)`, a); err != nil {
		t.Fatal(err)
	}
	if c := component(); c.Level != "urgent" || c.KEV != 1 {
		t.Fatalf("before: %+v", c)
	}
	in := func(cve string, days int) map[string]any {
		return map[string]any{"findings": []int64{findings(cve)[0].ID}, "reason": "Not reachable", "until": time.Now().AddDate(0, 0, days)}
	}
	for _, role := range []string{"reader", "ops"} {
		if code, _ := send(role, "/api/v1/acceptances", in(a, 30), nil); code != 403 {
			t.Fatalf("%s must not accept: %d", role, code)
		}
	}
	noReason := in(a, 30)
	noReason["reason"] = " "
	for what, bad := range map[string]any{"too long": in(a, 400), "in the past": in(a, -1), "no reason": noReason, "nothing": map[string]any{"reason": "x"}} {
		if code, _ := send("security", "/api/v1/acceptances", bad, nil); code != 400 {
			t.Fatalf("%s: %d", what, code)
		}
	}
	var made struct{ ID int64 }
	if code, msg := send("security", "/api/v1/acceptances", in(a, 30), &made); code != 200 {
		t.Fatal(code, msg)
	}
	if code, _ := send("security", "/api/v1/acceptances", in(a, 30), nil); code != 400 {
		t.Fatalf("twice: %d", code)
	}
	if c := component(); c.Level == "urgent" || c.KEV != 0 || c.Accepted != 1 || c.Critical+c.High+c.Medium+c.Low+c.Unknown != 2 {
		t.Fatalf("accepted, still counted as open: %+v", c)
	}
	f := findings(a)[0]
	if f.Level != "watch" || f.Deadline != nil || f.AcceptedBy == nil || *f.AcceptedBy != "Bob Example" || *f.AcceptedReason != "Not reachable" {
		t.Fatalf("finding: %+v", f)
	}
	var vs []store.Vulnerability
	e.get("/api/v1/vulnerabilities?id="+a, "reader", &vs)
	if !vs[0].Accepted || vs[0].Level != "watch" {
		t.Fatalf("CVE: %+v", vs[0])
	}

	// Another component with the same flaw is another risk.
	e.want("one more", success(targets{"web": target("1", true, a, b), "db": target("1", true, a)}), 1, 0, 0)
	e.get("/api/v1/vulnerabilities?id="+a, "reader", &vs)
	if vs[0].Accepted || vs[0].Level != "urgent" {
		t.Fatalf("accepted on one component only: %+v", vs[0])
	}

	// Taken back, it asks for a fix again.
	path := "/api/v1/acceptances/" + strconv.FormatInt(made.ID, 10) + "/revoke"
	if code, _ := send("ops", path, nil, nil); code != 403 {
		t.Fatal("ops must not revoke")
	}
	if code, _ := send("security", path, nil, nil); code != 200 {
		t.Fatal("revoke")
	}
	for _, f := range findings(a) {
		if f.Level != "urgent" || f.AcceptanceID != nil {
			t.Fatalf("revoked: %+v", f)
		}
	}

	// Accepted while not exploited: the acceptance stops when it is.
	if code, msg := send("security", "/api/v1/acceptances", in(b, 30), &made); code != 200 {
		t.Fatal(code, msg)
	}
	if f := findings(b)[0]; f.AcceptanceID == nil {
		t.Fatal("accepted")
	}
	if _, err := e.db.Exec(ctx, `INSERT INTO kev (cve_id, date_added, ransomware) VALUES ($1, now(), false)`, b); err != nil {
		t.Fatal(err)
	}
	if f := findings(b)[0]; f.AcceptanceID != nil || f.Level != "urgent" {
		t.Fatalf("became exploited: %+v", f)
	}
	var list []store.Acceptance
	e.get("/api/v1/acceptances", "reader", &list)
	if len(list) != 2 || list[0].Exploited != 1 || list[0].State != store.AcceptanceActive || list[1].State != store.AcceptanceRevoked || list[1].RevokedBy != "Bob Example" {
		t.Fatalf("the trace: %+v", list)
	}
	// Known as exploited, it can be accepted again, until the date.
	if code, msg := send("security", "/api/v1/acceptances", in(b, 30), nil); code != 200 {
		t.Fatal(code, msg)
	}
	if _, err := e.db.Exec(ctx, `UPDATE acceptances SET until = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	if f := findings(b)[0]; f.AcceptanceID != nil || f.Level != "urgent" {
		t.Fatalf("expired: %+v", f)
	}
}

// What is new is what was found, or became exploited, lately. The first
// inventory of a source is not news, and a decision takes a risk off the list.
func TestRecent(t *testing.T) {
	fake := &jiratest.Server{Token: "secret"}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	j, err := jira.New(jira.Config{URL: srv.URL, Token: "secret", Project: "OPS"})
	if err != nil {
		t.Fatal(err)
	}
	e := setupTracker(t, auth.Config{}, nil, j)
	send := people(t, e)
	ctx := context.Background()
	const old, exploited, fresh = "CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"
	scan := func(ago time.Duration, cves ...string) {
		t.Helper()
		r := success(targets{"web": target("1", true, cves...), "db": target("1", true, cves...)})
		r.StartedAt, r.FinishedAt = time.Now().Add(-ago-time.Minute), time.Now().Add(-ago)
		if code, _ := e.post(r, e.token); code != 200 {
			t.Fatal(code)
		}
	}
	recent := func(q string) RecentRisks {
		t.Helper()
		var out RecentRisks
		if code := e.get("/api/v1/recent?"+q, "reader", &out); code != 200 {
			t.Fatal(q, code)
		}
		return out
	}
	scan(72*time.Hour, old, exploited)
	if r := recent(""); r.Total != 0 || r.First != 2 {
		t.Fatalf("first inventory: %+v", r)
	}
	if r := recent("first=1"); r.Total != 2 || r.First != 0 {
		t.Fatalf("first inventory, asked for: %+v", r)
	}
	scan(time.Hour, old, exploited, fresh)
	if _, err := e.db.Exec(ctx, `INSERT INTO kev (cve_id, date_added, ransomware) VALUES ($1, now(), false)`, exploited); err != nil {
		t.Fatal(err)
	}
	r := recent("")
	if r.Total != 2 || r.First != 1 {
		t.Fatalf("recent: %+v", r)
	}
	got := map[string]*RecentRisk{}
	for _, x := range r.List {
		got[x.ID] = x
	}
	if x := got[exploited]; x == nil || !x.Exploited || x.Level != "urgent" || len(x.Components) != 2 {
		t.Fatalf("became exploited: %+v", x)
	}
	if x := got[fresh]; x == nil || x.Exploited || x.Deadline != nil && x.Level == "watch" {
		t.Fatalf("found: %+v", x)
	}
	if r := recent("level=high"); r.Total != 1 || r.List[0].ID != exploited {
		t.Fatalf("level: %+v", r)
	}
	for _, q := range []string{"days=0", "days=x", "level=x"} {
		if code := e.get("/api/v1/recent?"+q, "reader", nil); code != 400 {
			t.Fatalf("%s: %d", q, code)
		}
	}

	// A ticket made by hand in Jira, given by its address.
	fake.Issues = []*jiratest.Issue{
		{Key: "WEB-7", Fields: map[string]any{"summary": "Upgrade the base image"}, Status: "In Progress", Category: "indeterminate"},
		{Key: "WEB-8", Fields: map[string]any{"summary": "Old"}, Status: "Done", Category: "done", Resolved: time.Now()},
	}
	var fs []store.Finding
	e.get("/api/v1/vulnerabilities/"+exploited+"/findings", "reader", &fs)
	link := func(role, key string, ids []int64, out any) (int, string) {
		t.Helper()
		return send(role, "/api/v1/tickets/link", map[string]any{"findings": ids, "key": key}, out)
	}
	if code, _ := link("reader", "WEB-7", []int64{fs[0].ID}, nil); code != 403 {
		t.Fatal("a reader links nothing")
	}
	for key, want := range map[string]string{"WEB-99": "does not exist", "WEB-8": "done already", "nonsense": "give the key"} {
		if code, msg := link("ops", key, []int64{fs[0].ID}, nil); code != 400 || !strings.Contains(msg, want) {
			t.Fatal(key, code, msg)
		}
	}
	var tk store.Ticket
	if code, msg := link("ops", "https://jira.example.org/browse/web-7", []int64{fs[0].ID}, &tk); code != 200 || tk.Key != "WEB-7" || tk.Title != "Upgrade the base image" || tk.State != store.TicketOpen || tk.Linked != 1 {
		t.Fatal(code, msg)
	}
	if r := recent("open=1&level=high"); r.Total != 1 || len(r.List[0].Components) != 1 {
		t.Fatalf("one component left to decide: %+v", r)
	}
	if code, _ := link("ops", "WEB-7", []int64{fs[0].ID}, nil); code != 400 {
		t.Fatal("already in a ticket")
	}
	first := tk.ID
	if code, msg := link("ops", "WEB-7", []int64{fs[1].ID}, &tk); code != 200 || tk.ID != first || tk.Findings != 2 {
		t.Fatal("the same ticket, once:", code, msg)
	}
	if r := recent("open=1&level=high"); r.Total != 0 {
		t.Fatalf("all decided: %+v", r)
	}
	if len(fake.Issues) != 2 {
		t.Fatal("linking writes nothing in Jira")
	}
	// Tied by mistake.
	path := "/api/v1/tickets/" + strconv.FormatInt(first, 10) + "/unlink"
	if code, _ := send("ops", path, nil, nil); code != 200 {
		t.Fatal("unlink")
	}
	if code, _ := send("ops", path, nil, nil); code != 404 {
		t.Fatal("forgotten")
	}
	if r := recent("open=1&level=high"); r.Total != 1 || len(r.List[0].Components) != 2 {
		t.Fatalf("to decide again: %+v", r)
	}
	// A ticket Patchscape created cannot be forgotten this way.
	if code, msg := send("ops", "/api/v1/tickets", map[string]any{"findings": []int64{fs[0].ID}}, &tk); code != 200 {
		t.Fatal(code, msg)
	}
	if code, _ := send("ops", "/api/v1/tickets/"+strconv.FormatInt(tk.ID, 10)+"/unlink", nil, nil); code != 404 {
		t.Fatal("created tickets stay")
	}
}
