package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/collector"
	"github.com/bananaops/patchscape/internal/feeds"
	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/jira"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
	"github.com/jackc/pgx/v5"
)

type env struct {
	t     *testing.T
	url   string
	token string
	db    *pgx.Conn
	now   time.Time
}

// setup needs an empty database that the test may erase. The read token is
// "reader".
func setup(t *testing.T) *env { t.Helper(); return setupWith(t, auth.Config{}) }

func setupWith(t *testing.T, cfg auth.Config) *env {
	t.Helper()
	return setupFull(t, cfg, nil)
}

// setupFull also gives the server a products service, made from its store.
func setupFull(t *testing.T, cfg auth.Config, mk func(*store.Store) Products) *env {
	t.Helper()
	return setupTracker(t, cfg, mk, nil)
}

// setupTracker gives the server a Jira too.
func setupTracker(t *testing.T, cfg auth.Config, mk func(*store.Store) Products, tracker *jira.Client) *env {
	t.Helper()
	url := os.Getenv("PATCHSCAPE_TEST_DATABASE_URL")
	if url == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("PATCHSCAPE_TEST_DATABASE_URL is required in CI")
		}
		t.Skip("PATCHSCAPE_TEST_DATABASE_URL is not set")
	}
	ctx := context.Background()
	db, err := pgx.Connect(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(ctx) })
	if _, err := db.Exec(ctx, `DROP SCHEMA public CASCADE; CREATE SCHEMA public`); err != nil {
		t.Fatal(err)
	}
	s, err := store.Open(ctx, url)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	for range 2 { // The second run must change nothing.
		if err := s.Migrate(ctx); err != nil {
			t.Fatal(err)
		}
	}
	token, err := s.SetSource(ctx, "cluster-a", "")
	if err != nil {
		t.Fatal(err)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	var h http.Handler
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { h.ServeHTTP(w, r) }))
	cfg.ReadToken = "reader"
	if cfg.PublicURL == "self" {
		cfg.PublicURL = srv.URL
	}
	au, err := auth.New(cfg, s, log)
	if err != nil {
		t.Fatal(err)
	}
	var prod Products
	if mk != nil {
		prod = mk(s)
	}
	h = New(s, log, au, triage.Default(), prod, tracker)
	t.Cleanup(srv.Close)
	return &env{t, srv.URL, token, db, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)}
}

func (e *env) post(r ingest.Report, token string) (int, store.Result) {
	e.t.Helper()
	e.now = e.now.Add(24 * time.Hour)
	if r.StartedAt.IsZero() {
		r.StartedAt, r.FinishedAt = e.now, e.now.Add(time.Minute)
	}
	b, _ := json.Marshal(r)
	req, _ := http.NewRequest("POST", e.url+"/api/v1/reports", bytes.NewReader(b))
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	var out store.Result
	_ = json.NewDecoder(res.Body).Decode(&out)
	return res.StatusCode, out
}

func (e *env) want(what string, r ingest.Report, opened, reopened, closed int64) {
	e.t.Helper()
	code, got := e.post(r, e.token)
	if code != 200 || got.Opened != opened || got.Reopened != reopened || got.Closed != closed {
		e.t.Fatalf("%s: status %d, %+v, want opened %d reopened %d closed %d", what, code, got, opened, reopened, closed)
	}
}

func (e *env) get(path, token string, v any) int {
	e.t.Helper()
	req, _ := http.NewRequest("GET", e.url+path, nil)
	req.Header.Set("Authorization", "Bearer "+token)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer res.Body.Close()
	if v != nil {
		if err := json.NewDecoder(res.Body).Decode(v); err != nil {
			e.t.Fatal(err)
		}
	}
	return res.StatusCode
}

func target(version string, scanned bool, cves ...string) ingest.Target {
	t := ingest.Target{Name: "main", Version: version, Scanned: scanned}
	for _, c := range cves {
		t.Findings = append(t.Findings, ingest.Finding{Vulnerability: c, Package: "openssl", Installed: version, Severity: "high"})
	}
	return t
}

func success(targets map[string]ingest.Target) ingest.Report {
	r := ingest.Report{Status: ingest.Success}
	for k, t := range targets {
		r.Components = append(r.Components, ingest.Component{Key: k, Name: k, Kind: "Deployment", Location: "shop", Targets: []ingest.Target{t}})
	}
	return r
}

type targets = map[string]ingest.Target

func TestFindingsCloseOnEvidenceOnly(t *testing.T) {
	e := setup(t)
	const a, b = "CVE-0000-0001", "CVE-0000-0002"
	e.want("first scan", success(targets{"web": target("1", true, a, b), "db": target("1", true, a)}), 3, 0, 0)
	e.want("same scan", success(targets{"web": target("1", true, a, b), "db": target("1", true, a)}), 0, 0, 0)
	e.want("failed scan", ingest.Report{Status: ingest.Failed, Error: "down"}, 0, 0, 0)
	e.want("new version, not scanned yet", success(targets{"web": target("2", false), "db": target("1", true, a)}), 0, 0, 0)

	var list []store.Component
	e.get("/api/v1/components", "reader", &list)
	for _, c := range list {
		if c.Name == "web" && (c.Verified || c.High != 2 || c.VerifiedAt == nil) {
			t.Fatalf("web must be unverified and keep its flaws: %+v", c)
		}
	}
	partial := success(targets{"web": target("2", true, b)})
	partial.Status = ingest.Partial
	e.want("partial scan closes what it saw, not what is missing", partial, 0, 0, 1)
	e.want("flaw is back", success(targets{"web": target("3", true, a, b), "db": target("1", true, a)}), 0, 1, 0)
	e.want("component removed", success(targets{"web": target("3", true, a, b)}), 0, 0, 1)
	if code, _ := e.post(success(nil), e.token); code != 422 {
		t.Fatalf("an empty inventory must be refused, got %d", code)
	}

	var found []store.Finding
	e.get("/api/v1/vulnerabilities/cve-0000-0001/findings", "reader", &found)
	if len(found) != 1 || found[0].Component != "web" || found[0].Severity != "HIGH" {
		t.Fatalf("affected components: %+v", found)
	}
	var vulns []store.Vulnerability
	e.get("/api/v1/vulnerabilities", "reader", &vulns)
	if len(vulns) != 2 || vulns[0].Components != 1 || vulns[0].Severity != "HIGH" || vulns[0].Fixable {
		t.Fatalf("vulnerabilities: %+v", vulns)
	}
	// The deadline of a flaw that comes back starts again.
	var first, opened time.Time
	var events string
	if err := e.db.QueryRow(context.Background(), `SELECT f.first_seen, f.opened_at, (SELECT string_agg(event, ',' ORDER BY id) FROM finding_events WHERE finding_id = f.id)
		FROM findings f JOIN targets t ON t.id = f.target_id JOIN components c ON c.id = t.component_id WHERE c.name = 'web' AND f.vulnerability_id = $1`, a).Scan(&first, &opened, &events); err != nil {
		t.Fatal(err)
	}
	if !opened.After(first) || events != "opened,closed,reopened" {
		t.Fatalf("history: first %v opened %v events %s", first, opened, events)
	}
}

func TestReportsAreIsolatedAndOrdered(t *testing.T) {
	e := setup(t)
	e.want("first", success(targets{"web": target("1", true, "CVE-0000-0001")}), 1, 0, 0)
	old := success(targets{"web": target("1", true)})
	old.StartedAt, old.FinishedAt = e.now.Add(-time.Hour), e.now
	if code, _ := e.post(old, e.token); code != 409 {
		t.Fatalf("an older report must be refused, got %d", code)
	}
	s, err := store.Open(context.Background(), os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	other, err := s.SetSource(context.Background(), "cluster-b", "")
	if err != nil {
		t.Fatal(err)
	}
	if code, got := e.post(success(targets{"web": target("1", true)}), other); code != 200 || got.Closed != 0 {
		t.Fatalf("a source must not change another: %d %+v", code, got)
	}
}

func TestAccess(t *testing.T) {
	e := setup(t)
	if code, _ := e.post(success(targets{"web": target("1", true)}), "reader"); code != 401 {
		t.Errorf("the read token must not send reports: %d", code)
	}
	for _, token := range []string{"", "wrong", e.token} {
		if code := e.get("/api/v1/components", token, nil); code != 401 {
			t.Errorf("token %q must not read: %d", token, code)
		}
	}
	if code := e.get("/api/v1/components/999/findings", "reader", nil); code != 404 {
		t.Errorf("unknown component: %d", code)
	}
	if code := e.get("/readyz", "", nil); code != 204 {
		t.Errorf("readyz: %d", code)
	}
}

// A cluster that cannot be read is visible on the server.
func TestCollectorReportsItsFailure(t *testing.T) {
	e := setup(t)
	kube := httptest.NewServer(http.NotFoundHandler())
	defer kube.Close()
	if err := collector.Run(context.Background(), collector.Proxy(kube.URL), collector.Options{}, e.url, e.token); err == nil {
		t.Fatal("want an error")
	}
	var sources []store.Source
	e.get("/api/v1/sources", "reader", &sources)
	if len(sources) != 1 || sources[0].Status == nil || *sources[0].Status != "failed" || sources[0].LastSuccess != nil {
		t.Fatalf("sources: %+v", sources)
	}
}

// testEOL: endoflife.date knows the widget of acme; its cycle 1.0 is over.
const testEOL = `{"generated_at":"2026-01-01","result":[{"name":"widget","identifiers":[{"type":"cpe","id":"cpe:2.3:a:acme:widget"}],
	"releases":[{"name":"2.1","isEol":false,"eolFrom":"2099-01-01","latest":{"name":"2.1.4"}},{"name":"1.0","isEol":true,"eolFrom":"2025-06-30","latest":{"name":"1.0.9"}}]}]}`

// feedServer serves a KEV catalogue and an EPSS file that the test can
// change, and the endoflife.date document.
func feedServer(t *testing.T, kev, epss *string) feeds.Config {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/eol":
			fmt.Fprint(w, testEOL)
		case "/kev":
			fmt.Fprint(w, *kev)
		case "/epss":
			if *epss == "" {
				http.Error(w, "down", http.StatusBadGateway)
				return
			}
			fmt.Fprint(w, *epss)
		}
	}))
	t.Cleanup(srv.Close)
	return feeds.Config{KEVURL: srv.URL + "/kev", EPSSURL: srv.URL + "/epss", EOLURL: srv.URL + "/eol"}
}

func TestFeedsDriveTriage(t *testing.T) {
	e := setup(t)
	const exploited, likely, plain = "CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0003"
	web := target("1", true, exploited, likely, plain)
	web.Findings[2].Fixed = "2" // plain has a fix
	e.want("scan", success(targets{"web": web}), 3, 0, 0)

	kev := `{"catalogVersion":"1","count":1,"vulnerabilities":[{"cveID":"CVE-0000-0001","dateAdded":"2026-01-01","dueDate":"2026-01-22","knownRansomwareCampaignUse":"Known"}]}`
	epss := "#model_version:test,score_date:2026-01-01\ncve,epss,percentile\nCVE-0000-0002,0.42,0.99\nCVE-0000-0003,0.01,0.5\n"
	cfg := feedServer(t, &kev, &epss)
	s, err := store.Open(context.Background(), os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	if err := feeds.Refresh(context.Background(), s, cfg, log); err != nil {
		t.Fatal(err)
	}

	levels := func() map[string]string {
		var vulns []store.Vulnerability
		e.get("/api/v1/vulnerabilities", "reader", &vulns)
		m := map[string]string{}
		for _, v := range vulns {
			m[v.ID] = v.Level
		}
		return m
	}
	// Exposure is unknown, and counts as exposed by default.
	want := map[string]string{exploited: "urgent", likely: "high", plain: "planned"}
	if got := levels(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("levels: %v, want %v", got, want)
	}
	var list []store.Component
	e.get("/api/v1/components", "reader", &list)
	if len(list) != 1 || list[0].Level != "urgent" || list[0].KEV != 1 || list[0].Deadline == nil {
		t.Fatalf("component: %+v", list[0])
	}

	// A cut catalogue and a failed EPSS download keep the last data.
	kev, epss = `{"catalogVersion":"2","count":5,"vulnerabilities":[]}`, ""
	if err := feeds.Refresh(context.Background(), s, cfg, log); err == nil {
		t.Fatal("want an error")
	}
	if got := levels(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("levels after failed feeds: %v", got)
	}
	// Detected exposure decides between urgent and high for an exploited flaw.
	r := success(targets{"web": web, "back": target("1", true, exploited)})
	for i := range r.Components {
		if r.Components[i].Key == "web" {
			r.Components[i].Exposure, r.Components[i].ExposedBy = ingest.Exposed, []string{"Ingress shop/web (web.example.org)"}
		} else {
			r.Components[i].Exposure = ingest.Internal
		}
	}
	e.want("exposure", r, 1, 0, 0)
	e.get("/api/v1/components", "reader", &list)
	byName := map[string]store.Component{}
	for _, c := range list {
		byName[c.Name] = c
	}
	if c := byName["web"]; c.Level != "urgent" || c.Exposure != "exposed" || len(c.ExposedBy) != 1 {
		t.Errorf("exposed: %+v", c)
	}
	if c := byName["back"]; c.Level != "high" || c.Exposure != "internal" {
		t.Errorf("internal: %+v", c)
	}
	// A later report without exposure makes it unknown again.
	e.want("exposure lost", success(targets{"web": web, "back": target("1", true, exploited)}), 0, 0, 0)
	e.get("/api/v1/components", "reader", &list)
	for _, c := range list {
		if c.Exposure != "unknown" || c.Level != "urgent" {
			t.Errorf("unknown exposure counts as exposed by default: %+v", c)
		}
	}

	var health []store.Feed
	e.get("/api/v1/feeds", "reader", &health)
	for _, f := range health {
		if f.Name == "endoflife" {
			continue // still served
		}
		if f.Error == "" || f.LastSuccess == nil || f.Entries == 0 {
			t.Fatalf("feed health must show the error and keep the last success: %+v", f)
		}
	}
}
