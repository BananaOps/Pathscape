package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"slices"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/feeds"
	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/store"
)

// People say which components the business depends on; the triage follows,
// and every change is kept with its author.
func TestContext(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// An internal database with an exploited flaw: high priority, not urgent.
	e.want("scan", ingest.Report{Status: ingest.Success, Components: []ingest.Component{
		{Key: "a/StatefulSet/db", Name: "db", Kind: "StatefulSet", Exposure: ingest.Internal,
			Targets: []ingest.Target{{Name: "db", Version: "example/db:1", Scanned: true, Findings: []ingest.Finding{{Vulnerability: "CVE-0000-0001", Package: "db", Installed: "1", Severity: "HIGH"}}}}},
	}}, 1, 0, 0)
	kev := `{"catalogVersion":"1","count":1,"vulnerabilities":[{"cveID":"CVE-0000-0001","dateAdded":"2026-01-01"}]}`
	epss := "#model_version:t,score_date:2026-01-01\ncve,epss,percentile\nCVE-0000-0009,0.01,0.5\n"
	if err := feeds.Refresh(ctx, s, feedServer(t, &kev, &epss), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	session := func(role string) string {
		token := "ctx-" + role
		if err := s.CreateSession(ctx, token, store.Session{Subject: "u-" + role, Name: "Bob Example", Roles: []string{role}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return token
	}
	ops, reader := session("ops"), session("reader")
	call := func(method, path, cookie string, body any, out any) int {
		j, _ := json.Marshal(body)
		req, _ := http.NewRequest(method, e.url+path, bytes.NewReader(j))
		req.AddCookie(&http.Cookie{Name: "patchscape_session", Value: cookie})
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if out != nil {
			json.NewDecoder(res.Body).Decode(out)
		}
		return res.StatusCode
	}
	db := func() store.Component {
		var list []store.Component
		e.get("/api/v1/components", "reader", &list)
		return list[0]
	}
	c := db()
	if c.Level != "high" || c.BusinessCritical {
		t.Fatalf("before: %+v", c)
	}
	yes, owner := true, "  team-data  "
	path := fmt.Sprintf("/api/v1/components/%d/context", c.ID)
	if code := call("PUT", path, reader, map[string]any{"critical": yes}, nil); code != 403 {
		t.Errorf("a reader cannot change the context: %d", code)
	}
	if code := call("PUT", path, ops, map[string]any{}, nil); code != 400 {
		t.Errorf("nothing to change: %d", code)
	}
	var got store.Context
	if code := call("PUT", path, ops, map[string]any{"critical": yes, "owner": owner}, &got); code != 200 || !got.Critical || got.Owner != "team-data" || got.UpdatedBy != "Bob Example" {
		t.Fatalf("set: %d %+v", code, got)
	}
	// Critical: the exploited flaw becomes urgent, with its reason.
	if c = db(); c.Level != "urgent" || !c.BusinessCritical || c.Owner != "team-data" || !slices.Contains(c.Reasons, "critical") {
		t.Errorf("critical: %+v", c)
	}
	var vulns []store.Vulnerability
	e.get("/api/v1/vulnerabilities", "reader", &vulns)
	if len(vulns) != 1 || vulns[0].Level != "urgent" {
		t.Errorf("the vulnerability follows: %+v", vulns)
	}
	// The same change again records nothing; the owner alone keeps critical.
	call("PUT", path, ops, map[string]any{"critical": yes}, nil)
	call("PUT", path, ops, map[string]any{"owner": ""}, &got)
	if !got.Critical || got.Owner != "" {
		t.Errorf("partial change: %+v", got)
	}
	var events []store.ContextEvent
	if code := call("GET", path+"/events", reader, nil, &events); code != 200 || len(events) != 2 || events[1].Name != "Bob Example" || events[1].Via != "" {
		t.Fatalf("events: %d %+v", code, events)
	}
	if code := call("PUT", "/api/v1/components/999999/context", ops, map[string]any{"critical": yes}, nil); code != 404 {
		t.Errorf("unknown component: %d", code)
	}
}
