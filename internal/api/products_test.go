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
	"slices"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/feeds"
	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/nvd"
	"github.com/bananaops/patchscape/internal/products"
	"github.com/bananaops/patchscape/internal/store"
)

// fakeNVD knows two CVEs of acme:widget.
func fakeNVD(t *testing.T, calls *int) *nvd.Client {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		if r.URL.Query().Get("virtualMatchString") != "cpe:2.3:a:acme:widget" {
			http.Error(w, "unknown", http.StatusNotFound)
			return
		}
		cpe := func(extra string) string {
			return `[{"nodes":[{"operator":"OR","cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*"` + extra + `}]}]}]`
		}
		fmt.Fprintf(w, `{"resultsPerPage":2,"startIndex":0,"totalResults":2,"vulnerabilities":[
			{"cve":{"id":"CVE-0000-0101","vulnStatus":"Analyzed","lastModified":"2026-01-01T00:00:00.000","descriptions":[{"lang":"en","value":"Widget overflow."}],
				"metrics":{"cvssMetricV31":[{"type":"Primary","cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]},"configurations":%s}},
			{"cve":{"id":"CVE-0000-0102","vulnStatus":"Analyzed","lastModified":"2026-01-01T00:00:00.000","descriptions":[{"lang":"en","value":"Old widget bug."}],
				"metrics":{},"configurations":%s}}]}`, cpe(`,"versionEndExcluding":"2.2"`), cpe(`,"versionEndExcluding":"2.0"`))
	}))
	t.Cleanup(srv.Close)
	return &nvd.Client{CVEURL: srv.URL, Wait: time.Millisecond}
}

func TestDeclaredProducts(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	// People sign in; here, sessions are made directly.
	session := func(roles ...string) string {
		token := "session-" + roles[0]
		if err := s.CreateSession(ctx, token, store.Session{Subject: "u-" + roles[0], Name: "Ada Example", Roles: roles, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
		return token
	}
	ops, reader := session("ops"), session("reader")
	call := func(method, path, cookie string, body any, out any) int {
		var b io.Reader
		if body != nil {
			j, _ := json.Marshal(body)
			b = bytes.NewReader(j)
		}
		req, _ := http.NewRequest(method, e.url+path, b)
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

	widget := map[string]any{"name": "Widget gateway", "vendor": "acme", "product": "widget", "version": "2.1", "location": "site-a", "exposure": "exposed"}
	if code := call("POST", "/api/v1/products", reader, widget, nil); code != 403 {
		t.Fatalf("a reader must not declare: %d", code)
	}
	if code := call("POST", "/api/v1/products", ops, map[string]any{"name": "x", "vendor": "Acme Inc", "product": "w", "version": "1"}, nil); code != 400 {
		t.Errorf("invalid CPE name: %d", code)
	}
	var p store.Product
	if code := call("POST", "/api/v1/products", ops, widget, &p); code != 200 || p.ID == 0 || p.ConfirmedBy != "Ada Example" {
		t.Fatalf("declare: %d %+v", code, p)
	}

	calls := 0
	svc := products.New(s, fakeNVD(t, &calls), slog.New(slog.NewTextHandler(io.Discard, nil)), 90*24*time.Hour)
	refresh := func() {
		if err := svc.Refresh(ctx); err != nil {
			t.Fatal(err)
		}
	}
	open := func() map[string]store.Finding {
		var list []store.Product
		call("GET", "/api/v1/products", reader, nil, &list)
		m := map[string]store.Finding{}
		if len(list) == 0 || list[0].ComponentID == nil {
			return m
		}
		var fs []store.Finding
		e.get(fmt.Sprintf("/api/v1/components/%d/findings", *list[0].ComponentID), "reader", &fs)
		for _, f := range fs {
			m[f.Vulnerability] = f
		}
		return m
	}

	// 2.1 is affected by 0101 (fixed in 2.2), not by 0102 (fixed in 2.0).
	refresh()
	got := open()
	if f, ok := got["CVE-0000-0101"]; len(got) != 1 || !ok || f.Fixed != "2.2" || f.Severity != "CRITICAL" || f.Exposure != "exposed" {
		t.Fatalf("2.1: %+v", got)
	}
	// A second refresh the same day does not ask NVD again.
	before := calls
	refresh()
	if calls != before {
		t.Errorf("NVD asked again within the day")
	}

	// The upgrade closes the flaw, with the declaration as evidence.
	widget["version"] = "2.2"
	if code := call("PUT", fmt.Sprintf("/api/v1/products/%d", p.ID), ops, widget, nil); code != 200 {
		t.Fatalf("update: %d", code)
	}
	refresh()
	if got := open(); len(got) != 0 {
		t.Fatalf("2.2: %+v", got)
	}

	// A declaration nobody confirmed for too long is not verified: nothing
	// closes and nothing opens.
	widget["version"] = "1.0"
	call("PUT", fmt.Sprintf("/api/v1/products/%d", p.ID), ops, widget, nil)
	refresh()
	if len(open()) != 2 {
		t.Fatalf("1.0 must have both flaws")
	}
	if _, err := e.db.Exec(ctx, `UPDATE products SET confirmed_at = now() - interval '100 days'`); err != nil {
		t.Fatal(err)
	}
	refresh()
	var comps []store.Component
	e.get("/api/v1/components", "reader", &comps)
	for _, c := range comps {
		if c.Kind == "Product" && (c.Verified || total(c) != 2) {
			t.Errorf("stale declaration: verified %v, %d flaws", c.Verified, total(c))
		}
	}
	if code := call("POST", fmt.Sprintf("/api/v1/products/%d/confirm", p.ID), ops, nil, nil); code != 200 {
		t.Fatalf("confirm: %d", code)
	}

	// Deleting the last declaration closes its flaws.
	if code := call("DELETE", fmt.Sprintf("/api/v1/products/%d", p.ID), ops, nil, nil); code != 200 {
		t.Fatalf("delete: %d", code)
	}
	refresh()
	var vulns []store.Vulnerability
	e.get("/api/v1/vulnerabilities", "reader", &vulns)
	if len(vulns) != 0 {
		t.Errorf("after delete: %+v", vulns)
	}
	var events []store.ProductEvent
	if code := call("GET", fmt.Sprintf("/api/v1/products/%d/events", p.ID), reader, nil, &events); code != 404 {
		// The product is gone, but its history stays in the database.
		t.Errorf("events of a deleted product: %d", code)
	}
	var n int
	e.db.QueryRow(ctx, `SELECT count(*) FROM product_events WHERE product_id = $1`, p.ID).Scan(&n)
	if n != 5 { // created, 2 updates, confirmed, deleted
		t.Errorf("history: %d events", n)
	}
}

func total(c store.Component) int { return c.Critical + c.High + c.Medium + c.Low + c.Unknown }

// Products recognized in images, or named by a component, get the CVEs of
// their version, and lose them like any other finding.
func TestRecognizedProducts(t *testing.T) {
	path := t.TempDir() + "/catalogue.json"
	if err := os.WriteFile(path, []byte(`{"products":[{"name":"Widget","images":["acme/widget"],"cpe":["acme:widget"]}]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	var svc *products.Service
	e := setupFull(t, auth.Config{}, func(s *store.Store) Products {
		cat, err := products.LoadCatalogue(path)
		if err != nil {
			t.Fatal(err)
		}
		svc = products.New(s, fakeNVD(t, &calls), slog.New(slog.NewTextHandler(io.Discard, nil)), 0)
		svc.Catalogue = cat
		return svc
	})
	report := func(image string, named []ingest.ProductRef) ingest.Report {
		return ingest.Report{Status: ingest.Success, Components: []ingest.Component{
			{Key: "a/Deployment/gateway", Name: "gateway", Kind: "Deployment", Targets: []ingest.Target{{Name: "app", Version: image, Scanned: true}}},
			{Key: "a/Deployment/custom", Name: "custom", Kind: "Deployment", Products: named, Targets: []ingest.Target{{Name: "app", Version: "registry.example.com/team/custom:1", Scanned: true}}},
		}}
	}
	named := []ingest.ProductRef{{Product: "acme:widget", Version: "1.0"}}
	// CVEs never fetched: nothing to say yet.
	e.want("recognized, not fetched", report("registry.example.com/acme/widget:2.1.0-debian-12", named), 0, 0, 0)
	if err := svc.Refresh(context.Background()); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("NVD calls: %d", calls)
	}
	e.want("recognized", report("registry.example.com/acme/widget:2.1.0-debian-12", named), 3, 0, 0)
	var comps []store.Component
	e.get("/api/v1/components", "reader", &comps)
	if len(comps) != 2 {
		t.Fatalf("components: %+v", comps)
	}
	for _, c := range comps {
		if c.Name == "gateway" && (len(c.ProductFixes) != 1 || c.ProductFixes[0].Fix != "2.2" || c.ProductFixes[0].CVEs != 1 || c.ProductFixes[0].Version != "2.1.0") {
			t.Errorf("gateway: the version that fixes: %+v", c.ProductFixes)
		}
	}
	// The inventory groups the product by version, with what fixes each.
	var inv []InventoryProduct
	e.get("/api/v1/inventory", "reader", &inv)
	if len(inv) != 1 || inv[0].Name != "Widget" || !inv[0].Recognized || inv[0].Components != 2 || inv[0].CVEs != 2 || len(inv[0].Versions) != 2 {
		t.Fatalf("inventory: %+v", inv)
	}
	v21, v10 := inv[0].Versions[0], inv[0].Versions[1]
	if v21.Version != "2.1.0" || v21.Fix != "2.2" || len(v21.CVEs) != 1 || len(v21.Uses) != 1 || v21.Uses[0].Name != "gateway" {
		t.Errorf("2.1.0: %+v", v21)
	}
	if v10.Version != "1.0" || v10.Fix != "2.2" || len(v10.CVEs) != 2 || v10.CVEs[0].Fixed == "" || v10.Uses[0].Name != "custom" {
		t.Errorf("1.0: %+v", v10)
	}
	if v21.EndOfSupport || v10.EndOfSupport {
		t.Errorf("endoflife.date not read yet: %+v %+v", v21, v10)
	}

	// endoflife.date: 1.0 is past its cycle, 2.1.0 is in cycle 2.1.
	kev, epss := `{"catalogVersion":"1","count":1,"vulnerabilities":[{"cveID":"CVE-0000-9999","dateAdded":"2026-01-01"}]}`, "#model_version:t,score_date:2026-01-01\ncve,epss,percentile\nCVE-0000-9999,0.1,0.5\n"
	s, err := store.Open(context.Background(), os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := feeds.Refresh(context.Background(), s, feedServer(t, &kev, &epss), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}
	e.get("/api/v1/inventory", "reader", &inv)
	v21, v10 = inv[0].Versions[0], inv[0].Versions[1]
	if v21.EndOfSupport || v21.Release != "2.1" || v21.Latest != "2.1.4" || v21.EOLFrom == nil {
		t.Errorf("2.1.0 supported: %+v", v21)
	}
	if !v10.EndOfSupport || v10.Release != "1.0" {
		t.Errorf("1.0 past its support: %+v", v10)
	}
	if v10.Upgrade != nil {
		t.Errorf("2.1.4 does not close what 2.2 fixes: %+v", v10.Upgrade)
	}
	if _, err := e.db.Exec(context.Background(), `UPDATE eol_releases SET latest = '2.2.1' WHERE release = '2.1'`); err != nil {
		t.Fatal(err)
	}
	e.get("/api/v1/inventory", "reader", &inv)
	if u := inv[0].Versions[1].Upgrade; u == nil || u.Version != "2.2.1" || u.Until == nil || inv[0].Versions[0].Upgrade != nil {
		t.Errorf("1.0 moves to the supported branch, 2.1.0 stays: %+v", u)
	}
	if v10.Level == "none" || inv[0].Level == "none" || v21.Level != "none" && len(v21.CVEs) == 0 {
		t.Errorf("only the end of support gives a level with no CVE: %s, %s, %s", v10.Level, inv[0].Level, v21.Level)
	}
	e.get("/api/v1/components", "reader", &comps)
	for _, c := range comps {
		if c.Name == "custom" && (!c.EndOfSupport || !slices.Contains(c.Reasons, "end_of_support") || len(c.ProductFixes) != 1 || !c.ProductFixes[0].EndOfSupport) {
			t.Errorf("custom runs 1.0, past its support: %+v", c)
		}
		if c.Name == "gateway" && c.EndOfSupport {
			t.Errorf("gateway runs a supported version: %+v", c)
		}
	}
	e.want("upgraded", report("acme/widget:v2.2.0", named), 0, 0, 1)
	e.want("annotation removed", report("acme/widget:v2.2.0", nil), 0, 0, 2)
	e.want("no tag version", report("acme/widget:latest", nil), 0, 0, 0)
}
