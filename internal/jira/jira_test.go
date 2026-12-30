package jira

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/store"
)

func TestConfig(t *testing.T) {
	env := func(kv ...string) func(string) string {
		m := map[string]string{"PATCHSCAPE_JIRA_URL": "https://example.atlassian.net/", "PATCHSCAPE_JIRA_TOKEN": "t", "PATCHSCAPE_JIRA_PROJECT": "OPS"}
		for i := 0; i < len(kv); i += 2 {
			m["PATCHSCAPE_JIRA_"+kv[i]] = kv[i+1]
		}
		return func(k string) string { return m[k] }
	}
	if j, err := FromEnv(func(string) string { return "" }); j != nil || err != nil {
		t.Fatal("no address: no Jira")
	}
	j, err := FromEnv(env("PRIORITIES", "urgent=Highest, high=High", "LABELS", "a, b", "FIELDS", `{"parent":{"key":"OPS-1"}}`))
	if err != nil || !j.cloud || j.Browse("OPS-2") != "https://example.atlassian.net/browse/OPS-2" || j.c.Priorities["high"] != "High" || len(j.c.Labels) != 2 {
		t.Fatal(j, err)
	}
	if j.c.Language != "en" {
		t.Fatal("tickets are in English by default")
	}
	for _, bad := range [][]string{{"URL", "http://jira.example.org"}, {"URL", "jira"}, {"TOKEN", ""}, {"PROJECT", `X" OR`}, {"PRIORITIES", "worst=High"}, {"FIELDS", "[]"}, {"LANGUAGE", "xx"}} {
		if _, err := FromEnv(env(bad...)); err == nil {
			t.Errorf("%v must be refused", bad)
		}
	}
}

// Jira Cloud wants the email with the token, and has another search.
func TestCloud(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, _ := r.BasicAuth(); u != "bot@example.org" || p != "t" || r.URL.Path != "/rest/api/2/search/jql" {
			http.Redirect(w, r, "/login", http.StatusFound)
			return
		}
		_, _ = w.Write([]byte(`{"issues":[{"key":"OPS-7"}]}`))
	}))
	defer srv.Close()
	j, err := New(Config{URL: srv.URL, User: "bot@example.org", Token: "t", Project: "OPS"})
	if err != nil {
		t.Fatal(err)
	}
	j.cloud = true
	if key, err := j.Find(context.Background(), "patchscape-1"); key != "OPS-7" || err != nil {
		t.Fatal(key, err)
	}
	if _, err := j.Read(context.Background(), "OPS-7"); err == nil {
		t.Fatal("a sign-in page is not an answer")
	}
}

func TestDraft(t *testing.T) {
	j, err := New(Config{URL: "https://jira.example.org", Token: "t", Project: "OPS", Language: "fr"})
	if err != nil {
		t.Fatal(err)
	}
	var list []store.Finding
	for i := range 100 {
		list = append(list, store.Finding{ComponentID: int64(i % 50), Component: "app [~admin] " + strings.Repeat("x", i%50), Package: "lib|a", Installed: "1", Fixed: "2",
			Vulnerability: "CVE-0000-0001", KEV: true, Level: "high", Reasons: []string{"kev"}, Owner: "team {color:red}"})
	}
	d := j.Draft(list, "https://patchscape.example.org", "")
	if d.Title != "Passer lib|a à 2 sur 50 composants" || strings.Contains(d.Description, "[~admin]") || strings.Contains(d.Description, " {color") ||
		!strings.Contains(d.Description, "et 10 de plus") || strings.Count(d.Description, "CVE-0000-0001 (") != maxRows || !strings.Contains(d.Description, "/#/cve/CVE-0000-0001") {
		t.Fatalf("%s\n%s", d.Title, d.Description)
	}
	// Past its support: the title names the branch to go to, the table the facts.
	until := time.Date(2030, 5, 1, 0, 0, 0, 0, time.UTC)
	old := store.Finding{ComponentID: 1, Component: "db", Package: "widget", Installed: "1.0", Fixed: "1.2", Vulnerability: "CVE-0000-0001", Upgrade: &store.Upgrade{Release: "3", Version: "3.4", Until: &until}}
	other := old
	other.Fixed, other.Vulnerability = "", "CVE-0000-0002"
	d = j.Draft([]store.Finding{old, other}, "", "")
	if d.Title != "Passer widget à 3.4 sur db" || !strings.Contains(d.Description, "widget 1.0 → 3.4 (supportée jusqu’au 01/05/2030)") || !strings.Contains(d.Description, "|1.2|") {
		t.Fatalf("%s\n%s", d.Title, d.Description)
	}
	other.Upgrade, other.Package = nil, "openssl"
	if d = j.Draft([]store.Finding{old, other}, "", ""); d.Title != "Passer 2 correctifs sur db" {
		t.Fatal(d.Title)
	}
	if got := []rune(Title(strings.Repeat("é ", 300))); len(got) != maxTitle {
		t.Fatal(len(got))
	}
}

func TestParseKey(t *testing.T) {
	for in, want := range map[string]string{
		"OPS-12": "OPS-12", " ops-12 ": "OPS-12", "https://jira.example.org/browse/OPS-12": "OPS-12", "https://jira.example.org/browse/OPS-12/?focus=1": "OPS-12",
		"https://jira.example.org/jira/software/projects/OPS/boards/1?selectedIssue=OPS-12": "OPS-12", "OPS": "", "": "", "../OPS-12?x": "", "https://jira.example.org/": "",
	} {
		if got, ok := ParseKey(in); ok != (want != "") || ok && got != want {
			t.Errorf("%q: %q %v", in, got, ok)
		}
	}
}
