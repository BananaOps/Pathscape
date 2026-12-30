package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/jira"
	"github.com/bananaops/patchscape/internal/jira/jiratest"
	"github.com/bananaops/patchscape/internal/store"
)

// A ticket follows precise findings. Its state comes from Jira, the proof
// that the work is done comes from the scans, and neither replaces the other.
func TestTickets(t *testing.T) {
	fake := &jiratest.Server{Token: "secret"}
	srv := httptest.NewServer(fake)
	defer srv.Close()
	j, err := jira.New(jira.Config{URL: srv.URL, Token: "secret", Project: "OPS", Labels: []string{"security"}, Language: "en",
		Priorities: map[string]string{"planned": "Medium"}, Fields: map[string]any{"parent": map[string]string{"key": "OPS-100"}}})
	if err != nil {
		t.Fatal(err)
	}
	e := setupTracker(t, auth.Config{}, nil, j)
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for _, role := range []string{"ops", "reader"} {
		if err := s.CreateSession(ctx, "tk-"+role, store.Session{Subject: "u-" + role, Name: "Bob Example", Roles: []string{role}, ExpiresAt: time.Now().Add(time.Hour)}); err != nil {
			t.Fatal(err)
		}
	}
	send := func(role, path string, in, out any) (int, string) {
		b, _ := json.Marshal(in)
		req, _ := http.NewRequest("POST", e.url+path, bytes.NewReader(b))
		req.AddCookie(&http.Cookie{Name: "patchscape_session", Value: "tk-" + role})
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Error(err)
			return 0, ""
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		if out != nil && res.StatusCode == 200 {
			if err := json.Unmarshal(raw, out); err != nil {
				t.Error(err)
			}
		}
		return res.StatusCode, string(raw)
	}
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	sync1 := func() {
		t.Helper()
		if err := jira.Sync(ctx, s, j, log); err != nil {
			t.Fatal(err)
		}
	}
	tickets := func() []store.Ticket {
		t.Helper()
		var out struct {
			Enabled bool
			Project string
			Tickets []store.Ticket
		}
		if e.get("/api/v1/tickets", "reader", &out); !out.Enabled || out.Project != "OPS" {
			t.Fatalf("tickets: %+v", out)
		}
		return out.Tickets
	}
	state := func(what, want string) {
		t.Helper()
		if l := tickets(); len(l) != 1 || l[0].State != want {
			t.Fatalf("%s: want %s, got %+v", what, want, l)
		}
	}

	const a, b = "CVE-0000-0001", "CVE-0000-0002"
	scan := func(cves ...string) ingest.Report {
		t := target("1", true, cves...)
		for i := range t.Findings {
			t.Findings[i].Fixed = "2+deb1"
		}
		r := success(targets{"web": t, "db": t})
		r.StartedAt, r.FinishedAt = time.Now().Add(-time.Hour), time.Now().Add(-time.Minute)
		return r
	}
	e.want("scan", scan(a, b), 4, 0, 0)
	var found []store.Finding
	e.get("/api/v1/vulnerabilities/"+a+"/findings", "reader", &found)
	ids := []int64{found[0].ID, found[1].ID}
	in := map[string]any{"findings": ids, "note": "see the wiki"}

	// The text: both components, and names that cannot act as markup.
	var d jira.Draft
	if code, msg := send("ops", "/api/v1/tickets/preview", in, &d); code != 200 {
		t.Fatal(code, msg)
	}
	if d.Title != "Upgrade openssl to 2+deb1 on 2 components" || d.Components != 2 || d.Vulnerabilities != 1 || d.Deadline == nil ||
		!strings.Contains(d.Description, `2\+deb1`) || !strings.Contains(d.Description, "see the wiki") {
		t.Fatalf("draft: %+v", d)
	}
	if code, _ := send("reader", "/api/v1/tickets", in, nil); code != 403 {
		t.Fatalf("a reader makes no ticket: %d", code)
	}
	if len(fake.Issues) != 0 {
		t.Fatal("a preview sends nothing")
	}

	// A refusal is shown and leaves nothing behind.
	fake.Refuse = map[string]string{"parent": "Parent is required elsewhere"}
	if code, msg := send("ops", "/api/v1/tickets", in, nil); code != 400 || !strings.Contains(msg, "Parent is required") || len(tickets()) != 0 {
		t.Fatal("refusal:", code, msg)
	}
	// Fields missing from the screen are given up, once.
	fake.Refuse = map[string]string{"duedate": "not on the screen"}
	// Two clicks at once make one ticket.
	var wg sync.WaitGroup
	codes := make([]int, 4)
	for i := range codes {
		wg.Go(func() { codes[i], _ = send("ops", "/api/v1/tickets", in, nil) })
	}
	wg.Wait()
	slices.Sort(codes)
	if !slices.Equal(codes, []int{200, 400, 400, 400}) || len(fake.Issues) != 1 {
		t.Fatalf("one ticket: %v, %d in Jira", codes, len(fake.Issues))
	}
	f := fake.Issues[0].Fields
	if _, due := f["duedate"]; due || f["priority"] == nil || f["parent"] == nil || len(f["labels"].([]any)) != 3 {
		t.Fatalf("fields: %v", f)
	}
	e.get("/api/v1/vulnerabilities/"+a+"/findings", "reader", &found)
	if found[0].TicketID == nil || found[1].TicketID == nil {
		t.Fatal("findings must name their ticket")
	}
	sync1()
	state("created", store.TicketOpen)
	if l := tickets(); l[0].Key != "OPS-1" || l[0].Status != "To Do" || l[0].Open != 2 || l[0].CreatedBy != "Bob Example" || len(l[0].Components) != 2 {
		t.Fatalf("ticket: %+v", l[0])
	}

	// Closed in Jira: nothing closes here, and a later scan tells the truth.
	fake.Move("OPS-1", "Done", "done")
	sync1()
	state("done, no scan since", store.TicketToVerify)
	r := scan(a, b)
	r.StartedAt, r.FinishedAt = time.Now().Add(time.Hour), time.Now().Add(time.Hour+time.Second)
	e.want("same flaws", r, 0, 0, 0)
	state("done, yet still there", store.TicketStillOpen)
	fake.Move("OPS-1", "To Do", "new")
	sync1()
	state("opened again", store.TicketOpen)
	r = scan(b)
	r.StartedAt, r.FinishedAt = time.Now().Add(2*time.Hour), time.Now().Add(2*time.Hour+time.Second)
	e.want("fixed", r, 0, 0, 2)
	state("fixed, ticket not closed", store.TicketToClose)
	fake.Move("OPS-1", "Done", "done")
	sync1()
	state("done and proven", store.TicketDone)
	if code, _ := send("ops", "/api/v1/tickets", in, nil); code != 400 {
		t.Fatalf("closed findings need no ticket: %d", code)
	}

	// Jira creates the ticket, but its answer is lost: it is found by its label.
	e.get("/api/v1/vulnerabilities/"+b+"/findings", "reader", &found)
	fake.Lose, fake.Refuse = true, nil
	var got store.Ticket
	if code, msg := send("ops", "/api/v1/tickets", map[string]any{"findings": []int64{found[0].ID}, "title": "My\ntitle"}, &got); code != 200 || got.State != store.TicketPending || got.Title != "My title" {
		t.Fatal(code, msg)
	}
	old := func() {
		t.Helper()
		if _, err := e.db.Exec(ctx, `UPDATE tickets SET created_at = now() - interval '10 minutes'`); err != nil {
			t.Fatal(err)
		}
	}
	old()
	sync1()
	if l := tickets(); len(l) != 2 || l[0].Key != "OPS-2" || l[0].State != store.TicketOpen {
		t.Fatalf("found again: %+v", l)
	}
	// Jira is down and never got it: forgotten, so it can be asked again.
	fake.Status = 503
	if code, _ := send("ops", "/api/v1/tickets", map[string]any{"findings": []int64{found[1].ID}}, &got); code != 200 || got.State != store.TicketPending {
		t.Fatalf("down: %d %+v", code, got)
	}
	old()
	if err := jira.Sync(ctx, s, j, log); err == nil || len(tickets()) != 3 {
		t.Fatal("while Jira is down, nothing is decided")
	}
	fake.Status = 0
	sync1()
	if n := len(tickets()); n != 2 {
		t.Fatalf("a ticket that never was is forgotten: %d", n)
	}
	// Deleted in Jira: said, and the finding can have another one.
	fake.Issues = fake.Issues[:1]
	sync1()
	if l := tickets(); l[0].State != store.TicketMissing {
		t.Fatalf("deleted: %+v", l)
	}
	if code, msg := send("ops", "/api/v1/tickets", map[string]any{"findings": []int64{found[0].ID}}, nil); code != 200 {
		t.Fatal(code, msg)
	}
}

// Without Jira, the tickets are simply off.
func TestNoTracker(t *testing.T) {
	e := setup(t)
	var out struct {
		Enabled bool
		Tickets []store.Ticket
	}
	if code := e.get("/api/v1/tickets", "reader", &out); code != 200 || out.Enabled || out.Tickets == nil {
		t.Fatalf("%d %+v", code, out)
	}
}

// The background tasks start together: none may keep another from running.
func TestLocksAreApart(t *testing.T) {
	setup(t)
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ran := false
	_, err = s.WithFeedLock(ctx, func() error {
		_, err := s.WithProductLock(ctx, func() error {
			_, err := s.WithTicketLock(ctx, func() error {
				ran = true
				if again, _ := s.WithTicketLock(ctx, func() error { return nil }); again {
					t.Error("two readings at once")
				}
				return nil
			})
			return err
		})
		return err
	})
	if err != nil || !ran {
		t.Fatal(ran, err)
	}
}
