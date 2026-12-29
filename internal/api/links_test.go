package api

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/ingest"
	"github.com/bananaops/patchscape/internal/store"
)

// People with a writing role draw links between components; every change
// is kept, with its author.
func TestLinks(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	session := func(role string) string {
		token := "links-" + role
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

	e.want("two components", ingest.Report{Status: ingest.Success, Components: []ingest.Component{
		{Key: "a/Deployment/front", Name: "front", Kind: "Deployment", Targets: []ingest.Target{{Name: "app", Version: "example/front:1", Scanned: true}}},
		{Key: "a/StatefulSet/db", Name: "db", Kind: "StatefulSet", Targets: []ingest.Target{{Name: "db", Version: "example/db:1", Scanned: true}}},
	}}, 0, 0, 0)
	var comps []store.Component
	e.get("/api/v1/components", "reader", &comps)
	ids := map[string]int64{}
	for _, c := range comps {
		ids[c.Name] = c.ID
	}
	link := map[string]any{"from": ids["front"], "to": ids["db"], "kind": "data", "note": "orders"}

	if code := call("POST", "/api/v1/links", reader, link, nil); code != 403 {
		t.Fatalf("a reader must not draw links: %d", code)
	}
	for what, bad := range map[string]map[string]any{
		"itself":       {"from": ids["db"], "to": ids["db"], "kind": "data"},
		"unknown kind": {"from": ids["front"], "to": ids["db"], "kind": "magic"},
	} {
		if code := call("POST", "/api/v1/links", ops, bad, nil); code != 400 {
			t.Errorf("%s: %d", what, code)
		}
	}
	if code := call("POST", "/api/v1/links", ops, map[string]any{"from": ids["front"], "to": 999999, "kind": "data"}, nil); code != 404 {
		t.Errorf("unknown component: %d", code)
	}
	var l store.Link
	if code := call("POST", "/api/v1/links", ops, link, &l); code != 200 || l.ID == 0 || l.CreatedBy != "Bob Example" {
		t.Fatalf("draw: %d %+v", code, l)
	}
	if code := call("POST", "/api/v1/links", ops, link, nil); code != 400 {
		t.Errorf("twice: %d", code)
	}
	var list []store.Link
	if code := e.get("/api/v1/links", "reader", &list); code != 200 || len(list) != 1 || list[0].Kind != "data" {
		t.Fatalf("list: %d %+v", code, list)
	}
	if code := call("DELETE", fmt.Sprintf("/api/v1/links/%d", l.ID), reader, nil, nil); code != 403 {
		t.Errorf("a reader must not remove links: %d", code)
	}
	if code := call("DELETE", fmt.Sprintf("/api/v1/links/%d", l.ID), ops, nil, nil); code != 200 {
		t.Errorf("remove: %d", code)
	}
	if code := call("DELETE", fmt.Sprintf("/api/v1/links/%d", l.ID), ops, nil, nil); code != 404 {
		t.Errorf("remove twice: %d", code)
	}
	var events []store.LinkEvent
	e.get("/api/v1/links/events", "reader", &events)
	if len(events) != 2 || events[0].Action != "deleted" || events[1].Action != "created" || events[0].Name != "Bob Example" {
		t.Fatalf("events: %+v", events)
	}
	var data struct{ From, To string }
	json.Unmarshal(events[1].Data, &data)
	if data.From != "cluster-a/a/Deployment/front" || data.To != "cluster-a/a/StatefulSet/db" {
		t.Errorf("history names the components: %+v", data)
	}
}
