package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/store"
)

func TestMCPOverHTTP(t *testing.T) {
	p := newIDP(t)
	e := setupWith(t, auth.Config{
		Issuer: p.srv.URL, ClientID: "patchscape", ClientSecret: "secret", Audience: "patchscape-api", PublicURL: "self",
		RoleMap: map[string][]string{"all-staff": {auth.Reader}, "ops-team": {auth.Ops}}, MCPScopes: []string{"openid", "patchscape"},
	})
	e.want("scan", success(targets{"web": target("1", true, "CVE-0000-0001"), "db": target("1", true)}), 1, 0, 0)

	post := func(token, body string) (*http.Response, map[string]any) {
		req, _ := http.NewRequest(http.MethodPost, e.url+"/mcp", strings.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Accept", "application/json, text/event-stream")
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		var m map[string]any
		b, _ := io.ReadAll(res.Body)
		json.Unmarshal(b, &m)
		return res, m
	}
	const list = `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"list_components","arguments":{}}}`

	// Without a token: a challenge that names the protected resource metadata.
	res, _ := post("", list)
	if res.StatusCode != 401 || !strings.Contains(res.Header.Get("WWW-Authenticate"), `resource_metadata="`+e.url+`/.well-known/oauth-protected-resource/mcp"`) {
		t.Fatalf("no token: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
	}
	var meta map[string]any
	if code := e.get("/.well-known/oauth-protected-resource/mcp", "", &meta); code != 200 || meta["resource"] != e.url+"/mcp" ||
		meta["authorization_servers"].([]any)[0] != p.srv.URL || len(meta["scopes_supported"].([]any)) != 2 {
		t.Fatalf("metadata: %d %v", code, meta)
	}

	// An access token of the provider, for Patchscape, with a reader group.
	p.groups = []string{"all-staff"}
	token := p.sign("patchscape-api", nil)
	res, m := post(token, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{}}}`)
	if res.StatusCode != 200 || m["result"].(map[string]any)["protocolVersion"] != "2025-06-18" {
		t.Fatalf("initialize: %d %v", res.StatusCode, m)
	}
	if res, _ := post(token, `{"jsonrpc":"2.0","method":"notifications/initialized"}`); res.StatusCode != 202 {
		t.Errorf("notification: %d", res.StatusCode)
	}
	res, m = post(token, list)
	content := m["result"].(map[string]any)["content"].([]any)[0].(map[string]any)["text"].(string)
	if res.StatusCode != 200 || !strings.Contains(content, `"name":"web"`) || m["result"].(map[string]any)["isError"] == true {
		t.Fatalf("list: %d %v", res.StatusCode, m)
	}

	// Writing tools: a reader is refused, ops may, and it shows as MCP.
	text := func(m map[string]any) (string, bool) {
		r := m["result"].(map[string]any)
		return r["content"].([]any)[0].(map[string]any)["text"].(string), r["isError"] == true
	}
	var comps []store.Component
	e.get("/api/v1/components", "reader", &comps)
	ids := map[string]int64{}
	for _, c := range comps {
		ids[c.Name] = c.ID
	}
	setCritical := fmt.Sprintf(`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"set_component_context","arguments":{"id":%d,"critical":true,"owner":"team-web"}}}`, ids["web"])
	if _, m := post(token, setCritical); !strings.Contains(fmt.Sprint(text(m)), "ops, security or admin") {
		t.Errorf("a reader cannot write through MCP: %v", m)
	}
	p.groups = []string{"ops-team"}
	opsToken := p.sign("patchscape-api", nil)
	if _, m := post(opsToken, setCritical); func() bool { s, isErr := text(m); return isErr || !strings.Contains(s, `"critical":true`) }() {
		t.Fatalf("ops sets the context: %v", m)
	}
	var events []store.ContextEvent
	e.get(fmt.Sprintf("/api/v1/components/%d/context/events", ids["web"]), "reader", &events)
	if len(events) != 1 || events[0].Via != "mcp" || events[0].Name != "Ada Example" {
		t.Errorf("the change shows as MCP: %+v", events)
	}
	addLink := fmt.Sprintf(`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"add_link","arguments":{"from":%d,"to":%d,"kind":"data"}}}`, ids["web"], ids["db"])
	if _, m := post(opsToken, addLink); func() bool { _, isErr := text(m); return isErr }() {
		t.Fatalf("ops draws a link: %v", m)
	}
	var linkEvents []store.LinkEvent
	e.get("/api/v1/links/events", "reader", &linkEvents)
	if len(linkEvents) != 1 || linkEvents[0].Via != "mcp" {
		t.Errorf("the link shows as MCP: %+v", linkEvents)
	}
	_, m = post(opsToken, `{"jsonrpc":"2.0","id":5,"method":"tools/list"}`)
	if n := len(m["result"].(map[string]any)["tools"].([]any)); n != 8 {
		t.Errorf("tools over HTTP: %d", n)
	}

	// A token for another audience, or a person with no role, is refused.
	if res, _ := post(p.sign("other-app", nil), list); res.StatusCode != 401 {
		t.Errorf("other audience: %d", res.StatusCode)
	}
	p.groups = []string{"nobody"}
	if res, _ := post(p.sign("patchscape-api", nil), list); res.StatusCode != 403 {
		t.Errorf("no role: %d", res.StatusCode)
	}
	// Only POST: the server opens no stream.
	req, _ := http.NewRequest(http.MethodGet, e.url+"/mcp", nil)
	req.Header.Set("Authorization", "Bearer "+token)
	if res, err := http.DefaultClient.Do(req); err != nil || res.StatusCode != 405 {
		t.Errorf("GET: %v %v", err, res.StatusCode)
	}
}
