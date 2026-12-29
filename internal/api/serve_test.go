package api

import (
	"compress/gzip"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/bananaops/patchscape/internal/store"
)

func ask(h http.Handler, path string, headers ...string) *http.Response {
	r := httptest.NewRequest("GET", path, nil)
	for i := 0; i < len(headers); i += 2 {
		r.Header.Set(headers[i], headers[i+1])
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w.Result()
}

func TestStatic(t *testing.T) {
	js := strings.Repeat("let a = 1;\n", 500)
	h := Static(fstest.MapFS{"index.html": {Data: []byte("<!doctype html>")}, "app.js": {Data: []byte(js)}, ".gitkeep": {}})
	res := ask(h, "/app.js", "Accept-Encoding", "gzip, br")
	z, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := io.ReadAll(z); string(b) != js || !strings.HasPrefix(res.Header.Get("Content-Type"), "text/javascript") {
		t.Errorf("compressed: %d bytes, %v", len(b), res.Header)
	}
	if again := ask(h, "/app.js", "Accept-Encoding", "gzip", "If-None-Match", res.Header.Get("ETag")); again.StatusCode != 304 {
		t.Errorf("same version: %d", again.StatusCode)
	}
	plain := ask(h, "/app.js")
	if b, _ := io.ReadAll(plain.Body); string(b) != js || plain.Header.Get("Content-Encoding") != "" || plain.Header.Get("ETag") == res.Header.Get("ETag") {
		t.Errorf("plain: %v", plain.Header)
	}
	if res := ask(h, "/"); res.StatusCode != 200 || res.Header.Get("Content-Security-Policy") == "" {
		t.Errorf("index: %d", res.StatusCode)
	}
	for _, p := range []string{"/none", "/.gitkeep"} {
		if res := ask(h, p); res.StatusCode != 404 {
			t.Errorf("%s: %d", p, res.StatusCode)
		}
	}
}

func TestCompress(t *testing.T) {
	long := strings.Repeat("x", 5000)
	h := compress(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/long", "/auth/long":
			reply(w, 201, long)
		case "/api/short":
			fail(w, 404, "not found")
		case "/api/none":
			w.WriteHeader(204)
		}
	}))
	res := ask(h, "/api/long", "Accept-Encoding", "gzip")
	z, err := gzip.NewReader(res.Body)
	if err != nil {
		t.Fatal(err)
	}
	var got string
	if err := json.NewDecoder(z).Decode(&got); err != nil || got != long || res.StatusCode != 201 {
		t.Errorf("long: %d %v", res.StatusCode, err)
	}
	for path, code := range map[string]int{"/api/short": 404, "/api/none": 204, "/auth/long": 201} {
		if res := ask(h, path, "Accept-Encoding", "gzip"); res.StatusCode != code || res.Header.Get("Content-Encoding") != "" {
			t.Errorf("%s: %d %v", path, res.StatusCode, res.Header)
		}
	}
	if res := ask(h, "/api/long", "Accept-Encoding", "gzip;q=0"); res.Header.Get("Content-Encoding") != "" {
		t.Error("gzip refused by the client")
	}
}

// The list of vulnerabilities is filtered and cut by the server.
func TestVulnerabilityPages(t *testing.T) {
	e := setup(t)
	e.want("scan", success(targets{"web": target("1", true, "CVE-0000-0001", "CVE-0000-0002", "CVE-0000-0012")}), 3, 0, 0)
	for query, want := range map[string]struct{ n, total int }{
		"": {3, 3}, "?limit=2": {2, 3}, "?limit=2&offset=2": {1, 3}, "?offset=9": {0, 3},
		"?q=cve-0000-000": {2, 2}, "?id=cve-0000-0001": {1, 1}, "?only=kev": {0, 0},
	} {
		req, _ := http.NewRequest("GET", e.url+"/api/v1/vulnerabilities"+query, nil)
		req.Header.Set("Authorization", "Bearer reader")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		var list []store.Vulnerability
		err = json.NewDecoder(res.Body).Decode(&list)
		res.Body.Close()
		if err != nil || list == nil || len(list) != want.n || res.Header.Get("X-Total-Count") != fmt.Sprint(want.total) {
			t.Errorf("%q: %d of %s, %v", query, len(list), res.Header.Get("X-Total-Count"), err)
		}
	}
	for _, q := range []string{"?limit=x", "?offset=-1", "?only=other"} {
		if code := e.get("/api/v1/vulnerabilities"+q, "reader", nil); code != 400 {
			t.Errorf("%s: %d", q, code)
		}
	}
}
