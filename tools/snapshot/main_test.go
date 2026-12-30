package main

import (
	"context"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/bananaops/patchscape/internal/collector"
)

func TestSplitImage(t *testing.T) {
	for image, want := range map[string][3]string{
		"nginx":                         {"nginx", "latest", ""},
		"nginx:1.27":                    {"nginx", "1.27", ""},
		"example.org/team/app:2.0":      {"team/app", "2.0", ""},
		"localhost:5000/app@sha256:abc": {"app", "", "sha256:abc"},
		"registry.example.org:443/a/b:1@sha256:abc": {"a/b", "1", "sha256:abc"},
	} {
		r, tag, d := splitImage(image)
		if got := [3]string{r, tag, d}; got != want {
			t.Errorf("%s: got %v, want %v", image, got, want)
		}
	}
}

func write(t *testing.T, dir, path, content string) {
	t.Helper()
	p := filepath.Join(dir, path)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
}

// TestReplay builds a snapshot, then runs the real collector on it.
func TestReplay(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "kube/apis/apps/v1/deployments", `{"items":[{"metadata":{"name":"web","namespace":"shop"},
		"spec":{"replicas":1,"template":{"spec":{"containers":[{"name":"app","image":"example.org/shop/web:1.0"},{"name":"proxy","image":"example.org/proxy:2"}]}}}}]}`)
	write(t, dir, "kube/apis/apps/v1/replicasets", `{"items":[{"metadata":{"name":"web-5d4f","namespace":"shop",
		"ownerReferences":[{"kind":"Deployment","name":"web","controller":true}]}}]}`)
	write(t, dir, "kube/api/v1/pods", `{"items":[{"metadata":{"name":"web-5d4f-x2","namespace":"shop",
		"ownerReferences":[{"kind":"ReplicaSet","name":"web-5d4f","controller":true}]},
		"spec":{"containers":[{"name":"app","image":"example.org/shop/web:1.0"},{"name":"proxy","image":"example.org/proxy:2"}]},
		"status":{"phase":"Running"}}]}`)
	// A cron job with no job running is still scanned, from its template.
	write(t, dir, "kube/apis/batch/v1/cronjobs", `{"items":[{"metadata":{"name":"backup","namespace":"shop"},
		"spec":{"jobTemplate":{"spec":{"template":{"spec":{"containers":[{"name":"run","image":"example.org/shop/web:1.0"}]}}}}}}]}`)
	for _, p := range []string{"apis/apps/v1/statefulsets", "apis/apps/v1/daemonsets", "apis/batch/v1/jobs"} {
		write(t, dir, "kube/"+p, `{"items":[]}`)
	}
	// The proxy image has no scan: its target must stay unscanned.
	write(t, dir, "images.tsv", "example.org/shop/web:1.0\tweb.json\nexample.org/proxy:2\tmissing.json\n")
	write(t, dir, "trivy/web.json", `{"CreatedAt":"2026-01-02T03:04:05Z","Metadata":{"OS":{"Family":"debian","Name":"12.5"}},
		"Results":[{"Vulnerabilities":[{"VulnerabilityID":"CVE-2023-4863","PkgName":"libwebp7","InstalledVersion":"1.2.4","FixedVersion":"1.2.4+deb12u1",
		"Severity":"HIGH","CVSS":{"nvd":{"V3Score":8.8}}}]},{"Vulnerabilities":[{"VulnerabilityID":"CVE-2023-44487","PkgName":"golang.org/x/net","InstalledVersion":"v0.15.0","Severity":"MEDIUM"}]}]}`)

	if err := reports(dir); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(handler(filepath.Join(dir, "kube")))
	defer srv.Close()
	r, err := collector.Collect(context.Background(), collector.Proxy(srv.URL), collector.Options{})
	if err != nil {
		t.Fatal(err)
	}
	if len(r.Components) != 2 || r.Components[0].Key != "shop/CronJob/backup" || r.Components[1].Key != "shop/Deployment/web" {
		t.Fatalf("components: %+v", r.Components)
	}
	if tg := r.Components[0].Targets[0]; !tg.Scanned || len(tg.Findings) != 2 {
		t.Fatalf("cron job target: %+v", tg)
	}
	targets := map[string]int{}
	for _, tg := range r.Components[1].Targets {
		if tg.Scanned {
			targets[tg.Name] = len(tg.Findings)
		} else {
			targets[tg.Name] = -1
		}
	}
	if targets["app"] != 2 || targets["proxy"] != -1 {
		t.Fatalf("targets: %v", targets)
	}
	if f := r.Components[1].Targets[0].Findings[0]; f.Score == nil || *f.Score != 8.8 {
		t.Fatalf("score: %+v", f)
	}
}
