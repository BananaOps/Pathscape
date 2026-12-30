package collector

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/bananaops/patchscape/internal/ingest"
)

func fakeKube(t *testing.T, lists map[string][]string, status map[string]int) *Kube {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c := status[r.URL.Path]; c != 0 {
			http.Error(w, "refused", c)
			return
		}
		// One item for each page, to exercise pagination.
		items, at := lists[r.URL.Path], 0
		fmt.Sscan(r.URL.Query().Get("continue"), &at)
		next, item := "", ""
		if at < len(items) {
			item = items[at]
		}
		if at+1 < len(items) {
			next = fmt.Sprint(at + 1)
		}
		fmt.Fprintf(w, `{"metadata":{"continue":%q},"items":[%s]}`, next, item)
	}))
	t.Cleanup(srv.Close)
	return Proxy(srv.URL)
}

const (
	pReports     = "/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports"
	pDeployments = "/apis/apps/v1/deployments"
	pReplicaSets = "/apis/apps/v1/replicasets"
	pPods        = "/api/v1/pods"
)

func deployment(name, image string, replicas int) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"shop"},"spec":{"replicas":%d,"template":{"spec":{"containers":[{"name":"main","image":%q}]}}}}`, name, replicas, image)
}

func replicaSet(name, owner string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"shop","ownerReferences":[{"kind":"Deployment","name":%q,"controller":true}]}}`, name, owner)
}

func report(kind, name, repo, tag, at, cve string) string {
	return fmt.Sprintf(`{"metadata":{"labels":{"trivy-operator.resource.kind":%q,"trivy-operator.resource.name":%q,"trivy-operator.resource.namespace":"shop","trivy-operator.container.name":"main"}},
		"report":{"updateTimestamp":%q,"artifact":{"repository":%q,"tag":%q},"os":{"family":"debian","name":"11","eosl":true},
		"vulnerabilities":[{"vulnerabilityID":%q,"resource":"openssl","installedVersion":"1","fixedVersion":"2","severity":"HIGH","score":7.5}]}}`, kind, name, at, repo, tag, cve)
}

func byKey(r *ingest.Report) map[string]ingest.Component {
	m := map[string]ingest.Component{}
	for _, c := range r.Components {
		m[c.Key] = c
	}
	return m
}

func TestCollect(t *testing.T) {
	k := fakeKube(t, map[string][]string{
		pDeployments: {deployment("web", "nginx:1.27", 2), deployment("late", "app:2.0", 1), deployment("off", "app:1.0", 0)},
		pReplicaSets: {replicaSet("web-old", "web"), replicaSet("web-new", "web"), replicaSet("late-1", "late")},
		pReports: {
			report("ReplicaSet", "web-old", "library/nginx", "1.26", "2026-01-03T00:00:00Z", "CVE-0000-0001"),
			report("ReplicaSet", "web-new", "library/nginx", "1.27", "2026-01-02T00:00:00Z", "CVE-0000-0002"),
			report("ReplicaSet", "late-1", "app", "1.9", "2026-01-02T00:00:00Z", "CVE-0000-0003"),
			report("Pod", "db-0", "postgres", "16", "2026-01-02T00:00:00Z", "CVE-0000-0004"),
		},
		pPods: {
			`{"metadata":{"name":"web-new-x","namespace":"shop","ownerReferences":[{"kind":"ReplicaSet","name":"web-new","controller":true}]},"status":{"phase":"Running"}}`,
			`{"metadata":{"name":"db-0","namespace":"shop","ownerReferences":[{"kind":"Cluster","name":"db","controller":true}]},"spec":{"containers":[{"name":"main","image":"postgres:16"}]},"status":{"phase":"Running"}}`,
			`{"metadata":{"name":"done","namespace":"shop"},"spec":{"containers":[{"name":"main","image":"x"}]},"status":{"phase":"Succeeded"}}`,
		},
	}, nil)
	r, err := Collect(context.Background(), k, Options{})
	if err != nil {
		t.Fatal(err)
	}
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	got := byKey(r)
	if len(got) != 3 {
		b, _ := json.Marshal(r.Components)
		t.Fatalf("want web, late and db, got %s", b)
	}
	web := got["shop/Deployment/web"].Targets[0]
	if !web.Scanned || len(web.Findings) != 1 || web.Findings[0].Vulnerability != "CVE-0000-0002" || !web.EndOfSupport || web.OS != "debian 11" {
		t.Errorf("web must use the report of the running image: %+v", web)
	}
	if late := got["shop/Deployment/late"].Targets[0]; late.Scanned || len(late.Findings) != 0 {
		t.Errorf("a report on a previous image must not count: %+v", late)
	}
	if db := got["shop/Cluster/db"]; len(db.Targets) != 1 || !db.Targets[0].Scanned {
		t.Errorf("a pod run by an operator must be reported: %+v", db)
	}
}

func TestCollectFailsAsAWhole(t *testing.T) {
	for path, want := range map[string]string{pReports: "not installed", pPods: "/api/v1/pods"} {
		code := http.StatusForbidden
		if path == pReports {
			code = http.StatusNotFound
		}
		if _, err := Collect(context.Background(), fakeKube(t, nil, map[string]int{path: code}), Options{}); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v", path, err)
		}
	}
}

func TestSameImage(t *testing.T) {
	for _, c := range []struct {
		image, repo, tag, digest string
		want                     bool
	}{
		{"nginx", "library/nginx", "latest", "", true},
		{"registry:5000/team/app:1", "team/app", "1", "", true},
		{"registry:5000/team/app", "team/app", "latest", "", true},
		{"app:1", "app", "2", "", false},
		{"app@sha256:aa", "app", "", "sha256:aa", true},
		{"app@sha256:aa", "app", "", "sha256:bb", false},
		{"app:1@sha256:aa", "app", "1", "", true},
		{"app:1", "other", "1", "", false},
	} {
		if got := sameImage(c.image, c.repo, c.tag, c.digest); got != c.want {
			t.Errorf("%+v: got %v", c, got)
		}
	}
}
