package collector

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"

	"github.com/bananaops/patchscape/internal/ingest"
)

func pod(name, owner, app string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"shop","labels":{"app":%q},"ownerReferences":[{"kind":"Deployment","name":%q,"controller":true}]},"spec":{"containers":[{"name":"main","image":"x:1"}]},"status":{"phase":"Running"}}`, name, app, owner)
}

func svc(name, typ, app, annotations, status string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"shop","annotations":{%s}},"spec":{"type":%q,"selector":{"app":%q}},"status":{"loadBalancer":{"ingress":[%s]}}}`, name, annotations, typ, app, status)
}

func ing(name, class, backend, status string) string {
	return fmt.Sprintf(`{"metadata":{"name":%q,"namespace":"shop"},"spec":{"ingressClassName":%q,"rules":[{"host":%q,"http":{"paths":[{"backend":{"service":{"name":%q}}}]}}]},"status":{"loadBalancer":{"ingress":[%s]}}}`, name, class, name+".example.org", backend, status)
}

func TestExposure(t *testing.T) {
	names := []string{"web", "api", "admin", "batch", "odd", "ops", "edge", "lost"}
	var deps, pods []string
	for _, n := range names {
		deps = append(deps, deployment(n, "x:1", 1))
		pods = append(pods, pod(n+"-1", n, n))
	}
	lists := map[string][]string{
		pDeployments: deps,
		pPods:        pods,
		"/api/v1/services": {
			svc("web", "ClusterIP", "web", "", ""),
			svc("api", "ClusterIP", "api", "", ""),
			svc("admin", "LoadBalancer", "admin", `"service.beta.kubernetes.io/aws-load-balancer-scheme":"internal"`, ""),
			svc("odd", "ClusterIP", "odd", "", ""),
			svc("ops", "NodePort", "ops", "", ""),
			svc("edge", "ClusterIP", "edge", "", ""),
			svc("lost", "LoadBalancer", "lost", "", `{"hostname":"broken.example.net"}`),
		},
		"/apis/networking.k8s.io/v1/ingresses": {
			ing("web", "lb", "web", `{"hostname":"public-lb.example.net"}`),
			ing("api", "private", "api", ""),
			ing("api-lb", "lb", "api", `{"hostname":"private-lb.example.net"}`),
			ing("odd", "mystery", "odd", ""),
		},
		"/apis/gateway.networking.k8s.io/v1/gateways": {
			`{"metadata":{"name":"gw","namespace":"infra"},"status":{"addresses":[{"type":"IPAddress","value":"203.0.113.7"}]}}`,
		},
		"/apis/gateway.networking.k8s.io/v1/httproutes": {
			`{"metadata":{"name":"edge","namespace":"shop"},"spec":{"hostnames":["edge.example.org"],"parentRefs":[{"name":"gw","namespace":"infra"}],"rules":[{"backendRefs":[{"name":"edge"}]}]}}`,
		},
	}
	opt, err := ParseOptions("private=internal", "")
	if err != nil {
		t.Fatal(err)
	}
	opt.Resolve = func(_ context.Context, host string) ([]netip.Addr, error) {
		switch host {
		case "public-lb.example.net":
			return []netip.Addr{netip.MustParseAddr("10.0.0.1"), netip.MustParseAddr("198.51.100.4")}, nil
		case "private-lb.example.net":
			return []netip.Addr{netip.MustParseAddr("10.0.0.2")}, nil
		}
		return nil, errors.New("no such host")
	}
	r, err := Collect(context.Background(), fakeKube(t, lists, nil), opt)
	if err != nil {
		t.Fatal(err)
	}
	got := byKey(r)
	for name, want := range map[string]string{
		"web":   ingest.Exposed,         // public address behind its Ingress
		"api":   ingest.Internal,        // private class and private load balancer
		"admin": ingest.Internal,        // internal scheme annotation
		"batch": ingest.Internal,        // nothing reaches it
		"odd":   ingest.UnknownExposure, // class not described
		"ops":   ingest.UnknownExposure, // NodePort
		"edge":  ingest.Exposed,         // HTTPRoute on a public gateway
		"lost":  ingest.UnknownExposure, // address that does not resolve
	} {
		c := got["shop/Deployment/"+name]
		if c.Exposure != want {
			t.Errorf("%s: %s %v, want %s", name, c.Exposure, c.ExposedBy, want)
		}
	}
	if via := got["shop/Deployment/web"].ExposedBy; len(via) != 1 || !strings.Contains(via[0], "web.example.org") || !strings.Contains(via[0], "public address") {
		t.Errorf("evidence: %v", via)
	}

	// A listing that is refused never makes a component internal.
	r, err = Collect(context.Background(), fakeKube(t, lists, map[string]int{"/apis/networking.k8s.io/v1/ingresses": 403}), opt)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range r.Components {
		if c.Exposure != ingest.UnknownExposure {
			t.Errorf("%s: %s with Ingresses unreadable", c.Key, c.Exposure)
		}
	}
	if _, err := ParseOptions("a=public", ""); err == nil {
		t.Error("want an error on an unknown exposure")
	}
}
