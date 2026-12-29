package collector

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"

	"github.com/bananaops/patchscape/internal/ingest"
)

// Options holds what the collector cannot read from the cluster.
type Options struct {
	// IngressClasses gives the exposure ("exposed" or "internal") of the
	// Ingresses of a class, for controllers that publish no address on them.
	IngressClasses map[string]string
	// NodePorts is the exposure of a NodePort Service: "unknown" by default,
	// since it depends on the addresses of the nodes.
	NodePorts string
	// Resolve looks up the addresses of a load balancer. Default: DNS.
	Resolve func(ctx context.Context, host string) ([]netip.Addr, error)
}

// ParseOptions reads the ingress classes, as "class=exposed,other=internal",
// and the exposure of NodePort Services.
func ParseOptions(classes, nodePorts string) (Options, error) {
	o := Options{IngressClasses: map[string]string{}, NodePorts: nodePorts}
	valid := func(x string) bool { return x == ingest.Exposed || x == ingest.Internal || x == ingest.UnknownExposure }
	if nodePorts != "" && !valid(nodePorts) {
		return o, fmt.Errorf("NodePort exposure %q: want exposed, internal or unknown", nodePorts)
	}
	for _, kv := range strings.Split(classes, ",") {
		if kv = strings.TrimSpace(kv); kv == "" {
			continue
		}
		k, v, ok := strings.Cut(kv, "=")
		if !ok || k == "" || !valid(v) {
			return o, fmt.Errorf("ingress class %q: want <class>=exposed or <class>=internal", kv)
		}
		o.IngressClasses[k] = v
	}
	return o, nil
}

type podRef struct {
	labels map[string]string
	root   ref
}

type lbStatus struct {
	Ingress []struct {
		IP       string `json:"ip"`
		Hostname string `json:"hostname"`
	} `json:"ingress"`
}

type service struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Type     string            `json:"type"`
		Selector map[string]string `json:"selector"`
	} `json:"spec"`
	Status struct {
		LoadBalancer lbStatus `json:"loadBalancer"`
	} `json:"status"`
}

type backend struct {
	Service *struct {
		Name string `json:"name"`
	} `json:"service"`
}

type ingressRes struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		IngressClassName string   `json:"ingressClassName"`
		DefaultBackend   *backend `json:"defaultBackend"`
		Rules            []struct {
			Host string `json:"host"`
			HTTP *struct {
				Paths []struct {
					Backend backend `json:"backend"`
				} `json:"paths"`
			} `json:"http"`
		} `json:"rules"`
	} `json:"spec"`
	Status struct {
		LoadBalancer lbStatus `json:"loadBalancer"`
	} `json:"status"`
}

type objRef struct {
	Kind      string `json:"kind"`
	Name      string `json:"name"`
	Namespace string `json:"namespace"`
}

type gateway struct {
	Metadata meta `json:"metadata"`
	Status   struct {
		Addresses []struct {
			Type  string `json:"type"`
			Value string `json:"value"`
		} `json:"addresses"`
	} `json:"status"`
}

type httpRoute struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Hostnames  []string `json:"hostnames"`
		ParentRefs []objRef `json:"parentRefs"`
		Rules      []struct {
			BackendRefs []objRef `json:"backendRefs"`
		} `json:"rules"`
	} `json:"spec"`
}

// A way into a set of pods, and what is known of it.
type entry struct {
	exposure string // exposed, internal or unknown
	via      string
}

// Annotations of cloud controllers that say if a load balancer is internal.
var lbAnnotations = []struct{ key, value, exposure string }{
	{"service.beta.kubernetes.io/aws-load-balancer-scheme", "internet-facing", ingest.Exposed},
	{"service.beta.kubernetes.io/aws-load-balancer-scheme", "internal", ingest.Internal},
	{"service.beta.kubernetes.io/aws-load-balancer-internal", "true", ingest.Internal},
	{"service.beta.kubernetes.io/azure-load-balancer-internal", "true", ingest.Internal},
	{"networking.gke.io/load-balancer-type", "Internal", ingest.Internal},
	{"alb.ingress.kubernetes.io/scheme", "internet-facing", ingest.Exposed},
	{"alb.ingress.kubernetes.io/scheme", "internal", ingest.Internal},
}

// exposures reads Services, Ingresses and Gateway routes, and returns the
// exposure of each component. A resource it cannot list makes every component
// unknown, never internal.
func exposures(ctx context.Context, k *Kube, opt Options, pods []podRef) func(ref) (string, []string) {
	if opt.Resolve == nil {
		opt.Resolve = func(ctx context.Context, host string) ([]netip.Addr, error) {
			return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		}
	}
	if opt.NodePorts == "" {
		opt.NodePorts = ingest.UnknownExposure
	}
	all := func(why string) func(ref) (string, []string) {
		return func(ref) (string, []string) { return ingest.UnknownExposure, []string{why} }
	}
	services, err := list[service](ctx, k, "/api/v1/services")
	if err != nil {
		return all("Services could not be read: " + err.Error())
	}
	ingresses, err := list[ingressRes](ctx, k, "/apis/networking.k8s.io/v1/ingresses")
	if err != nil {
		return all("Ingresses could not be read: " + err.Error())
	}
	gateways, err := list[gateway](ctx, k, "/apis/gateway.networking.k8s.io/v1/gateways")
	var routes []httpRoute
	if err == nil {
		routes, err = list[httpRoute](ctx, k, "/apis/gateway.networking.k8s.io/v1/httproutes")
	}
	if err != nil && !errors.Is(err, errNoResource) {
		return all("Gateway routes could not be read: " + err.Error())
	}

	// Entries by Service, as namespace/name.
	bySvc := map[string][]entry{}
	add := func(ns, svc string, e entry) { bySvc[ns+"/"+svc] = append(bySvc[ns+"/"+svc], e) }
	for _, s := range services {
		name := s.Metadata.Namespace + "/" + s.Metadata.Name
		switch s.Spec.Type {
		case "LoadBalancer":
			x, addr := opt.address(ctx, s.Status.LoadBalancer)
			if x == "" {
				x = annotated(s.Metadata.Annotations)
			}
			if x == "" {
				x, addr = ingest.UnknownExposure, "no address and no known scheme"
			}
			add(s.Metadata.Namespace, s.Metadata.Name, entry{x, fmt.Sprintf("Service %s, load balancer %s", name, addr)})
		case "NodePort":
			add(s.Metadata.Namespace, s.Metadata.Name, entry{opt.NodePorts, "Service " + name + ", NodePort"})
		}
	}
	for _, in := range ingresses {
		x, addr := opt.address(ctx, in.Status.LoadBalancer)
		class := in.Spec.IngressClassName
		if class == "" {
			class = in.Metadata.Annotations["kubernetes.io/ingress.class"]
		}
		if x == "" {
			x = annotated(in.Metadata.Annotations)
			addr = "scheme annotation"
		}
		if x == "" {
			if x = opt.IngressClasses[class]; x != "" {
				addr = "class " + class
			}
		}
		if x == "" {
			x, addr = ingest.UnknownExposure, "class "+class+" not described"
		}
		var hosts []string
		var backs []*backend
		if in.Spec.DefaultBackend != nil {
			backs = append(backs, in.Spec.DefaultBackend)
		}
		for _, r := range in.Spec.Rules {
			if r.Host != "" {
				hosts = append(hosts, r.Host)
			}
			if r.HTTP != nil {
				for i := range r.HTTP.Paths {
					backs = append(backs, &r.HTTP.Paths[i].Backend)
				}
			}
		}
		e := entry{x, fmt.Sprintf("Ingress %s/%s%s, %s", in.Metadata.Namespace, in.Metadata.Name, hostList(hosts), addr)}
		for _, b := range backs {
			if b.Service != nil {
				add(in.Metadata.Namespace, b.Service.Name, e)
			}
		}
	}
	gw := map[string]entry{}
	for _, g := range gateways {
		var st lbStatus
		for _, a := range g.Status.Addresses {
			if a.Type == "Hostname" {
				st.Ingress = append(st.Ingress, struct {
					IP       string `json:"ip"`
					Hostname string `json:"hostname"`
				}{Hostname: a.Value})
			} else {
				st.Ingress = append(st.Ingress, struct {
					IP       string `json:"ip"`
					Hostname string `json:"hostname"`
				}{IP: a.Value})
			}
		}
		x, addr := opt.address(ctx, st)
		if x == "" {
			x, addr = ingest.UnknownExposure, "no address"
		}
		gw[g.Metadata.Namespace+"/"+g.Metadata.Name] = entry{x, addr}
	}
	for _, r := range routes {
		ns := r.Metadata.Namespace
		for _, p := range r.Spec.ParentRefs {
			if p.Kind != "" && p.Kind != "Gateway" {
				continue
			}
			pns := p.Namespace
			if pns == "" {
				pns = ns
			}
			g, ok := gw[pns+"/"+p.Name]
			if !ok {
				g = entry{ingest.UnknownExposure, "gateway not found"}
			}
			e := entry{g.exposure, fmt.Sprintf("HTTPRoute %s/%s%s, gateway %s/%s, %s", ns, r.Metadata.Name, hostList(r.Spec.Hostnames), pns, p.Name, g.via)}
			for _, rule := range r.Spec.Rules {
				for _, b := range rule.BackendRefs {
					if b.Kind != "" && b.Kind != "Service" {
						continue
					}
					bns := b.Namespace
					if bns == "" {
						bns = ns
					}
					add(bns, b.Name, e)
				}
			}
		}
	}

	// From Services to the components whose pods they select.
	byComp := map[ref][]entry{}
	for _, s := range services {
		es := bySvc[s.Metadata.Namespace+"/"+s.Metadata.Name]
		if len(es) == 0 || len(s.Spec.Selector) == 0 {
			continue
		}
		seen := map[ref]bool{}
		for _, p := range pods {
			if p.root.namespace == s.Metadata.Namespace && !seen[p.root] && selects(s.Spec.Selector, p.labels) {
				seen[p.root] = true
				byComp[p.root] = append(byComp[p.root], es...)
			}
		}
	}
	return func(r ref) (string, []string) {
		es := byComp[r]
		x := ingest.Internal
		for _, e := range es {
			if e.exposure == ingest.Exposed || (e.exposure == ingest.UnknownExposure && x == ingest.Internal) {
				x = e.exposure
			}
		}
		var via []string
		for _, e := range es {
			if e.exposure == x {
				via = append(via, e.via)
			}
		}
		sort.Strings(via)
		via = compact(via)
		if len(via) > 10 {
			via = append(via[:10], fmt.Sprintf("and %d more", len(via)-10))
		}
		return x, via
	}
}

// address tells if a load balancer has a public address. Empty: it has none.
func (o Options) address(ctx context.Context, st lbStatus) (string, string) {
	if len(st.Ingress) == 0 {
		return "", ""
	}
	x := ingest.Internal
	var names []string
	for _, a := range st.Ingress {
		var addrs []netip.Addr
		if ip, err := netip.ParseAddr(a.IP); err == nil {
			addrs, names = []netip.Addr{ip}, append(names, a.IP)
		} else if a.Hostname != "" {
			names = append(names, a.Hostname)
			if addrs, err = o.Resolve(ctx, a.Hostname); err != nil || len(addrs) == 0 {
				return ingest.UnknownExposure, a.Hostname + " could not be resolved"
			}
		}
		for _, ip := range addrs {
			if public(ip) {
				return ingest.Exposed, strings.Join(names, ", ") + " (public address)"
			}
		}
	}
	return x, strings.Join(names, ", ") + " (private address)"
}

var shared = netip.MustParsePrefix("100.64.0.0/10")

func public(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && !shared.Contains(ip)
}

func annotated(a map[string]string) string {
	for _, l := range lbAnnotations {
		if v, ok := a[l.key]; ok && strings.EqualFold(v, l.value) {
			return l.exposure
		}
	}
	return ""
}

func selects(sel, labels map[string]string) bool {
	for k, v := range sel {
		if labels[k] != v {
			return false
		}
	}
	return true
}

func hostList(h []string) string {
	if len(h) == 0 {
		return ""
	}
	h = compact(append([]string{}, h...))
	if len(h) > 3 {
		h = append(h[:3], "…")
	}
	return " (" + strings.Join(h, ", ") + ")"
}

func compact(s []string) []string {
	sort.Strings(s)
	out := s[:0]
	for i, v := range s {
		if i == 0 || v != s[i-1] {
			out = append(out, v)
		}
	}
	return out
}
