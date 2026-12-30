package collector

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/ingest"
)

type meta struct {
	Name      string            `json:"name"`
	Namespace string            `json:"namespace"`
	Labels    map[string]string `json:"labels"`
	// Only the few annotations that say if a load balancer is internal.
	Annotations map[string]string `json:"annotations"`
	Owners      []struct {
		Kind       string `json:"kind"`
		Name       string `json:"name"`
		Controller bool   `json:"controller"`
	} `json:"ownerReferences"`
}

func (m meta) owner() (kind, name string) {
	for _, o := range m.Owners {
		if o.Controller {
			return o.Kind, o.Name
		}
	}
	return "", ""
}

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type podSpec struct {
	Containers     []container `json:"containers"`
	InitContainers []container `json:"initContainers"`
}

type workload struct {
	Metadata meta `json:"metadata"`
	Spec     struct {
		Replicas *int `json:"replicas"`
		Template struct {
			Spec podSpec `json:"spec"`
		} `json:"template"`
		JobTemplate struct {
			Spec struct {
				Template struct {
					Spec podSpec `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

type vulnReport struct {
	Metadata meta `json:"metadata"`
	Report   struct {
		UpdateTimestamp time.Time `json:"updateTimestamp"`
		Artifact        struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag"`
			Digest     string `json:"digest"`
		} `json:"artifact"`
		OS struct {
			Family string `json:"family"`
			Name   string `json:"name"`
			EOSL   bool   `json:"eosl"`
		} `json:"os"`
		Vulnerabilities []struct {
			ID        string   `json:"vulnerabilityID"`
			Resource  string   `json:"resource"`
			Installed string   `json:"installedVersion"`
			Fixed     string   `json:"fixedVersion"`
			Severity  string   `json:"severity"`
			Score     *float64 `json:"score"`
			Title     string   `json:"title"`
			Link      string   `json:"primaryLink"`
		} `json:"vulnerabilities"`
	} `json:"report"`
}

const (
	labelKind      = "trivy-operator.resource.kind"
	labelName      = "trivy-operator.resource.name"
	labelNamespace = "trivy-operator.resource.namespace"
	labelContainer = "trivy-operator.container.name"
)

type ref struct{ namespace, kind, name string }

// Collect builds a report. Any error is reported as a failed scan by the
// caller, so an unreachable API never closes a finding.
func Collect(ctx context.Context, k *Kube, opt Options) (*ingest.Report, error) {
	r := &ingest.Report{StartedAt: time.Now().UTC(), Status: ingest.Success}
	reports, err := list[vulnReport](ctx, k, "/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports")
	if errors.Is(err, errNoResource) {
		return nil, errors.New("Trivy Operator is not installed: its VulnerabilityReport resource is missing")
	}
	if err != nil {
		return nil, err
	}

	type item struct {
		ref
		pod podSpec
	}
	var items []item
	for _, q := range []struct{ kind, path string }{
		{"Deployment", "/apis/apps/v1/deployments"},
		{"StatefulSet", "/apis/apps/v1/statefulsets"},
		{"DaemonSet", "/apis/apps/v1/daemonsets"},
		{"CronJob", "/apis/batch/v1/cronjobs"},
	} {
		ws, err := list[workload](ctx, k, q.path)
		if err != nil {
			return nil, err
		}
		for _, w := range ws {
			// A workload scaled to zero runs nothing.
			if w.Spec.Replicas != nil && *w.Spec.Replicas == 0 {
				continue
			}
			pod := w.Spec.Template.Spec
			if q.kind == "CronJob" {
				pod = w.Spec.JobTemplate.Spec.Template.Spec
			}
			items = append(items, item{ref{w.Metadata.Namespace, q.kind, w.Metadata.Name}, pod})
		}
	}

	// Trivy Operator names the ReplicaSet or the Job, whose name changes with
	// each release. Go back to the workload that owns it.
	owners := map[ref]ref{}
	for _, q := range []struct{ kind, path string }{{"ReplicaSet", "/apis/apps/v1/replicasets"}, {"Job", "/apis/batch/v1/jobs"}} {
		ws, err := list[struct {
			Metadata meta `json:"metadata"`
		}](ctx, k, q.path)
		if err != nil {
			return nil, err
		}
		for _, w := range ws {
			if kind, name := w.Metadata.owner(); kind != "" {
				owners[ref{w.Metadata.Namespace, q.kind, w.Metadata.Name}] = ref{w.Metadata.Namespace, kind, name}
			}
		}
	}

	// Pods run by anything else, such as an operator, would otherwise be missing
	// without a trace. They are grouped under the resource that controls them.
	known := map[ref]bool{}
	for _, it := range items {
		known[it.ref] = true
	}
	pods, err := list[struct {
		Metadata meta    `json:"metadata"`
		Spec     podSpec `json:"spec"`
		Status   struct {
			Phase string `json:"phase"`
		} `json:"status"`
	}](ctx, k, "/api/v1/pods")
	if err != nil {
		return nil, err
	}
	var running []podRef
	named := map[ref]string{}
	for _, p := range pods {
		self := ref{p.Metadata.Namespace, "Pod", p.Metadata.Name}
		root := self
		// A static pod is owned by its node: it stays a pod.
		if kind, name := p.Metadata.owner(); kind != "" && kind != "Node" {
			root = ref{p.Metadata.Namespace, kind, name}
		}
		if o, ok := owners[root]; ok {
			root = o
		}
		if root != self {
			owners[self] = root
		}
		if p.Status.Phase != "Succeeded" && p.Status.Phase != "Failed" {
			running = append(running, podRef{p.Metadata.Labels, root})
			if v := p.Metadata.Annotations[ProductsAnnotation]; v != "" {
				named[root] = v
			}
		}
		if known[root] || p.Status.Phase == "Succeeded" || p.Status.Phase == "Failed" {
			continue
		}
		known[root] = true
		items = append(items, item{root, p.Spec})
	}

	type slot struct {
		ref
		container string
	}
	found := map[slot][]*vulnReport{}
	for i := range reports {
		l := reports[i].Metadata.Labels
		at := ref{l[labelNamespace], l[labelKind], l[labelName]}
		if o, ok := owners[at]; ok {
			at = o
		}
		s := slot{at, l[labelContainer]}
		found[s] = append(found[s], &reports[i])
	}

	exposure := exposures(ctx, k, opt, running)
	for _, it := range items {
		c := ingest.Component{
			Key: it.namespace + "/" + it.kind + "/" + it.name, Name: it.name, Kind: it.kind, Location: it.namespace,
		}
		c.Exposure, c.ExposedBy = exposure(it.ref)
		c.Products = ParseProducts(named[it.ref])
		for _, ct := range append(append([]container{}, it.pod.InitContainers...), it.pod.Containers...) {
			t := ingest.Target{Name: ct.Name, Version: ct.Image}
			var best *vulnReport
			for _, v := range found[slot{it.ref, ct.Name}] {
				a := v.Report.Artifact
				// A report on the previous image says nothing about this one.
				if sameImage(ct.Image, a.Repository, a.Tag, a.Digest) && (best == nil || v.Report.UpdateTimestamp.After(best.Report.UpdateTimestamp)) {
					best = v
				}
			}
			if best != nil {
				fill(&t, best)
			}
			c.Targets = append(c.Targets, t)
		}
		r.Components = append(r.Components, c)
	}
	sort.Slice(r.Components, func(i, j int) bool { return r.Components[i].Key < r.Components[j].Key })
	r.FinishedAt = time.Now().UTC()
	return r, nil
}

// ProductsAnnotation names, on a pod, the products its custom image runs:
// "vendor:product=version", separated by commas.
const ProductsAnnotation = "patchscape.io/products"

// ParseProducts reads the value of ProductsAnnotation. The server checks
// the names.
func ParseProducts(v string) []ingest.ProductRef {
	var out []ingest.ProductRef
	for _, f := range strings.Split(v, ",") {
		name, version, ok := strings.Cut(strings.TrimSpace(f), "=")
		if ok && name != "" && version != "" {
			out = append(out, ingest.ProductRef{Product: strings.TrimSpace(name), Version: strings.TrimSpace(version)})
		}
	}
	return out
}

func fill(t *ingest.Target, v *vulnReport) {
	t.Scanned, t.EndOfSupport = true, v.Report.OS.EOSL
	t.OS = strings.TrimSpace(v.Report.OS.Family + " " + v.Report.OS.Name)
	if at := v.Report.UpdateTimestamp; !at.IsZero() {
		t.ScannedAt = &at
	}
	for _, x := range v.Report.Vulnerabilities {
		t.Findings = append(t.Findings, ingest.Finding{
			Vulnerability: x.ID, Package: x.Resource, Installed: x.Installed, Fixed: x.Fixed,
			Severity: x.Severity, Score: x.Score, Title: x.Title, Link: x.Link,
		})
	}
}

// sameImage tells if a report describes the image of a container. Registries
// have aliases, so only the last part of the repository is compared.
func sameImage(image, repository, tag, digest string) bool {
	name, wantDigest, _ := strings.Cut(image, "@")
	wantTag := ""
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, wantTag = name[:i], name[i+1:]
	}
	base := func(s string) string { return s[strings.LastIndex(s, "/")+1:] }
	if base(name) != base(repository) {
		return false
	}
	if wantDigest != "" {
		return digest == wantDigest || (wantTag != "" && tag == wantTag)
	}
	if wantTag == "" {
		wantTag = "latest"
	}
	return tag == wantTag
}
