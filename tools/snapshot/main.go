// Command snapshot replays a Kubernetes cluster locally, so that the collector
// can be tried on real data without Trivy Operator.
//
// A snapshot is a directory. Its kube/ folder mirrors the paths of the
// Kubernetes API, with one JSON list per resource, as `task snapshot:take`
// writes them. Its trivy/ folder holds one `trivy image` result per image,
// listed in images.tsv. Snapshots of a real cluster describe its flaws: keep
// them out of the repository.
//
//	snapshot images <dir>           print the images to scan, one per line
//	snapshot reports <dir>          write the VulnerabilityReports of Trivy Operator from trivy/
//	snapshot serve <dir> <address>  serve kube/ as a read-only Kubernetes API
//	snapshot replay <dir>           run the collector on kube/ and send the report, as
//	                                PATCHSCAPE_SERVER and PATCHSCAPE_SOURCE_TOKEN say
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/collector"
)

func main() {
	log.SetFlags(0)
	var err error
	switch {
	case len(os.Args) == 3 && os.Args[1] == "images":
		err = images(os.Args[2])
	case len(os.Args) == 3 && os.Args[1] == "reports":
		err = reports(os.Args[2])
	case len(os.Args) == 4 && os.Args[1] == "serve":
		err = serve(os.Args[2], os.Args[3])
	case len(os.Args) == 3 && os.Args[1] == "replay":
		err = replay(os.Args[2], os.Getenv("PATCHSCAPE_SERVER"), os.Getenv("PATCHSCAPE_SOURCE_TOKEN"))
	default:
		err = errors.New("usage: snapshot images <dir> | snapshot reports <dir> | snapshot serve <dir> <address> | snapshot replay <dir>")
	}
	if err != nil {
		log.Fatal(err)
	}
}

const reportsPath = "kube/apis/aquasecurity.github.io/v1alpha1/vulnerabilityreports"

type container struct {
	Name  string `json:"name"`
	Image string `json:"image"`
}

type pod struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
		Owners    []struct {
			Kind       string `json:"kind"`
			Name       string `json:"name"`
			Controller bool   `json:"controller"`
		} `json:"ownerReferences"`
	} `json:"metadata"`
	Spec struct {
		Containers     []container `json:"containers"`
		InitContainers []container `json:"initContainers"`
	} `json:"spec"`
}

// scan is the part of a `trivy image --format json` result that is used.
type scan struct {
	CreatedAt time.Time `json:"CreatedAt"`
	Metadata  struct {
		OS *struct {
			Family string `json:"Family"`
			Name   string `json:"Name"`
			EOSL   bool   `json:"EOSL"`
		} `json:"OS"`
	} `json:"Metadata"`
	Results []struct {
		Vulnerabilities []struct {
			ID        string `json:"VulnerabilityID"`
			Package   string `json:"PkgName"`
			Installed string `json:"InstalledVersion"`
			Fixed     string `json:"FixedVersion"`
			Severity  string `json:"Severity"`
			Title     string `json:"Title"`
			Link      string `json:"PrimaryURL"`
			CVSS      map[string]struct {
				V3Score float64 `json:"V3Score"`
			} `json:"CVSS"`
		} `json:"Vulnerabilities"`
	} `json:"Results"`
}

// vulnerabilityReport follows the VulnerabilityReport resource of Trivy
// Operator, limited to the fields the collector reads.
type vulnerabilityReport struct {
	Metadata struct {
		Name      string            `json:"name"`
		Namespace string            `json:"namespace"`
		Labels    map[string]string `json:"labels"`
	} `json:"metadata"`
	Report struct {
		UpdateTimestamp time.Time `json:"updateTimestamp"`
		Artifact        struct {
			Repository string `json:"repository"`
			Tag        string `json:"tag,omitempty"`
			Digest     string `json:"digest,omitempty"`
		} `json:"artifact"`
		OS struct {
			Family string `json:"family,omitempty"`
			Name   string `json:"name,omitempty"`
			EOSL   bool   `json:"eosl,omitempty"`
		} `json:"os"`
		Vulnerabilities []vulnerability `json:"vulnerabilities"`
	} `json:"report"`
}

type vulnerability struct {
	ID        string   `json:"vulnerabilityID"`
	Resource  string   `json:"resource"`
	Installed string   `json:"installedVersion"`
	Fixed     string   `json:"fixedVersion"`
	Severity  string   `json:"severity"`
	Score     *float64 `json:"score,omitempty"`
	Title     string   `json:"title,omitempty"`
	Link      string   `json:"primaryLink,omitempty"`
}

// cronJob is scanned by Trivy Operator from its template, even when no job runs.
type cronJob struct {
	Metadata struct {
		Name      string `json:"name"`
		Namespace string `json:"namespace"`
	} `json:"metadata"`
	Spec struct {
		JobTemplate struct {
			Spec struct {
				Template struct {
					Spec struct {
						Containers     []container `json:"containers"`
						InitContainers []container `json:"initContainers"`
					} `json:"spec"`
				} `json:"template"`
			} `json:"spec"`
		} `json:"jobTemplate"`
	} `json:"spec"`
}

// load reads the pods, and the cron jobs turned into pods they own.
func load(dir string) ([]pod, error) {
	read := func(path string, v any) error {
		b, err := os.ReadFile(filepath.Join(dir, "kube", path))
		if err != nil {
			return err
		}
		if err := json.Unmarshal(b, v); err != nil {
			return fmt.Errorf("%s: %w", path, err)
		}
		return nil
	}
	var pods struct {
		Items []pod `json:"items"`
	}
	if err := read("api/v1/pods", &pods); err != nil {
		return nil, err
	}
	var crons struct {
		Items []cronJob `json:"items"`
	}
	if err := read("apis/batch/v1/cronjobs", &crons); err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	for _, c := range crons.Items {
		var p pod
		p.Metadata.Name, p.Metadata.Namespace = c.Metadata.Name, c.Metadata.Namespace
		p.Metadata.Owners = append(p.Metadata.Owners, struct {
			Kind       string `json:"kind"`
			Name       string `json:"name"`
			Controller bool   `json:"controller"`
		}{"CronJob", c.Metadata.Name, true})
		t := c.Spec.JobTemplate.Spec.Template.Spec
		p.Spec.Containers, p.Spec.InitContainers = t.Containers, t.InitContainers
		pods.Items = append(pods.Items, p)
	}
	return pods.Items, nil
}

func images(dir string) error {
	pods, err := load(dir)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	for _, p := range pods {
		for _, c := range append(append([]container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
			if !seen[c.Image] {
				seen[c.Image] = true
				fmt.Println(c.Image)
			}
		}
	}
	return nil
}

func reports(dir string) error {
	files, err := imageFiles(filepath.Join(dir, "images.tsv"))
	if err != nil {
		return err
	}
	pods, err := load(dir)
	if err != nil {
		return err
	}
	scans := map[string]*scan{}
	out := build(pods, func(image string) *scan {
		if s, ok := scans[image]; ok {
			return s
		}
		var s *scan
		if f, ok := files[image]; ok {
			if b, err := os.ReadFile(filepath.Join(dir, "trivy", f)); err == nil {
				s = new(scan)
				if json.Unmarshal(b, s) != nil {
					s = nil
				}
			}
		}
		scans[image] = s
		return s
	})
	list := map[string]any{"apiVersion": "v1", "kind": "List", "metadata": map[string]string{}, "items": out}
	b, err := json.Marshal(list)
	if err != nil {
		return err
	}
	path := filepath.Join(dir, reportsPath)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	scanned := 0
	for _, s := range scans {
		if s != nil {
			scanned++
		}
	}
	log.Printf("%d reports written, %d of %d images scanned", len(out), scanned, len(scans))
	return os.WriteFile(path, b, 0o600)
}

// imageFiles reads images.tsv: an image, a tab, the name of its file in trivy/.
func imageFiles(path string) (map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	m := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if image, file, ok := strings.Cut(sc.Text(), "\t"); ok {
			m[image] = file
		}
	}
	return m, sc.Err()
}

// build writes one report per workload and container, labelled the way Trivy
// Operator labels them: on the controller of the pod, such as a ReplicaSet.
// An image with no scan gets no report, so the collector sees it unscanned.
func build(pods []pod, scanOf func(image string) *scan) []vulnerabilityReport {
	var out []vulnerabilityReport
	seen := map[string]bool{}
	for _, p := range pods {
		kind, name := "Pod", p.Metadata.Name
		for _, o := range p.Metadata.Owners {
			if o.Controller && o.Kind != "Node" {
				kind, name = o.Kind, o.Name
			}
		}
		for _, c := range append(append([]container{}, p.Spec.InitContainers...), p.Spec.Containers...) {
			key := p.Metadata.Namespace + "/" + kind + "/" + name + "/" + c.Name
			if seen[key] {
				continue
			}
			seen[key] = true
			s := scanOf(c.Image)
			if s == nil {
				continue
			}
			var r vulnerabilityReport
			r.Metadata.Name = strings.ToLower(kind + "-" + name + "-" + c.Name)
			r.Metadata.Namespace = p.Metadata.Namespace
			r.Metadata.Labels = map[string]string{
				"trivy-operator.resource.kind":      kind,
				"trivy-operator.resource.name":      name,
				"trivy-operator.resource.namespace": p.Metadata.Namespace,
				"trivy-operator.container.name":     c.Name,
			}
			r.Report.UpdateTimestamp = s.CreatedAt
			a := &r.Report.Artifact
			a.Repository, a.Tag, a.Digest = splitImage(c.Image)
			if s.Metadata.OS != nil {
				r.Report.OS.Family, r.Report.OS.Name, r.Report.OS.EOSL = s.Metadata.OS.Family, s.Metadata.OS.Name, s.Metadata.OS.EOSL
			}
			r.Report.Vulnerabilities = []vulnerability{}
			for _, res := range s.Results {
				for _, v := range res.Vulnerabilities {
					r.Report.Vulnerabilities = append(r.Report.Vulnerabilities, vulnerability{
						ID: v.ID, Resource: v.Package, Installed: v.Installed, Fixed: v.Fixed,
						Severity: v.Severity, Score: score(v.CVSS), Title: v.Title, Link: v.Link,
					})
				}
			}
			out = append(out, r)
		}
	}
	return out
}

// score prefers the NVD score, as Trivy Operator does, then any other source.
func score(cvss map[string]struct {
	V3Score float64 `json:"V3Score"`
}) *float64 {
	if s, ok := cvss["nvd"]; ok && s.V3Score > 0 {
		return &s.V3Score
	}
	for _, s := range cvss {
		if s.V3Score > 0 {
			v := s.V3Score
			return &v
		}
	}
	return nil
}

// splitImage returns the repository without its registry, the tag and the
// digest, as Trivy Operator stores them.
func splitImage(image string) (repository, tag, digest string) {
	name, digest, _ := strings.Cut(image, "@")
	if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		name, tag = name[:i], name[i+1:]
	}
	if first, rest, ok := strings.Cut(name, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		name = rest
	}
	if tag == "" && digest == "" {
		tag = "latest"
	}
	return name, tag, digest
}

// serve answers like a Kubernetes API that holds the snapshot. Query
// parameters such as limit are ignored: every list fits in one page.
func serve(dir, addr string) error {
	root := filepath.Join(dir, "kube")
	if _, err := os.Stat(root); err != nil {
		return err
	}
	log.Printf("serving %s on http://%s", root, addr)
	srv := &http.Server{Addr: addr, ReadHeaderTimeout: 10 * time.Second, Handler: handler(root)}
	return srv.ListenAndServe()
}

// replay serves the snapshot in this process and runs the real collector on it.
func replay(dir, server, token string) error {
	if server == "" || token == "" {
		return errors.New("PATCHSCAPE_SERVER and PATCHSCAPE_SOURCE_TOKEN are required")
	}
	root := filepath.Join(dir, "kube")
	if _, err := os.Stat(root); err != nil {
		return err
	}
	kube := httptest.NewServer(handler(root))
	defer kube.Close()
	opt, err := collector.ParseOptions(os.Getenv("PATCHSCAPE_INGRESS_CLASSES"), os.Getenv("PATCHSCAPE_NODE_PORTS"))
	if err != nil {
		return err
	}
	return collector.Run(context.Background(), collector.Proxy(kube.URL), opt, server, token)
}

func handler(root string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := filepath.Join(root, filepath.FromSlash(filepath.Clean("/"+r.URL.Path)))
		b, err := os.ReadFile(path)
		if err != nil {
			http.Error(w, `{"kind":"Status","code":404}`, http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(b)
	})
}
