// Package ingest defines the neutral format that every connector sends to
// Patchscape. The core knows nothing about Trivy, Kubernetes or AWS.
package ingest

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

type Status string

const (
	// Success means that the source listed its whole inventory.
	Success Status = "success"
	// Partial means that some of the inventory could not be read.
	Partial Status = "partial"
	// Failed means that nothing in the report can be trusted.
	Failed Status = "failed"
)

// Report is the result of one run of a connector.
type Report struct {
	StartedAt  time.Time   `json:"startedAt"`
	FinishedAt time.Time   `json:"finishedAt"`
	Status     Status      `json:"status"`
	Error      string      `json:"error,omitempty"`
	Components []Component `json:"components"`
}

// Component is something the organization runs: a workload, a server, a
// product. Key identifies it within its source and must survive upgrades, so it
// never contains a version, a pod name or a revision hash.
type Component struct {
	Key      string `json:"key"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	Location string `json:"location"`
	// Exposure is "exposed" when a path from the Internet reaches the
	// component, "internal" when the source checked every path and found
	// none, and empty or "unknown" otherwise. ExposedBy gives the evidence.
	Exposure  string   `json:"exposure,omitempty"`
	ExposedBy []string `json:"exposedBy,omitempty"`
	// Products that run in the component and that no image name reveals,
	// such as a custom image built on a known product.
	Products []ProductRef `json:"products,omitempty"`
	Targets  []Target     `json:"targets"`
}

// ProductRef names a product of the NVD dictionary, as "vendor:product" or
// "part:vendor:product", and its version.
type ProductRef struct {
	Product string `json:"product"`
	Version string `json:"version"`
}

// Values of Component.Exposure.
const (
	Exposed         = "exposed"
	Internal        = "internal"
	UnknownExposure = "unknown"
)

// Target is a part of a component that is scanned on its own, such as a
// container image. Scanned must be true only if the findings describe the
// version that is running now: this is what allows findings to be closed.
type Target struct {
	Name         string     `json:"name"`
	Version      string     `json:"version"`
	Scanned      bool       `json:"scanned"`
	ScannedAt    *time.Time `json:"scannedAt,omitempty"`
	OS           string     `json:"os,omitempty"`
	EndOfSupport bool       `json:"endOfSupport,omitempty"`
	// Product is set by the server on the targets it adds for a recognized
	// product, as "part:vendor:product". Connectors leave it empty.
	Product  string    `json:"product,omitempty"`
	Findings []Finding `json:"findings,omitempty"`
}

// Finding is one vulnerability seen in one package of a target.
type Finding struct {
	Vulnerability string   `json:"vulnerability"`
	Package       string   `json:"package"`
	Installed     string   `json:"installed"`
	Fixed         string   `json:"fixed,omitempty"`
	Severity      string   `json:"severity"`
	Score         *float64 `json:"score,omitempty"`
	Title         string   `json:"title,omitempty"`
	Link          string   `json:"link,omitempty"`
}

var severities = map[string]bool{"CRITICAL": true, "HIGH": true, "MEDIUM": true, "LOW": true, "UNKNOWN": true}

// Validate rejects reports that could corrupt the state of the inventory.
func (r *Report) Validate() error {
	if r.StartedAt.IsZero() || r.FinishedAt.IsZero() {
		return errors.New("startedAt and finishedAt are required")
	}
	if r.FinishedAt.Before(r.StartedAt) {
		return errors.New("finishedAt is before startedAt")
	}
	switch r.Status {
	case Success, Partial:
	case Failed:
		if len(r.Components) > 0 {
			return errors.New("a failed report cannot contain components")
		}
	default:
		return fmt.Errorf("unknown status %q", r.Status)
	}
	keys := make(map[string]bool, len(r.Components))
	for i := range r.Components {
		c := &r.Components[i]
		if c.Key == "" || c.Name == "" {
			return fmt.Errorf("component %d: key and name are required", i)
		}
		if keys[c.Key] {
			return fmt.Errorf("component %q appears twice", c.Key)
		}
		keys[c.Key] = true
		switch c.Exposure {
		case "":
			c.Exposure = UnknownExposure
		case Exposed, Internal, UnknownExposure:
		default:
			return fmt.Errorf("component %q: unknown exposure %q", c.Key, c.Exposure)
		}
		targets := make(map[string]bool, len(c.Targets))
		for j := range c.Targets {
			t := &c.Targets[j]
			if t.Name == "" {
				return fmt.Errorf("component %q: target %d has no name", c.Key, j)
			}
			if targets[t.Name] {
				return fmt.Errorf("component %q: target %q appears twice", c.Key, t.Name)
			}
			targets[t.Name] = true
			if !t.Scanned && len(t.Findings) > 0 {
				return fmt.Errorf("component %q: target %q has findings but is not scanned", c.Key, t.Name)
			}
			for k := range t.Findings {
				f := &t.Findings[k]
				if f.Vulnerability == "" || f.Package == "" {
					return fmt.Errorf("component %q: finding %d needs a vulnerability and a package", c.Key, k)
				}
				f.Severity = strings.ToUpper(f.Severity)
				if !severities[f.Severity] {
					f.Severity = "UNKNOWN"
				}
			}
		}
	}
	return nil
}
