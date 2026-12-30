package triage

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func p(v float64) *float64 { return &v }

func TestFinding(t *testing.T) {
	r := Default()
	internal, exposed, unknown := Context{Exposure: Internal}, Context{Exposure: Exposed}, Context{Exposure: Unknown}
	critical := Context{Exposure: Internal, Critical: true}
	for _, c := range []struct {
		name string
		f    Facts
		c    Context
		want Level
	}{
		{"exploited and exposed", Facts{KEV: true}, exposed, Urgent},
		{"exploited and critical", Facts{KEV: true}, critical, Urgent},
		{"exploited, exposure unknown counts as exposed", Facts{KEV: true}, unknown, Urgent},
		{"exploited but internal", Facts{KEV: true, Fixable: true}, internal, High},
		{"likely exploited and exposed", Facts{EPSS: p(0.2), Fixable: true}, exposed, High},
		{"likely exploited but internal", Facts{EPSS: p(0.2), Fixable: true}, internal, Planned},
		{"below the threshold", Facts{EPSS: p(0.05), Fixable: true}, exposed, Planned},
		{"accepted, even if exploited", Facts{KEV: true, Fixable: true, Accepted: true}, exposed, Watch},
		{"no fix", Facts{EPSS: p(0.05)}, exposed, Watch},
	} {
		if got := r.Finding(c.f, c.c); got.Level != c.want {
			t.Errorf("%s: got %s %v, want %s", c.name, got.Level, got.Reasons, c.want)
		}
	}
	reached := Context{Exposure: Internal, Reached: true}
	if got := r.Finding(Facts{KEV: true}, reached); got.Level != Urgent || got.Reasons[1] != ReasonReached {
		t.Errorf("reached through links counts as exposed: %+v", got)
	}
	r.ReachedThroughLinks = Internal
	if got := r.Finding(Facts{KEV: true}, reached); got.Level != High {
		t.Errorf("reached, rule off: %+v", got)
	}
	r.UnknownExposure = Internal
	if got := r.Finding(Facts{KEV: true}, unknown); got.Level != High || got.Reasons[1] != ReasonExposureUnknown {
		t.Errorf("unknown exposure treated as internal must say so: %+v", got)
	}
}

func TestEndOfSupport(t *testing.T) {
	r := Default()
	if got := r.Component(Context{Exposure: Internal, EndOfSupport: true}); got.Level != Planned {
		t.Errorf("internal: %+v", got)
	}
	if got := r.Component(Context{Exposure: Exposed, EndOfSupport: true}); got.Level != High {
		t.Errorf("exposed: %+v", got)
	}
	if got := r.Component(Context{Exposure: Exposed}); got.Level != None {
		t.Errorf("supported: %+v", got)
	}
}

func TestDeadlineAndLoad(t *testing.T) {
	r := Default()
	at := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	if d := r.Deadline(Urgent, at); d == nil || !d.Equal(at.Add(72*time.Hour)) {
		t.Errorf("urgent deadline: %v", d)
	}
	later := at.AddDate(0, 2, 0)
	if !Since(at, &later).Equal(later) || !Since(later, &at).Equal(later) || !Since(at, nil).Equal(at) {
		t.Error("deadlines run from when the risk became known")
	}
	if r.Deadline(Watch, at) != nil {
		t.Error("watch has no deadline")
	}
	path := filepath.Join(t.TempDir(), "rules.json")
	os.WriteFile(path, []byte(`{"epssThreshold":2,"unknownExposure":"exposed","deadlines":{"urgent":"1h","high":"2h","planned":"3h"}}`), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("a threshold above 1 must be refused")
	}
	os.WriteFile(path, []byte(`{"epssThreshold":0.2,"deadlines":{"urgent":"24h"}}`), 0o600)
	got, err := Load(path)
	if err != nil || got.EPSSThreshold != 0.2 || got.UnknownExposure != Exposed || got.Deadline(High, at).Sub(at) != 336*time.Hour || got.Deadline(Urgent, at).Sub(at) != 24*time.Hour {
		t.Errorf("a partial file keeps the other defaults: %+v %v", got, err)
	}
}
