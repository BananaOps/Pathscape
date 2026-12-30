// Package triage decides how soon a flaw must be fixed, from real risk:
// known exploitation, probability of exploitation, exposure and criticality.
// The rules are read from configuration; this code only applies them.
package triage

import (
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"
)

// Level of urgency. Lower is more urgent.
type Level int

const (
	Urgent Level = iota
	High
	Planned
	Watch
	None // no open flaw and nothing else to do
)

var names = [...]string{"urgent", "high", "planned", "watch", "none"}

func (l Level) String() string { return names[l] }

func (l Level) MarshalText() ([]byte, error) { return []byte(l.String()), nil }

// Exposure of a component. "Unknown" is never shown as internal.
const (
	Exposed  = "exposed"
	Internal = "internal"
	Unknown  = "unknown"
)

// Reasons explain a level, in the order of the rules.
const (
	ReasonKEV             = "kev"
	ReasonEPSS            = "epss"
	ReasonExposed         = "exposed"
	ReasonExposureUnknown = "exposure_unknown"
	ReasonReached         = "reached"
	ReasonCritical        = "critical"
	ReasonFix             = "fix"
	ReasonNoFix           = "no_fix"
	ReasonEndOfSupport    = "end_of_support"
	ReasonAccepted        = "accepted"
)

//go:embed default.json
var defaultRules []byte

// Rules are the thresholds and deadlines of the triage.
type Rules struct {
	EPSSThreshold float64 `json:"epssThreshold"`
	// UnknownExposure says how a component of unknown exposure is treated:
	// "exposed" (cautious, the default) or "internal".
	UnknownExposure string `json:"unknownExposure"`
	Deadlines       struct {
		Urgent  duration `json:"urgent"`
		High    duration `json:"high"`
		Planned duration `json:"planned"`
	} `json:"deadlines"`
	// ConfirmDeclarations is how long a declared product stays verified
	// after a person last confirmed its version. Zero: forever.
	ConfirmDeclarations duration `json:"confirmDeclarations"`
	// ReachedThroughLinks says how a component that Internet reaches
	// through links drawn by people is treated: "exposed" or "internal".
	ReachedThroughLinks string `json:"reachedThroughLinks"`
	// ConfirmLinks is how long a drawn link is trusted after a person last
	// confirmed it; beyond, it is shown as to be reviewed. Zero: forever.
	ConfirmLinks duration `json:"confirmLinks"`
	// AcceptMax is the longest time a risk can be accepted for.
	AcceptMax duration `json:"acceptMax"`
	// FirstInventory is how long after the first report of a source its
	// flaws still count as its first inventory, not as recent ones.
	FirstInventory duration `json:"firstInventory"`
	// SupportWarning is how long before the end of its support a version is
	// shown as ending soon. It changes no level. Zero: never.
	SupportWarning duration `json:"supportWarning"`
}

// DeclarationMaxAge returns ConfirmDeclarations.
func (r Rules) DeclarationMaxAge() time.Duration { return r.ConfirmDeclarations.Duration }

type duration struct{ time.Duration }

func (d *duration) UnmarshalText(b []byte) (err error) {
	d.Duration, err = time.ParseDuration(string(b))
	return err
}

func (d duration) MarshalText() ([]byte, error) { return []byte(d.String()), nil }

// Load reads rules from a file, or the defaults if path is empty.
//
// A file only needs the values it changes: the others keep their default.
func Load(path string) (Rules, error) {
	var r Rules
	if err := json.Unmarshal(defaultRules, &r); err != nil {
		return Rules{}, fmt.Errorf("built-in triage rules: %w", err)
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return Rules{}, err
		}
		if err := json.Unmarshal(b, &r); err != nil {
			return Rules{}, fmt.Errorf("triage rules %s: %w", path, err)
		}
	}
	return r, r.validate()
}

// Default returns the built-in rules.
func Default() Rules {
	r, err := Load("")
	if err != nil {
		panic(err)
	}
	return r
}

func (r Rules) validate() error {
	if r.EPSSThreshold <= 0 || r.EPSSThreshold > 1 {
		return errors.New("triage rules: epssThreshold must be between 0 and 1")
	}
	if r.UnknownExposure != Exposed && r.UnknownExposure != Internal {
		return errors.New(`triage rules: unknownExposure must be "exposed" or "internal"`)
	}
	if r.ReachedThroughLinks != Exposed && r.ReachedThroughLinks != Internal {
		return errors.New(`triage rules: reachedThroughLinks must be "exposed" or "internal"`)
	}
	if r.Deadlines.Urgent.Duration <= 0 || r.Deadlines.High.Duration <= 0 || r.Deadlines.Planned.Duration <= 0 {
		return errors.New("triage rules: every deadline must be positive")
	}
	if r.AcceptMax.Duration <= 0 {
		return errors.New("triage rules: acceptMax must be positive")
	}
	return nil
}

// Context is what is known of a component.
type Context struct {
	Exposure     string // Exposed, Internal or Unknown
	Reached      bool   // Internet reaches it through drawn links
	Critical     bool
	EndOfSupport bool
}

// Facts are what is known of one open flaw.
type Facts struct {
	KEV     bool
	EPSS    *float64
	Fixable bool
	// Accepted: a person accepted the risk, and this still holds.
	Accepted bool
}

// Decision is the level of a flaw or a component, and why.
type Decision struct {
	Level   Level    `json:"level"`
	Reasons []string `json:"reasons"`
}

// exposure tells whether the component counts as exposed, and the reason.
func (r Rules) exposure(c Context) (bool, string) {
	if c.Exposure != Exposed && c.Reached && r.ReachedThroughLinks == Exposed {
		return true, ReasonReached
	}
	switch c.Exposure {
	case Exposed:
		return true, ReasonExposed
	case Internal:
		return false, ""
	default:
		return r.UnknownExposure == Exposed, ReasonExposureUnknown
	}
}

// Finding applies the rules to one flaw. The first level that matches applies.
func (r Rules) Finding(f Facts, c Context) Decision {
	if f.Accepted {
		return Decision{Watch, []string{ReasonAccepted}}
	}
	exposed, why := r.exposure(c)
	risky := exposed || c.Critical
	ctx := []string{}
	if exposed {
		ctx = append(ctx, why)
	} else if why == ReasonExposureUnknown {
		ctx = append(ctx, why)
	}
	if c.Critical {
		ctx = append(ctx, ReasonCritical)
	}
	hot := f.EPSS != nil && *f.EPSS >= r.EPSSThreshold
	switch {
	case f.KEV && risky:
		return Decision{Urgent, append([]string{ReasonKEV}, ctx...)}
	case f.KEV:
		return Decision{High, append([]string{ReasonKEV}, ctx...)}
	case hot && risky:
		return Decision{High, append([]string{ReasonEPSS}, ctx...)}
	case f.Fixable:
		return Decision{Planned, []string{ReasonFix}}
	default:
		return Decision{Watch, []string{ReasonNoFix}}
	}
}

// Component applies the rule of end of support, which holds even with no CVE.
func (r Rules) Component(c Context) Decision {
	if !c.EndOfSupport {
		return Decision{None, nil}
	}
	exposed, why := r.exposure(c)
	if exposed || c.Critical {
		reasons := []string{ReasonEndOfSupport}
		if exposed {
			reasons = append(reasons, why)
		}
		if c.Critical {
			reasons = append(reasons, ReasonCritical)
		}
		return Decision{High, reasons}
	}
	return Decision{Planned, []string{ReasonEndOfSupport}}
}

// Since is when the risk of a flaw became known: when it was found, or when
// it entered the KEV catalogue if that came later. Deadlines run from here, so
// a flaw that becomes exploited is not late on the day it is known.
func Since(opened time.Time, kevAdded *time.Time) time.Time {
	if kevAdded != nil && kevAdded.After(opened) {
		return *kevAdded
	}
	return opened
}

// Deadline is when a flaw of this level, known since since, must be fixed.
// Watch has no deadline.
func (r Rules) Deadline(l Level, opened time.Time) *time.Time {
	var d time.Duration
	switch l {
	case Urgent:
		d = r.Deadlines.Urgent.Duration
	case High:
		d = r.Deadlines.High.Duration
	case Planned:
		d = r.Deadlines.Planned.Duration
	default:
		return nil
	}
	t := opened.Add(d)
	return &t
}

// Worse keeps the more urgent of two decisions.
func Worse(a, b Decision) Decision {
	if b.Level < a.Level {
		return b
	}
	return a
}
