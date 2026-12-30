package api

import (
	"time"

	"github.com/bananaops/patchscape/internal/nvd"
	"github.com/bananaops/patchscape/internal/store"
)

// upgradeOf returns the branch to move to from a version whose support is
// over, or ends within the warning time: the first one that is supported
// beyond that time and whose latest version closes the known CVEs. A version
// of a long term support branch stays on such branches. Nil when there is no
// reason to change of branch, or when no branch answers to all this: better no
// advice than one that has to be done again.
func upgradeOf(v *ProductVersion, eolProduct string, branches []store.Branch, warning time.Duration, now time.Time) *store.Upgrade {
	limit := now.Add(warning)
	if !v.EndOfSupport && (v.EOLFrom == nil || v.EOLFrom.After(limit)) {
		return nil
	}
	from, lts := v.Version, false
	if v.Release != "" {
		from = v.Release
		for _, b := range branches {
			lts = lts || b.Product == eolProduct && b.Release == v.Release && b.LTS
		}
	}
	var best *store.Branch
	for i := range branches {
		b := &branches[i]
		switch {
		case eolProduct != "" && b.Product != eolProduct, lts && !b.LTS,
			b.EOL, b.EOLFrom != nil && !b.EOLFrom.After(limit),
			b.Latest == "", nvd.Compare(b.Release, from) <= 0, nvd.Compare(b.Latest, v.Version) <= 0,
			v.Fix != "" && nvd.Compare(b.Latest, v.Fix) < 0:
			continue
		}
		if best == nil || nvd.Compare(b.Release, best.Release) < 0 {
			best = b
		}
	}
	if best == nil {
		return nil
	}
	return &store.Upgrade{Release: best.Release, Version: best.Latest, Until: best.EOLFrom}
}
