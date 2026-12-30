package api

import (
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/store"
)

func TestUpgradeOf(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	in := func(days int) *time.Time { d := now.AddDate(0, 0, days); return &d }
	const warning = 180 * 24 * time.Hour
	branches := []store.Branch{
		{Product: "w", Release: "10", Latest: "10.1", EOLFrom: in(900)},
		{Product: "w", Release: "9", Latest: "9.8", LTS: true},
		{Product: "w", Release: "8", Latest: "8.4", EOLFrom: in(400)},
		{Product: "w", Release: "7", Latest: "7.9", EOLFrom: in(30)},
		{Product: "w", Release: "6", Latest: "6.9", EOLFrom: in(-10), EOL: true, LTS: true},
		{Product: "w", Release: "5", Latest: "5.9", EOL: true},
		{Product: "other", Release: "7.5", Latest: "7.5.1"},
	}
	for name, x := range map[string]struct {
		v    ProductVersion
		want string
	}{
		"over: not the branch that ends next month": {ProductVersion{Version: "5.1", Release: "5", EndOfSupport: true}, "8.4"},
		"ends soon":                 {ProductVersion{Version: "7.1", Release: "7", EOLFrom: in(30)}, "8.4"},
		"supported for long":        {ProductVersion{Version: "8.1", Release: "8", EOLFrom: in(400)}, ""},
		"supported with no date":    {ProductVersion{Version: "9.1", Release: "9"}, ""},
		"must close the CVEs":       {ProductVersion{Version: "5.1", Release: "5", EndOfSupport: true, Fix: "9.2"}, "9.8"},
		"no branch closes them":     {ProductVersion{Version: "5.1", Release: "5", EndOfSupport: true, Fix: "11.0"}, ""},
		"long term support stays":   {ProductVersion{Version: "6.1", Release: "6", EndOfSupport: true}, "9.8"},
		"said over, already newest": {ProductVersion{Version: "10.1", Release: "10", EndOfSupport: true}, ""},
	} {
		got := ""
		if u := upgradeOf(&x.v, "w", branches, warning, now); u != nil {
			got = u.Version
		}
		if got != x.want {
			t.Errorf("%s: %q, want %q", name, got, x.want)
		}
	}
	// Declared as over by a person, unknown branch: from the version itself.
	if u := upgradeOf(&ProductVersion{Version: "4.2", EndOfSupport: true}, "", branches[:6], warning, now); u == nil || u.Version != "8.4" {
		t.Errorf("declared: %+v", u)
	}
}
