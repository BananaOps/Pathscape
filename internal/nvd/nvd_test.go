package nvd

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCompare(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"7.2.9", "7.2.10", -1}, {"2.0rc1", "2.0", -1}, {"2.0", "2.0.1", -1}, {"1.10", "1.9", 1},
		{"16.2", "16.2", 0}, {"v16.2", "16.2", 0}, {"10.0.19045", "10.0.19045.3803", -1}, {"2.4.41-ubuntu", "2.4.41", -1},
		{"007", "7", 0}, {"123456789012345678901", "99", 1},
	} {
		if got := Compare(c.a, c.b); got != c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
		if got := Compare(c.b, c.a); got != -c.want {
			t.Errorf("Compare(%q, %q) = %d, want %d", c.b, c.a, got, -c.want)
		}
	}
}

func TestAffects(t *testing.T) {
	p := Product{"a", "acme", "widget"}
	conf := json.RawMessage(`[{"operator":"AND","nodes":[
		{"operator":"OR","cpeMatch":[
			{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*","versionStartIncluding":"2.0","versionEndExcluding":"2.2.3"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:1.5:*:*:*:*:*:*:*"},
			{"vulnerable":true,"criteria":"cpe:2.3:a:other:widget:*:*:*:*:*:*:*:*"}]},
		{"operator":"OR","cpeMatch":[{"vulnerable":false,"criteria":"cpe:2.3:o:acme:os:*:*:*:*:*:*:*:*"}]}]}]`)
	for v, want := range map[string]bool{"2.1": true, "2.2.3": false, "1.9": false, "1.5": true, "2.0": true} {
		got, fixed := Affects(conf, p, v)
		if got != want {
			t.Errorf("%s: %v, want %v", v, got, want)
		}
		if got && v != "1.5" && fixed != "2.2.3" {
			t.Errorf("%s: fixed %q", v, fixed)
		}
	}
	na := json.RawMessage(`[{"nodes":[{"cpeMatch":[{"vulnerable":true,"criteria":"cpe:2.3:a:acme:widget:-:*:*:*:*:*:*:*"}]}]}]`)
	if hit, _ := Affects(na, p, "2.1"); hit {
		t.Error("an application CVE with no version must not match")
	}
	if hit, _ := Affects(json.RawMessage(strings.ReplaceAll(string(na), ":a:", ":h:")), Product{"h", "acme", "widget"}, "2.1"); !hit {
		t.Error("a hardware CVE with no version matches")
	}
	if (Product{"x", "acme", "w"}).Validate() == nil || (Product{"a", "Acme Inc", "w"}).Validate() == nil || (Product{"a", "acme", "widget"}).Validate() != nil {
		t.Error("validate")
	}
}
