package nvd

import (
	"encoding/json"
	"strings"
	"unicode"
)

type config struct {
	Nodes []struct {
		Negate   bool `json:"negate"`
		CPEMatch []struct {
			Vulnerable            bool   `json:"vulnerable"`
			Criteria              string `json:"criteria"`
			VersionStartIncluding string `json:"versionStartIncluding"`
			VersionStartExcluding string `json:"versionStartExcluding"`
			VersionEndIncluding   string `json:"versionEndIncluding"`
			VersionEndExcluding   string `json:"versionEndExcluding"`
		} `json:"cpeMatch"`
	} `json:"nodes"`
}

// Affects tells if a CVE affects a version of a product, and the first
// version that fixes it when NVD gives one. Platform conditions are ignored:
// the answer may be too wide, never too narrow.
//
// edition, when set, must equal the software edition of a criterion that
// names one: Jenkins "lts" against weekly releases "-".
func Affects(configurations json.RawMessage, p Product, version, edition string) (bool, string) {
	var cs []config
	if json.Unmarshal(configurations, &cs) != nil {
		return false, ""
	}
	hit, fixed := false, ""
	for _, c := range cs {
		for _, n := range c.Nodes {
			if n.Negate {
				continue
			}
			for _, m := range n.CPEMatch {
				f := strings.Split(m.Criteria, ":")
				if !m.Vulnerable || len(f) < 6 || f[2] != p.Part || !strings.EqualFold(f[3], p.Vendor) || !strings.EqualFold(f[4], p.Product) {
					continue
				}
				if edition != "" && len(f) > 9 && f[9] != "*" && !strings.EqualFold(unescape(f[9]), edition) {
					continue
				}
				v := unescape(f[5])
				// "-" means no version applies: usual for hardware, noise
				// elsewhere (often a distribution package).
				if v == "-" {
					if p.Part == "h" {
						hit = true
					}
					continue
				}
				if v != "*" {
					if Compare(version, v) == 0 {
						hit = true
					}
					continue
				}
				// Every version, but only on some platform or in some
				// distribution: the platform condition is ignored, so this
				// would match any declared version.
				open := m.VersionStartIncluding == "" && m.VersionStartExcluding == "" && m.VersionEndIncluding == "" && m.VersionEndExcluding == ""
				if open && (len(c.Nodes) > 1 || (len(f) > 10 && f[10] != "*" && f[10] != "-")) {
					continue
				}
				if (m.VersionStartIncluding != "" && Compare(version, m.VersionStartIncluding) < 0) ||
					(m.VersionStartExcluding != "" && Compare(version, m.VersionStartExcluding) <= 0) ||
					(m.VersionEndIncluding != "" && Compare(version, m.VersionEndIncluding) > 0) ||
					(m.VersionEndExcluding != "" && Compare(version, m.VersionEndExcluding) >= 0) {
					continue
				}
				hit = true
				if e := m.VersionEndExcluding; e != "" && (fixed == "" || Compare(e, fixed) > 0) {
					fixed = e
				}
			}
		}
	}
	return hit, fixed
}

func unescape(s string) string { return strings.ReplaceAll(s, `\`, "") }

// tokens splits a version into runs of digits and runs of letters.
func tokens(v string) []string {
	var out []string
	cur, digit := "", false
	for _, r := range strings.ToLower(v) {
		isDigit, isLetter := unicode.IsDigit(r), unicode.IsLetter(r)
		if !isDigit && !isLetter {
			if cur != "" {
				out = append(out, cur)
			}
			cur = ""
			continue
		}
		if cur != "" && isDigit != digit {
			out = append(out, cur)
			cur = ""
		}
		cur += string(r)
		digit = isDigit
	}
	if cur != "" {
		out = append(out, cur)
	}
	// "v16.2" is "16.2".
	if len(out) > 1 && out[0] == "v" && numeric(out[1]) {
		out = out[1:]
	}
	return out
}

func numeric(s string) bool { return s != "" && unicode.IsDigit(rune(s[0])) }

// Compare orders two versions: numbers by value, words before numbers, and
// a word after the end of the other version marks a pre-release, so
// 2.0rc1 < 2.0 < 2.0.1, and 7.2.9 < 7.2.10.
func Compare(a, b string) int {
	x, y := tokens(a), tokens(b)
	for i := 0; i < len(x) || i < len(y); i++ {
		switch {
		case i >= len(x):
			if numeric(y[i]) {
				return -1
			}
			return 1
		case i >= len(y):
			if numeric(x[i]) {
				return 1
			}
			return -1
		}
		p, q := x[i], y[i]
		switch np, nq := numeric(p), numeric(q); {
		case np && nq:
			// By value, without overflow: fewer digits is smaller.
			p, q = strings.TrimLeft(p, "0"), strings.TrimLeft(q, "0")
			if len(p) != len(q) {
				if len(p) < len(q) {
					return -1
				}
				return 1
			}
			if c := strings.Compare(p, q); c != 0 {
				return c
			}
		case np != nq:
			if np {
				return 1
			}
			return -1
		default:
			if c := strings.Compare(p, q); c != 0 {
				return c
			}
		}
	}
	return 0
}
