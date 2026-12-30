package api

import (
	"errors"
	"net/url"
	"strconv"
	"strings"

	"github.com/bananaops/patchscape/internal/store"
)

// vulnFilter narrows the list of vulnerabilities: a fleet has thousands of
// them, a screen shows a few. Without any parameter, the list is whole.
type vulnFilter struct {
	id            string // exact identifier
	q             string // part of the identifier or of the title
	only          string // kev or fixable
	limit, offset int    // limit 0: no limit
}

func vulnFilterOf(v url.Values) (vulnFilter, error) {
	f := vulnFilter{id: strings.TrimSpace(v.Get("id")), q: strings.ToLower(strings.TrimSpace(v.Get("q"))), only: v.Get("only")}
	if f.only != "" && f.only != "kev" && f.only != "fixable" {
		return f, badRequest{errors.New("only: kev or fixable")}
	}
	for name, to := range map[string]*int{"limit": &f.limit, "offset": &f.offset} {
		if s := v.Get(name); s != "" {
			n, err := strconv.Atoi(s)
			if err != nil || n < 0 {
				return f, badRequest{errors.New(name + ": a positive number")}
			}
			*to = n
		}
	}
	return f, nil
}

// apply returns the page asked for, and how many match in all.
func (f vulnFilter) apply(list []store.Vulnerability) ([]store.Vulnerability, int) {
	out := []store.Vulnerability{}
	for _, v := range list {
		if (f.id == "" || strings.EqualFold(v.ID, f.id)) &&
			(f.only != "kev" || v.KEV) && (f.only != "fixable" || v.Fixable) &&
			(f.q == "" || strings.Contains(strings.ToLower(v.ID+" "+v.Title), f.q)) {
			out = append(out, v)
		}
	}
	total := len(out)
	out = out[min(f.offset, total):]
	if f.limit > 0 {
		out = out[:min(f.limit, len(out))]
	}
	return out, total
}
