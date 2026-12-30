package jira

import (
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/store"
)

// Draft is a ticket before it is sent.
type Draft struct {
	Title           string     `json:"title"`
	Description     string     `json:"description"`
	Level           string     `json:"level"`
	Deadline        *time.Time `json:"deadline"`
	Components      int        `json:"components"`
	Vulnerabilities int        `json:"vulnerabilities"`
}

type text struct {
	upgrade, several, cve, nofix, components, header, none, more, exploited string
	level, deadline, owner, why, what, done, proof, note, see, date         string
	branch, open, until                                                     string
	levels, reasons                                                         map[string]string
}

var texts = map[string]*text{
	"fr": {
		upgrade: "Passer %s à %s sur %s", several: "Passer %d correctifs sur %s", cve: "Corriger %s sur %s", nofix: "%s sans correctif sur %s", components: "%d composants",
		header: "||Composant||Emplacement||Paquet||En service||Corrigé en||CVE||", none: "aucun correctif", more: "et %d de plus, dans Patchscape", exploited: "exploitée",
		level: "Niveau", deadline: "Échéance", owner: "Propriétaire", why: "Raisons", what: "À corriger", done: "Terminé quand",
		proof: "Un scan de la version en service ne voit plus ces failles. Patchscape le vérifie : fermer ce ticket ne les ferme pas.",
		note:  "Note", see: "Voir dans Patchscape", date: "02/01/2006",
		branch: "Version conseillée", open: "sans date de fin annoncée", until: "supportée jusqu’au %s",
		levels:  map[string]string{"urgent": "Urgence", "high": "Prioritaire", "planned": "Planifié", "watch": "Suivi", "none": "Rien à faire"},
		reasons: map[string]string{"kev": "faille exploitée (KEV)", "epss": "exploitation probable (EPSS)", "exposed": "exposé à Internet", "reached": "atteint depuis Internet", "exposure_unknown": "exposition inconnue", "critical": "critique pour l’activité", "end_of_support": "fin de support", "fix": "correctif disponible"},
	},
	"en": {
		upgrade: "Upgrade %s to %s on %s", several: "Apply %d fixes on %s", cve: "Fix %s on %s", nofix: "%s has no fix yet on %s", components: "%d components",
		header: "||Component||Location||Package||Running||Fixed in||CVE||", none: "no fix yet", more: "and %d more, in Patchscape", exploited: "exploited",
		level: "Level", deadline: "Deadline", owner: "Owner", why: "Reasons", what: "To fix", done: "Done when",
		proof: "A scan of the running version no longer sees these flaws. Patchscape checks it: closing this ticket does not close them.",
		note:  "Note", see: "See in Patchscape", date: time.DateOnly,
		branch: "Advised version", open: "no end date announced", until: "supported until %s",
		levels:  map[string]string{"urgent": "Urgent", "high": "High priority", "planned": "Planned", "watch": "Watch", "none": "Nothing to do"},
		reasons: map[string]string{"kev": "exploited (KEV)", "epss": "likely exploited (EPSS)", "exposed": "exposed to the Internet", "reached": "reached from the Internet", "exposure_unknown": "exposure unknown", "critical": "critical for the business", "end_of_support": "end of support", "fix": "fix available"},
	},
}

var levelRank = []string{"urgent", "high", "planned", "watch", "none"}

const (
	maxRows  = 40 // lines of the table
	maxCVEs  = 8  // of a line
	maxTitle = 255
)

// Draft writes the ticket for findings already triaged. Descriptions of
// vulnerabilities stay out: they are long, and written by others.
func (j *Client) Draft(list []store.Finding, publicURL, note string) Draft {
	t := texts[j.c.Language]
	type row struct {
		f    store.Finding
		cves []string
	}
	type cell struct{ component, pkg, installed, fixed string }
	var rows []*row
	by := map[cell]*row{}
	d := Draft{Level: "none"}
	comps, names, cves, owners, reasons, fixes := map[int64]bool{}, []string{}, map[string]bool{}, []string{}, []string{}, map[[2]string]bool{}
	for _, f := range list {
		k := cell{fmt.Sprint(f.ComponentID), f.Package, f.Installed, f.Fixed}
		r := by[k]
		if r == nil {
			r = &row{f: f}
			by[k] = r
			rows = append(rows, r)
		}
		id := esc(f.Vulnerability)
		if f.KEV {
			id += " (" + t.exploited + ")"
		}
		// The same package may sit in several containers of a component.
		if !slices.Contains(r.cves, id) {
			r.cves = append(r.cves, id)
		}
		cves[f.Vulnerability], fixes[[2]string{f.Package, f.Fixed}] = true, true
		if !comps[f.ComponentID] {
			comps[f.ComponentID], names = true, append(names, f.Component)
		}
		if f.Owner != "" && !slices.Contains(owners, f.Owner) {
			owners = append(owners, f.Owner)
		}
		if slices.Index(levelRank, f.Level) < slices.Index(levelRank, d.Level) {
			d.Level, reasons = f.Level, nil
		}
		if f.Level == d.Level {
			for _, x := range f.Reasons {
				if !slices.Contains(reasons, x) {
					reasons = append(reasons, x)
				}
			}
		}
		if f.Deadline != nil && (d.Deadline == nil || f.Deadline.Before(*d.Deadline)) {
			d.Deadline = f.Deadline
		}
	}
	d.Components, d.Vulnerabilities = len(comps), len(cves)
	if len(list) == 0 {
		return d
	}

	where := fmt.Sprintf(t.components, len(names))
	if len(names) == 1 {
		where = names[0]
	}
	first := list[0]
	// The branch in service is over, or soon: closing the CVEs inside it would
	// have to be done again. One product, one place to go: it is the title.
	var moves []string
	same := first.Upgrade != nil
	for _, f := range list {
		same = same && f.Upgrade != nil && f.Package == first.Package && f.Upgrade.Version == first.Upgrade.Version
		if u := f.Upgrade; u != nil {
			until := t.open
			if u.Until != nil {
				until = fmt.Sprintf(t.until, u.Until.Format(t.date))
			}
			if m := fmt.Sprintf("%s %s → %s (%s)", esc(f.Package), esc(f.Installed), esc(u.Version), until); !slices.Contains(moves, m) {
				moves = append(moves, m)
			}
		}
	}
	switch {
	case same:
		d.Title = fmt.Sprintf(t.upgrade, first.Package, first.Upgrade.Version, where)
	case len(fixes) == 1 && first.Fixed != "":
		d.Title = fmt.Sprintf(t.upgrade, first.Package, first.Fixed, where)
	case len(cves) == 1:
		d.Title = fmt.Sprintf(t.cve, first.Vulnerability, where)
	case len(fixes) == 1:
		d.Title = fmt.Sprintf(t.nofix, first.Package, where)
	default:
		d.Title = fmt.Sprintf(t.several, len(fixes), where)
	}
	d.Title = Title(d.Title)

	var b strings.Builder
	line := func(k, v string) {
		if v != "" {
			fmt.Fprintf(&b, "*%s*: %s\n", k, v)
		}
	}
	line(t.level, t.levels[d.Level])
	if d.Deadline != nil {
		line(t.deadline, d.Deadline.Format(t.date))
	}
	for i, r := range reasons {
		if v, ok := t.reasons[r]; ok {
			reasons[i] = v
		}
	}
	line(t.why, strings.Join(reasons, ", "))
	line(t.branch, strings.Join(moves, ", "))
	line(t.owner, esc(strings.Join(owners, ", ")))
	if note = strings.TrimSpace(note); note != "" {
		line(t.note, note)
	}
	fmt.Fprintf(&b, "\nh3. %s\n%s\n", t.what, t.header)
	for i, r := range rows {
		if i == maxRows {
			fmt.Fprintf(&b, "%s\n", fmt.Sprintf(t.more, len(rows)-maxRows))
			break
		}
		fixed := esc(r.f.Fixed)
		if fixed == "" {
			fixed = t.none
		}
		ids := strings.Join(r.cves[:min(len(r.cves), maxCVEs)], ", ")
		if n := len(r.cves) - maxCVEs; n > 0 {
			ids += ", " + fmt.Sprintf(t.more, n)
		}
		name := esc(r.f.Component)
		if publicURL != "" {
			name = fmt.Sprintf("[%s|%s/#/list/%d]", name, publicURL, r.f.ComponentID)
		}
		fmt.Fprintf(&b, "|%s|%s |%s|%s |%s|%s|\n", name, esc(strings.Trim(r.f.Location+" · "+r.f.Source, " ·")), esc(r.f.Package), esc(r.f.Installed), fixed, ids)
	}
	fmt.Fprintf(&b, "\nh3. %s\n%s\n", t.done, t.proof)
	if publicURL != "" && len(cves) == 1 {
		fmt.Fprintf(&b, "\n[%s|%s/#/cve/%s]\n", t.see, publicURL, first.Vulnerability)
	}
	d.Description = b.String()
	return d
}

// Title makes a text fit in the summary of a ticket: one line, 255 characters.
func Title(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if r := []rune(s); len(r) > maxTitle {
		s = string(r[:maxTitle-1]) + "…"
	}
	return s
}

var wiki = strings.NewReplacer(`\`, "&#92;", "{", `\{`, "}", `\}`, "[", `\[`, "]", `\]`, "|", `\|`, "!", `\!`, "*", `\*`, "_", `\_`, "^", `\^`, "~", `\~`, "+", `\+`, "\n", " ", "\r", " ")

// esc keeps names that come from a source from being read as markup: no
// mention, image or link through them.
func esc(s string) string { return wiki.Replace(s) }
