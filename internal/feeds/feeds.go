// Package feeds downloads the public feeds that enrich vulnerabilities: the
// CISA catalogue of Known Exploited Vulnerabilities, and EPSS. Whole files are
// downloaded, so the list of vulnerabilities of the inventory never leaves it.
package feeds

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/store"
)

// Default addresses. They can point to a mirror for a server without Internet.
const (
	KEVURL  = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	EPSSURL = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
	EOLURL  = "https://endoflife.date/api/v1/products/full"
)

// maxFeed bounds a download once decompressed.
const maxFeed = 512 << 20

type Config struct {
	KEVURL, EPSSURL, EOLURL string
	Client                  *http.Client
}

func (c Config) withDefaults() Config {
	if c.KEVURL == "" {
		c.KEVURL = KEVURL
	}
	if c.EPSSURL == "" {
		c.EPSSURL = EPSSURL
	}
	if c.EOLURL == "" {
		c.EOLURL = EOLURL
	}
	if c.Client == nil {
		c.Client = &http.Client{Timeout: 5 * time.Minute}
	}
	return c
}

// Refresh downloads every feed. Feeds are isolated: one that fails keeps its
// last data and does not stop the others.
func Refresh(ctx context.Context, s *store.Store, cfg Config, log *slog.Logger) error {
	cfg = cfg.withDefaults()
	var errs []error
	for _, f := range []struct {
		name string
		run  func() (int, error)
	}{
		{"kev", func() (int, error) { return refreshKEV(ctx, s, cfg) }},
		{"epss", func() (int, error) { return refreshEPSS(ctx, s, cfg) }},
		{"endoflife", func() (int, error) { return refreshEOL(ctx, s, cfg) }},
	} {
		n, err := f.run()
		if err != nil {
			log.Error("feed", "name", f.name, "error", err)
			errs = append(errs, fmt.Errorf("%s: %w", f.name, err))
			continue
		}
		log.Info("feed", "name", f.name, "entries", n)
	}
	return errors.Join(errs...)
}

func download(ctx context.Context, c *http.Client, url string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "patchscape")
	res, err := c.Do(req)
	if err != nil {
		return nil, err
	}
	if res.StatusCode != http.StatusOK {
		res.Body.Close()
		return nil, fmt.Errorf("%s: %s", url, res.Status)
	}
	return res.Body, nil
}

func refreshKEV(ctx context.Context, s *store.Store, cfg Config) (int, error) {
	body, err := download(ctx, cfg.Client, cfg.KEVURL)
	if err != nil {
		s.FeedFailed(ctx, "kev", err)
		return 0, err
	}
	defer body.Close()
	version, list, err := ParseKEV(io.LimitReader(body, maxFeed))
	if err != nil {
		s.FeedFailed(ctx, "kev", err)
		return 0, err
	}
	return len(list), s.ReplaceKEV(ctx, version, list)
}

func refreshEPSS(ctx context.Context, s *store.Store, cfg Config) (int, error) {
	body, err := download(ctx, cfg.Client, cfg.EPSSURL)
	if err != nil {
		s.FeedFailed(ctx, "epss", err)
		return 0, err
	}
	defer body.Close()
	version, list, err := ParseEPSS(body)
	if err != nil {
		s.FeedFailed(ctx, "epss", err)
		return 0, err
	}
	return len(list), s.ReplaceEPSS(ctx, version, list)
}

func refreshEOL(ctx context.Context, s *store.Store, cfg Config) (int, error) {
	body, err := download(ctx, cfg.Client, cfg.EOLURL)
	if err != nil {
		s.FeedFailed(ctx, "endoflife", err)
		return 0, err
	}
	defer body.Close()
	version, list, err := ParseEOL(io.LimitReader(body, maxFeed))
	if err != nil {
		s.FeedFailed(ctx, "endoflife", err)
		return 0, err
	}
	return len(list), s.ReplaceEOL(ctx, version, list)
}

// ParseEOL reads the full product list of endoflife.date, and keeps the
// cycles of the products it names by CPE: Patchscape knows products by CPE.
func ParseEOL(r io.Reader) (string, []store.EOLRelease, error) {
	var doc struct {
		Generated string `json:"generated_at"`
		Result    []struct {
			Name        string `json:"name"`
			Identifiers []struct {
				Type string `json:"type"`
				ID   string `json:"id"`
			} `json:"identifiers"`
			Releases []struct {
				Name    string `json:"name"`
				IsEOL   bool   `json:"isEol"`
				EOLFrom string `json:"eolFrom"`
				IsLTS   bool   `json:"isLts"`
				Latest  *struct {
					Name string `json:"name"`
				} `json:"latest"`
			} `json:"releases"`
		} `json:"result"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return "", nil, fmt.Errorf("endoflife: %w", err)
	}
	if len(doc.Result) == 0 {
		return "", nil, errors.New("endoflife: no product")
	}
	var out []store.EOLRelease
	for _, p := range doc.Result {
		var cpes []string
		seen := map[string]bool{}
		for _, id := range p.Identifiers {
			if id.Type != "cpe" {
				continue
			}
			if c := cpeProduct(id.ID); c != "" && !seen[c] {
				seen[c] = true
				cpes = append(cpes, c)
			}
		}
		if len(cpes) == 0 {
			continue
		}
		for _, rel := range p.Releases {
			if rel.Name == "" {
				continue
			}
			e := store.EOLRelease{Product: p.Name, CPE: cpes, Release: strings.ToLower(rel.Name), IsEOL: rel.IsEOL, LTS: rel.IsLTS}
			if rel.Latest != nil {
				e.Latest = rel.Latest.Name
			}
			if rel.EOLFrom != "" {
				d, err := time.Parse("2006-01-02", rel.EOLFrom)
				if err != nil {
					return "", nil, fmt.Errorf("endoflife: %s %s: %w", p.Name, rel.Name, err)
				}
				e.EOLFrom = &d
			}
			out = append(out, e)
		}
	}
	return doc.Generated, out, nil
}

// cpeProduct gives "part:vendor:product" of "cpe:2.3:a:vendor:product…" or
// "cpe:/a:vendor:product…".
func cpeProduct(id string) string {
	id = strings.ToLower(id)
	switch {
	case strings.HasPrefix(id, "cpe:2.3:"):
		id = id[len("cpe:2.3:"):]
	case strings.HasPrefix(id, "cpe:/"):
		id = id[len("cpe:/"):]
	default:
		return ""
	}
	f := strings.Split(id, ":")
	if len(f) < 3 || f[0] == "" || f[1] == "" || f[2] == "" || f[1] == "*" || f[2] == "*" {
		return ""
	}
	return strings.Join(f[:3], ":")
}

// ParseKEV reads the JSON catalogue of CISA. A catalogue whose count does not
// match its entries is refused: it was cut during the download.
func ParseKEV(r io.Reader) (string, []store.KEV, error) {
	var doc struct {
		Version string `json:"catalogVersion"`
		Count   int    `json:"count"`
		List    []struct {
			CVE        string `json:"cveID"`
			Vendor     string `json:"vendorProject"`
			Product    string `json:"product"`
			Name       string `json:"vulnerabilityName"`
			DateAdded  string `json:"dateAdded"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return "", nil, fmt.Errorf("invalid catalogue: %w", err)
	}
	if doc.Count != len(doc.List) {
		return "", nil, fmt.Errorf("catalogue announces %d entries and holds %d", doc.Count, len(doc.List))
	}
	out := make([]store.KEV, 0, len(doc.List))
	seen := map[string]bool{}
	for _, v := range doc.List {
		id := strings.ToUpper(strings.TrimSpace(v.CVE))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		added, err := time.Parse(time.DateOnly, v.DateAdded)
		if err != nil {
			return "", nil, fmt.Errorf("%s: invalid dateAdded %q", id, v.DateAdded)
		}
		k := store.KEV{CVE: id, DateAdded: added, Ransomware: strings.EqualFold(v.Ransomware, "Known"), Vendor: v.Vendor, Product: v.Product, Name: v.Name}
		if due, err := time.Parse(time.DateOnly, v.DueDate); err == nil {
			k.DueDate = &due
		}
		out = append(out, k)
	}
	return doc.Version, out, nil
}

// ParseEPSS reads the daily file of EPSS, compressed or not. Its first line
// holds the model version and the date of the scores.
func ParseEPSS(r io.Reader) (string, []store.EPSS, error) {
	br := bufio.NewReader(r)
	if head, err := br.Peek(2); err == nil && head[0] == 0x1f && head[1] == 0x8b {
		z, err := gzip.NewReader(br)
		if err != nil {
			return "", nil, err
		}
		defer z.Close()
		br = bufio.NewReader(io.LimitReader(z, maxFeed))
	}
	version := ""
	if b, err := br.Peek(1); err == nil && b[0] == '#' {
		line, err := br.ReadString('\n')
		if err != nil {
			return "", nil, err
		}
		version = strings.TrimSpace(strings.TrimPrefix(line, "#"))
	}
	cr := csv.NewReader(br)
	cr.ReuseRecord = true
	head, err := cr.Read()
	if err != nil {
		return "", nil, fmt.Errorf("invalid EPSS file: %w", err)
	}
	col := map[string]int{}
	for i, h := range head {
		col[strings.TrimSpace(h)] = i
	}
	ci, ok1 := col["cve"]
	ei, ok2 := col["epss"]
	pi, ok3 := col["percentile"]
	if !ok1 || !ok2 || !ok3 {
		return "", nil, fmt.Errorf("invalid EPSS header %v", head)
	}
	var out []store.EPSS
	seen := map[string]bool{}
	for {
		rec, err := cr.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return "", nil, fmt.Errorf("invalid EPSS file: %w", err)
		}
		score, err1 := strconv.ParseFloat(rec[ei], 32)
		pct, err2 := strconv.ParseFloat(rec[pi], 32)
		if err1 != nil || err2 != nil || score < 0 || score > 1 {
			return "", nil, fmt.Errorf("invalid EPSS line for %s", rec[ci])
		}
		id := strings.ToUpper(strings.TrimSpace(rec[ci]))
		if id == "" || seen[id] {
			continue
		}
		seen[id] = true
		out = append(out, store.EPSS{CVE: id, Score: float32(score), Percentile: float32(pct)})
	}
	return version, out, nil
}
