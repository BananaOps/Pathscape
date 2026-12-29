// Package nvd reads the CVEs of a product from the NVD API 2.0, and tells
// which of them affect a version. It asks by product, never by version.
package nvd

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
)

// Default addresses of the API.
const (
	CVEURL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	CPEURL = "https://services.nvd.nist.gov/rest/json/cpes/2.0"
)

// Product names a product as the CPE dictionary does.
type Product struct {
	Part    string `json:"part"` // a (application), o (operating system), h (hardware)
	Vendor  string `json:"vendor"`
	Product string `json:"product"`
}

var cpeWord = regexp.MustCompile(`^[a-z0-9][a-z0-9._\-~+%!]*$`)

// Validate refuses a product that cannot be part of a CPE name.
func (p Product) Validate() error {
	if p.Part != "a" && p.Part != "o" && p.Part != "h" {
		return fmt.Errorf("part %q: want a, o or h", p.Part)
	}
	if !cpeWord.MatchString(p.Vendor) || !cpeWord.MatchString(p.Product) {
		return fmt.Errorf("vendor and product must be CPE names, in lower case: %q, %q", p.Vendor, p.Product)
	}
	return nil
}

// Match is the start of a CPE name that covers every version of the product.
func (p Product) Match() string { return "cpe:2.3:" + p.Part + ":" + p.Vendor + ":" + p.Product }

// CVE is what Patchscape keeps of a CVE of a product.
type CVE struct {
	ID           string          `json:"id"`
	Title        string          `json:"title"`
	Severity     string          `json:"severity"`
	Score        *float64        `json:"score"`
	Rejected     bool            `json:"rejected"`
	LastModified time.Time       `json:"lastModified"`
	Config       json.RawMessage `json:"configurations"`
}

// Client calls the API, at the pace it allows.
type Client struct {
	CVEURL, CPEURL string
	APIKey         string
	HTTP           *http.Client
	// Wait between two requests. Default: 6 s without a key, 0.6 s with one.
	Wait time.Duration

	mu   sync.Mutex
	last time.Time
}

func (c *Client) get(ctx context.Context, base string, q url.Values, v any) error {
	wait := c.Wait
	if wait == 0 {
		wait = 6 * time.Second
		if c.APIKey != "" {
			wait = 600 * time.Millisecond
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if d := time.Until(c.last.Add(wait)); d > 0 {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(d):
		}
	}
	defer func() { c.last = time.Now() }()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+"?"+q.Encode(), nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", "patchscape")
	if c.APIKey != "" {
		req.Header.Set("apiKey", c.APIKey)
	}
	client := c.HTTP
	if client == nil {
		client = &http.Client{Timeout: 2 * time.Minute}
	}
	res, err := client.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 200))
		if m := res.Header.Get("message"); m != "" {
			msg = []byte(m)
		}
		return fmt.Errorf("NVD answered %s: %s", res.Status, strings.TrimSpace(string(msg)))
	}
	return json.NewDecoder(io.LimitReader(res.Body, 256<<20)).Decode(v)
}

type page struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Status       string `json:"vulnStatus"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics        map[string][]metric `json:"metrics"`
			Configurations json.RawMessage     `json:"configurations"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

type metric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // version 2
}

// CVEs returns the CVEs of a product, every one or only those changed since
// since. The range of a change query is at most 120 days.
func (c *Client) CVEs(ctx context.Context, p Product, since *time.Time) ([]CVE, error) {
	base := c.CVEURL
	if base == "" {
		base = CVEURL
	}
	var out []CVE
	for start := 0; ; {
		q := url.Values{"virtualMatchString": {p.Match()}, "resultsPerPage": {"2000"}, "startIndex": {fmt.Sprint(start)}}
		if since != nil {
			const f = "2006-01-02T15:04:05.000-07:00"
			q.Set("lastModStartDate", since.UTC().Format(f))
			q.Set("lastModEndDate", time.Now().UTC().Format(f))
		}
		var pg page
		if err := c.get(ctx, base, q, &pg); err != nil {
			return nil, err
		}
		for _, v := range pg.Vulnerabilities {
			x := v.CVE
			cve := CVE{ID: strings.ToUpper(x.ID), Rejected: x.Status == "Rejected", Config: x.Configurations}
			cve.LastModified, _ = time.Parse("2006-01-02T15:04:05.000", x.LastModified)
			for _, d := range x.Descriptions {
				if d.Lang == "en" {
					cve.Title = title(d.Value)
					break
				}
			}
			cve.Severity, cve.Score = severity(x.Metrics)
			out = append(out, cve)
		}
		start = pg.StartIndex + len(pg.Vulnerabilities)
		if len(pg.Vulnerabilities) == 0 || start >= pg.TotalResults {
			return out, nil
		}
	}
}

func title(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) <= 160 {
		return s
	}
	cut := strings.LastIndex(s[:160], " ")
	if cut < 80 {
		cut = 160
	}
	return s[:cut] + "…"
}

// severity takes the primary score of the most recent CVSS version 3, then
// version 4, then version 2.
func severity(m map[string][]metric) (string, *float64) {
	for _, k := range []string{"cvssMetricV31", "cvssMetricV30", "cvssMetricV40", "cvssMetricV2"} {
		list := m[k]
		sort.SliceStable(list, func(i, j int) bool { return list[i].Type == "Primary" && list[j].Type != "Primary" })
		if len(list) > 0 {
			x := list[0]
			sev := x.CVSSData.BaseSeverity
			if sev == "" {
				sev = x.BaseSeverity
			}
			score := x.CVSSData.BaseScore
			return strings.ToUpper(sev), &score
		}
	}
	return "UNKNOWN", nil
}

// Name is a product found in the CPE dictionary.
type Name struct {
	Product
	Title string `json:"title"`
}

var trailingVersion = regexp.MustCompile(`\s+v?[0-9][^ ]*$`)

// Search looks up product names in the CPE dictionary.
func (c *Client) Search(ctx context.Context, words string) ([]Name, error) {
	words = strings.TrimSpace(words)
	if len(words) < 3 {
		return nil, errors.New("type at least 3 letters")
	}
	base := c.CPEURL
	if base == "" {
		base = CPEURL
	}
	var res struct {
		Products []struct {
			CPE struct {
				Name       string `json:"cpeName"`
				Deprecated bool   `json:"deprecated"`
				Titles     []struct {
					Title string `json:"title"`
					Lang  string `json:"lang"`
				} `json:"titles"`
			} `json:"cpe"`
		} `json:"products"`
	}
	if err := c.get(ctx, base, url.Values{"keywordSearch": {words}, "resultsPerPage": {"500"}}, &res); err != nil {
		return nil, err
	}
	seen := map[Product]int{}
	var out []Name
	for _, p := range res.Products {
		f := strings.Split(p.CPE.Name, ":")
		if p.CPE.Deprecated || len(f) < 6 {
			continue
		}
		key := Product{f[2], f[3], f[4]}
		if _, ok := seen[key]; ok {
			seen[key]++
			continue
		}
		t := key.Vendor + " " + key.Product
		for _, x := range p.CPE.Titles {
			if x.Lang == "en" {
				t = trailingVersion.ReplaceAllString(x.Title, "")
				break
			}
		}
		seen[key] = 1
		out = append(out, Name{key, t})
	}
	// The most common names first: they are the ones NVD uses in CVEs.
	sort.SliceStable(out, func(i, j int) bool { return seen[out[i].Product] > seen[out[j].Product] })
	if len(out) > 20 {
		out = out[:20]
	}
	return out, nil
}
