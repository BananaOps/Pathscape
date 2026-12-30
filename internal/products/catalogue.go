package products

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/bananaops/patchscape/internal/nvd"
)

//go:embed catalogue.json
var defaultCatalogue []byte

// Entry is a product recognized from the image of a container.
type Entry struct {
	Name           string            `json:"name"`
	Images         []string          `json:"images"`
	CPE            []string          `json:"cpe"`
	Editions       map[string]string `json:"editions,omitempty"`
	DefaultEdition string            `json:"defaultEdition,omitempty"`
	products       []nvd.Product
}

// Catalogue recognizes products from image names.
type Catalogue struct {
	Products []Entry `json:"products"`
}

// ParseProduct reads "vendor:product" or "part:vendor:product".
func ParseProduct(s string) (nvd.Product, error) {
	f := strings.Split(strings.ToLower(strings.TrimSpace(s)), ":")
	if len(f) == 2 {
		f = append([]string{"a"}, f...)
	}
	if len(f) != 3 {
		return nvd.Product{}, fmt.Errorf("product %q: want vendor:product or part:vendor:product", s)
	}
	p := nvd.Product{Part: f[0], Vendor: f[1], Product: f[2]}
	return p, p.Validate()
}

// LoadCatalogue reads the built-in catalogue, then the entries of path, which
// come first so that they win.
func LoadCatalogue(path string) (*Catalogue, error) {
	var c Catalogue
	if err := json.Unmarshal(defaultCatalogue, &c); err != nil {
		return nil, fmt.Errorf("built-in catalogue: %w", err)
	}
	if path != "" {
		b, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		var extra Catalogue
		if err := json.Unmarshal(b, &extra); err != nil {
			return nil, fmt.Errorf("catalogue %s: %w", path, err)
		}
		c.Products = append(extra.Products, c.Products...)
	}
	for i := range c.Products {
		e := &c.Products[i]
		if e.Name == "" || len(e.Images) == 0 || len(e.CPE) == 0 {
			return nil, fmt.Errorf("catalogue entry %d: name, images and cpe are required", i)
		}
		for _, x := range e.CPE {
			p, err := ParseProduct(x)
			if err != nil {
				return nil, fmt.Errorf("catalogue entry %s: %w", e.Name, err)
			}
			e.products = append(e.products, p)
		}
	}
	return &c, nil
}

var versionInTag = regexp.MustCompile(`^v?(\d+(?:\.\d+)+)`)

// splitImage returns the repository without its registry, and the tag.
func splitImage(image string) (repo, tag string) {
	image, _, _ = strings.Cut(image, "@")
	if i := strings.LastIndex(image, ":"); i > strings.LastIndex(image, "/") {
		image, tag = image[:i], image[i+1:]
	}
	if first, rest, ok := strings.Cut(image, "/"); ok && (strings.ContainsAny(first, ".:") || first == "localhost") {
		image = rest
	}
	return strings.TrimPrefix(image, "library/"), tag
}

// Recognized is a product found in an image.
type Recognized struct {
	Entry   *Entry
	Version string
	Edition string
}

// Match recognizes the product of an image, if its tag gives a version.
func (c *Catalogue) Match(image string) (Recognized, bool) {
	repo, tag := splitImage(image)
	m := versionInTag.FindStringSubmatch(tag)
	if m == nil {
		return Recognized{}, false
	}
	for i := range c.Products {
		e := &c.Products[i]
		for _, img := range e.Images {
			if repo == img || strings.HasSuffix(repo, "/"+img) {
				r := Recognized{Entry: e, Version: m[1], Edition: e.DefaultEdition}
				for word, ed := range e.Editions {
					if strings.Contains(strings.ToLower(tag), word) {
						r.Edition = ed
					}
				}
				return r, true
			}
		}
	}
	return Recognized{}, false
}
