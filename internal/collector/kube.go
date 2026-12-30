// Package collector reads a Kubernetes cluster and sends its workloads, with
// the findings of Trivy Operator, to Patchscape.
package collector

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

const saDir = "/var/run/secrets/kubernetes.io/serviceaccount/"

// Kube is a minimal read-only client. It only lists resources, so it avoids the
// large dependency tree of the official client.
type Kube struct {
	base      string
	tokenFile string
	http      *http.Client
}

// InCluster uses the service account of the pod.
func InCluster() (*Kube, error) {
	host, port := os.Getenv("KUBERNETES_SERVICE_HOST"), os.Getenv("KUBERNETES_SERVICE_PORT")
	if host == "" || port == "" {
		return nil, errors.New("not running in a Kubernetes cluster: set PATCHSCAPE_KUBE_URL to use a proxy such as kubectl proxy")
	}
	ca, err := os.ReadFile(saDir + "ca.crt")
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(ca) {
		return nil, errors.New("invalid cluster certificate")
	}
	return &Kube{
		base:      "https://" + net.JoinHostPort(host, port),
		tokenFile: saDir + "token",
		http: &http.Client{Timeout: time.Minute, Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12},
		}},
	}, nil
}

// Proxy uses an endpoint that already handles authentication.
func Proxy(base string) *Kube {
	return &Kube{base: strings.TrimRight(base, "/"), http: &http.Client{Timeout: time.Minute}}
}

var errNoResource = errors.New("resource does not exist in this cluster")

func (k *Kube) page(ctx context.Context, path, next string) ([]byte, error) {
	q := url.Values{"limit": {"250"}}
	if next != "" {
		q.Set("continue", next)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, k.base+path+"?"+q.Encode(), nil)
	if err != nil {
		return nil, err
	}
	if k.tokenFile != "" {
		// Read each time: Kubernetes rotates this token.
		token, err := os.ReadFile(k.tokenFile)
		if err != nil {
			return nil, err
		}
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(string(token)))
	}
	res, err := k.http.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 300))
		if res.StatusCode == http.StatusNotFound {
			return nil, fmt.Errorf("%s: %w", path, errNoResource)
		}
		return nil, fmt.Errorf("%s: %s: %s", path, res.Status, strings.TrimSpace(string(msg)))
	}
	return io.ReadAll(res.Body)
}

// list reads every page. An error on any page fails the whole list: a truncated
// inventory must never look like a complete one.
func list[T any](ctx context.Context, k *Kube, path string) ([]T, error) {
	var all []T
	next := ""
	for {
		b, err := k.page(ctx, path, next)
		if err != nil {
			return nil, err
		}
		var p struct {
			Metadata struct {
				Continue string `json:"continue"`
			} `json:"metadata"`
			Items []T `json:"items"`
		}
		if err := json.Unmarshal(b, &p); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		all = append(all, p.Items...)
		if next = p.Metadata.Continue; next == "" {
			return all, nil
		}
	}
}
