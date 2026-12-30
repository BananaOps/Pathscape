package collector

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/bananaops/patchscape/internal/ingest"
)

// Send posts a report to the server.
func Send(ctx context.Context, server, token string, r *ingest.Report) error {
	var buf bytes.Buffer
	z := gzip.NewWriter(&buf)
	if err := json.NewEncoder(z).Encode(r); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(server, "/")+"/api/v1/reports", &buf)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Content-Encoding", "gzip")
	res, err := (&http.Client{Timeout: 5 * time.Minute}).Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusOK {
		msg, _ := io.ReadAll(io.LimitReader(res.Body, 500))
		return fmt.Errorf("server answered %s: %s", res.Status, strings.TrimSpace(string(msg)))
	}
	return nil
}

// Run collects once and sends the result, including when the collection fails:
// the server must know that this cluster has not been verified.
func Run(ctx context.Context, k *Kube, opt Options, server, token string) error {
	started := time.Now().UTC()
	r, err := Collect(ctx, k, opt)
	if err != nil {
		failed := &ingest.Report{StartedAt: started, FinishedAt: time.Now().UTC(), Status: ingest.Failed, Error: err.Error()}
		if e := Send(ctx, server, token, failed); e != nil {
			return fmt.Errorf("%w (and the failure could not be reported: %v)", err, e)
		}
		return err
	}
	return Send(ctx, server, token, r)
}
