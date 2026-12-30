package api

import (
	"compress/gzip"
	"net/http"
	"strings"
)

// Below this size, compressing costs more than it saves.
const compressMin = 1400

func acceptsGzip(r *http.Request) bool {
	for _, e := range strings.Split(r.Header.Get("Accept-Encoding"), ",") {
		name, q, _ := strings.Cut(strings.TrimSpace(e), ";")
		if name == "gzip" && strings.ReplaceAll(q, " ", "") != "q=0" {
			return true
		}
	}
	return false
}

// compress sends large answers of the API with gzip: lists of flaws repeat
// themselves a lot. Sign-in pages are left alone.
func compress(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Add("Vary", "Accept-Encoding")
		if !acceptsGzip(r) {
			next.ServeHTTP(w, r)
			return
		}
		z := &gzipWriter{ResponseWriter: w}
		defer z.close()
		next.ServeHTTP(z, r)
	})
}

// gzipWriter decides on the first write, which holds the whole answer:
// reply encodes it at once.
type gzipWriter struct {
	http.ResponseWriter
	code    int
	started bool
	z       *gzip.Writer
}

func (g *gzipWriter) WriteHeader(code int) {
	if g.code == 0 {
		g.code = code
	}
}

func (g *gzipWriter) start(size int) {
	g.started = true
	if size >= compressMin && g.Header().Get("Content-Encoding") == "" {
		g.Header().Set("Content-Encoding", "gzip")
		g.Header().Del("Content-Length")
		g.z, _ = gzip.NewWriterLevel(g.ResponseWriter, gzip.BestSpeed)
	}
	if g.code != 0 {
		g.ResponseWriter.WriteHeader(g.code)
	}
}

func (g *gzipWriter) Write(b []byte) (int, error) {
	if !g.started {
		g.start(len(b))
	}
	if g.z != nil {
		return g.z.Write(b)
	}
	return g.ResponseWriter.Write(b)
}

func (g *gzipWriter) close() {
	if !g.started {
		g.start(0)
	}
	if g.z != nil {
		_ = g.z.Close()
	}
}
