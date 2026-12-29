package api

import (
	"io/fs"
	"net/http"
)

// Static serves the built interface. The interface holds no data: every read
// goes through the API, which requires authentication.
func Static(dist fs.FS) http.Handler {
	if _, err := fs.Stat(dist, "index.html"); err != nil {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Error(w, "The web interface is not built into this binary: run `task web:build`, then build again. The API is at /api/v1/.", http.StatusNotFound)
		})
	}
	files := http.FileServerFS(dist)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		// Embedded files carry no date, so a browser could not tell a new
		// version from the cached one.
		h.Set("Cache-Control", "no-cache")
		files.ServeHTTP(w, r)
	})
}
