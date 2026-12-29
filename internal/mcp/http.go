package mcp

import (
	"encoding/json"
	"io"
	"net/http"
	"slices"
)

// maxMessage bounds a message from a client.
const maxMessage = 1 << 20

// Handler answers MCP over HTTP, the "streamable HTTP" transport: one
// JSON-RPC message per POST, answered with one JSON object. It keeps no
// session and opens no stream: every tool answers at once. getter gives the
// reader of the API for a request, with the identity it carries; the caller
// has checked that identity.
func Handler(version string, getter func(*http.Request) Getter) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			// No stream from the server: GET and DELETE are not offered.
			w.Header().Set("Allow", http.MethodPost)
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if v := r.Header.Get("MCP-Protocol-Version"); v != "" && !slices.Contains(versions, v) {
			http.Error(w, "unsupported MCP-Protocol-Version", http.StatusBadRequest)
			return
		}
		body, err := io.ReadAll(io.LimitReader(r.Body, maxMessage+1))
		if err != nil || len(body) > maxMessage {
			http.Error(w, "message too large", http.StatusRequestEntityTooLarge)
			return
		}
		var req request
		if err := json.Unmarshal(body, &req); err != nil {
			writeJSON(w, response{JSONRPC: "2.0", ID: json.RawMessage("null"), Error: &rpcError{-32700, "parse error"}})
			return
		}
		if req.Method == "" || len(req.ID) == 0 {
			// A notification, or an answer: nothing to say back.
			w.WriteHeader(http.StatusAccepted)
			return
		}
		result, rerr := handle(r.Context(), getter(r), version, req)
		writeJSON(w, response{JSONRPC: "2.0", ID: req.ID, Result: result, Error: rerr})
	})
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	json.NewEncoder(w).Encode(v)
}
