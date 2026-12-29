// Command fakejira stands for Jira on a machine without one: it takes the
// tickets of Patchscape and shows them at /browse/<key>, with a button to
// close or reopen them. Nothing is kept once it stops.
package main

import (
	"html/template"
	"log"
	"net/http"
	"os"

	"github.com/bananaops/patchscape/internal/jira/jiratest"
)

var page = template.Must(template.New("").Parse(`<!doctype html><meta charset="utf-8"><title>{{.Key}}</title>
<body style="font:15px/1.5 system-ui;max-width:900px;margin:30px auto"><h1>{{.Key}} · {{.Fields.summary}}</h1><p>{{.Status}} · {{.Fields.duedate}} · {{.Fields.labels}}</p>
<pre style="white-space:pre-wrap">{{.Fields.description}}</pre><form method="post"><button>{{if eq .Category "done"}}Reopen{{else}}Close{{end}}</button></form>`))

func main() {
	addr := "127.0.0.1:8099"
	if len(os.Args) > 1 {
		addr = os.Args[1]
	}
	s := &jiratest.Server{Token: "local-jira-token"}
	mux := http.NewServeMux()
	mux.Handle("/rest/", s)
	mux.HandleFunc("/browse/{key}", func(w http.ResponseWriter, r *http.Request) {
		s.Mu.Lock()
		i := s.Get(r.PathValue("key"))
		if i == nil {
			s.Mu.Unlock()
			http.NotFound(w, r)
			return
		}
		if r.Method == http.MethodPost {
			done := i.Category == "done"
			s.Mu.Unlock()
			if done {
				s.Move(i.Key, "To Do", "new")
			} else {
				s.Move(i.Key, "Done", "done")
			}
			http.Redirect(w, r, r.URL.Path, http.StatusSeeOther)
			return
		}
		defer s.Mu.Unlock()
		_ = page.Execute(w, i)
	})
	log.Println("fake Jira on http://" + addr)
	log.Fatal(http.ListenAndServe(addr, http.NewCrossOriginProtection().Handler(mux)))
}
