// Package jiratest is a Jira in memory, for the tests and for local trials.
// It knows the four requests Patchscape makes, and nothing of the rest.
package jiratest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Issue is a ticket of the fake.
type Issue struct {
	Key      string
	Fields   map[string]any
	Status   string
	Category string // new or done
	Resolved time.Time
}

// Server answers as Jira Data Center does.
type Server struct {
	Mu     sync.Mutex
	Token  string // refused when it does not match
	Issues []*Issue
	// Refuse names fields that are not on the creation screen.
	Refuse map[string]string
	// Lose creates the next ticket, then fails to answer.
	Lose bool
	// Status, when set, is the answer to everything.
	Status int
}

// Get returns a ticket, nil if there is none.
func (s *Server) Get(key string) *Issue {
	for _, i := range s.Issues {
		if i.Key == key {
			return i
		}
	}
	return nil
}

// Move changes the status of a ticket.
func (s *Server) Move(key, status, category string) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	if i := s.Get(key); i != nil {
		i.Status, i.Category, i.Resolved = status, category, time.Time{}
		if category == "done" {
			i.Resolved = time.Now()
		}
	}
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.Mu.Lock()
	defer s.Mu.Unlock()
	answer := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		_ = json.NewEncoder(w).Encode(v)
	}
	if s.Status != 0 {
		answer(s.Status, map[string]any{})
		return
	}
	if r.Header.Get("Authorization") != "Bearer "+s.Token {
		answer(http.StatusUnauthorized, map[string]any{"errorMessages": []string{"You are not authenticated"}})
		return
	}
	show := func(i *Issue) map[string]any {
		f := map[string]any{"summary": i.Fields["summary"], "status": map[string]any{"name": i.Status, "statusCategory": map[string]string{"key": i.Category}}, "assignee": nil, "resolutiondate": nil}
		if !i.Resolved.IsZero() {
			f["resolutiondate"] = i.Resolved.Format("2006-01-02T15:04:05.000-0700")
		}
		return map[string]any{"key": i.Key, "fields": f}
	}
	path, isIssue := strings.CutPrefix(r.URL.Path, "/rest/api/2/issue/")
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/rest/api/2/issue":
		var in struct{ Fields map[string]any }
		_ = json.NewDecoder(r.Body).Decode(&in)
		bad := map[string]string{}
		for f, why := range s.Refuse {
			if _, ok := in.Fields[f]; ok {
				bad[f] = why
			}
		}
		if len(bad) > 0 {
			answer(http.StatusBadRequest, map[string]any{"errorMessages": []string{}, "errors": bad})
			return
		}
		project, _ := in.Fields["project"].(map[string]any)
		i := &Issue{Key: fmt.Sprintf("%v-%d", project["key"], len(s.Issues)+1), Fields: in.Fields, Status: "To Do", Category: "new"}
		s.Issues = append(s.Issues, i)
		if s.Lose {
			s.Lose = false
			answer(http.StatusBadGateway, map[string]any{})
			return
		}
		answer(http.StatusCreated, map[string]string{"key": i.Key})
	case r.Method == http.MethodGet && isIssue:
		if i := s.Get(path); i != nil {
			answer(http.StatusOK, show(i))
			return
		}
		answer(http.StatusNotFound, map[string]any{"errorMessages": []string{"Issue Does Not Exist"}})
	case r.Method == http.MethodGet && r.URL.Path == "/rest/api/2/search":
		found := []any{}
		for _, i := range s.Issues {
			labels, _ := i.Fields["labels"].([]any)
			for _, l := range labels {
				if strings.Contains(r.URL.Query().Get("jql"), fmt.Sprintf(`labels = "%v"`, l)) {
					found = append(found, show(i))
				}
			}
		}
		answer(http.StatusOK, map[string]any{"issues": found})
	default:
		answer(http.StatusNotFound, map[string]any{})
	}
}
