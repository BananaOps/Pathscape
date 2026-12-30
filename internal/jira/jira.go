// Package jira creates tickets in Jira, Cloud or Data Center, and reads
// their state back. It writes nothing else: closing a ticket is up to
// people, closing a finding is up to a scan.
//
// Version 2 of the REST API: it is the one both editions share, and it
// takes plain text where version 3 wants a document.
package jira

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Config comes from the environment of the server.
type Config struct {
	// URL is the address of the API: that of the site, or
	// https://api.atlassian.com/ex/jira/<cloud id> for a scoped token.
	URL string
	// Site is the address people open; URL by default.
	Site string
	// User is the email of the account, for Jira Cloud. Empty: Token is a
	// personal access token of Jira Data Center.
	User, Token string
	Project     string
	IssueType   string // Task by default
	Labels      []string
	// Priorities gives the Jira priority of a triage level. No entry: the
	// default of the project.
	Priorities map[string]string
	// Fields are sent as they are with each ticket, for the fields a project
	// requires: {"parent": {"key": "OPS-1"}}.
	Fields   map[string]any
	Language string // en (default) or fr
}

var projectKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]+$`)
var issueKey = regexp.MustCompile(`^[A-Z][A-Z0-9_]+-[0-9]+$`)

// Client talks to one Jira.
type Client struct {
	c     Config
	cloud bool
	http  *http.Client
}

// FromEnv reads the configuration; nil when Jira is not configured.
func FromEnv(get func(string) string) (*Client, error) {
	c := Config{URL: get("PATCHSCAPE_JIRA_URL"), Site: get("PATCHSCAPE_JIRA_SITE"), User: get("PATCHSCAPE_JIRA_USER"), Token: get("PATCHSCAPE_JIRA_TOKEN"),
		Project: get("PATCHSCAPE_JIRA_PROJECT"), IssueType: get("PATCHSCAPE_JIRA_ISSUE_TYPE"), Language: get("PATCHSCAPE_JIRA_LANGUAGE"), Priorities: map[string]string{}}
	if c.URL == "" {
		return nil, nil
	}
	for l := range strings.SplitSeq(get("PATCHSCAPE_JIRA_LABELS"), ",") {
		if l = strings.TrimSpace(l); l != "" {
			c.Labels = append(c.Labels, l)
		}
	}
	for p := range strings.SplitSeq(get("PATCHSCAPE_JIRA_PRIORITIES"), ",") {
		if p = strings.TrimSpace(p); p == "" {
			continue
		}
		level, name, ok := strings.Cut(p, "=")
		if !ok || !slices.Contains([]string{"urgent", "high", "planned", "watch", "none"}, level) || name == "" {
			return nil, fmt.Errorf("PATCHSCAPE_JIRA_PRIORITIES: %q, want level=Priority", p)
		}
		c.Priorities[level] = name
	}
	if f := get("PATCHSCAPE_JIRA_FIELDS"); f != "" {
		if err := json.Unmarshal([]byte(f), &c.Fields); err != nil {
			return nil, fmt.Errorf("PATCHSCAPE_JIRA_FIELDS: %w", err)
		}
	}
	return New(c)
}

// New checks the configuration.
func New(c Config) (*Client, error) {
	c.URL, c.Site = strings.TrimRight(c.URL, "/"), strings.TrimRight(c.Site, "/")
	if c.Site == "" {
		c.Site = c.URL
	}
	if c.IssueType == "" {
		c.IssueType = "Task"
	}
	if c.Language == "" {
		c.Language = "en"
	}
	u, err := url.Parse(c.URL)
	switch {
	case err != nil || u.Host == "":
		return nil, errors.New("jira: the address is not valid")
	case u.Scheme != "https" && !loopback(u.Hostname()):
		return nil, errors.New("jira: the address must use https, the token goes with each request")
	case c.Token == "":
		return nil, errors.New("jira: the token is missing")
	case !projectKey.MatchString(c.Project):
		return nil, errors.New("jira: the project must be its key, such as OPS")
	case texts[c.Language] == nil:
		return nil, errors.New("jira: the language is fr or en")
	}
	h := u.Hostname()
	return &Client{c: c, cloud: h == "api.atlassian.com" || strings.HasSuffix(h, ".atlassian.net"),
		// A redirect is a sign-in page or a wrong address, never an answer.
		http: &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func loopback(h string) bool {
	ip := net.ParseIP(h)
	return h == "localhost" || ip != nil && ip.IsLoopback()
}

// Project is the key of the project tickets go to.
func (j *Client) Project() string { return j.c.Project }

// Browse is the address of a ticket for people.
func (j *Client) Browse(key string) string { return j.c.Site + "/browse/" + key }

// RefusedError is an answer of Jira that says no ticket was created. Any
// other error leaves a doubt.
type RefusedError struct {
	Status  int
	Message string
	Fields  map[string]string
}

func (e *RefusedError) Error() string {
	return fmt.Sprintf("Jira refused (%d): %s", e.Status, e.Message)
}

// ParseKey reads the key of a ticket from what a person typed or pasted: the
// key, or the address of the ticket.
func ParseKey(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		s = u.Path
		if k := u.Query().Get("selectedIssue"); k != "" {
			s = k
		}
	}
	s = strings.ToUpper(s[strings.LastIndex(strings.TrimRight(s, "/"), "/")+1:])
	s = strings.TrimRight(s, "/")
	return s, issueKey.MatchString(s)
}

// Create creates a ticket labelled with ref and returns its key.
func (j *Client) Create(ctx context.Context, d Draft, ref string) (string, error) {
	f := maps.Clone(j.c.Fields)
	if f == nil {
		f = map[string]any{}
	}
	f["project"] = map[string]string{"key": j.c.Project}
	f["issuetype"] = map[string]string{"name": j.c.IssueType}
	f["summary"], f["description"] = d.Title, d.Description
	f["labels"] = append(slices.Clone(j.c.Labels), "patchscape", ref)
	// Useful, but not on the creation screen of every project: given up when
	// Jira refuses them. The deadline is in the text as well.
	var optional []string
	if d.Deadline != nil {
		f["duedate"] = d.Deadline.Format(time.DateOnly)
		optional = append(optional, "duedate")
	}
	if p := j.c.Priorities[d.Level]; p != "" {
		f["priority"] = map[string]string{"name": p}
		optional = append(optional, "priority")
	}
	var out struct {
		Key string `json:"key"`
	}
	err := j.do(ctx, http.MethodPost, "/rest/api/2/issue", map[string]any{"fields": f}, &out)
	var no *RefusedError
	if errors.As(err, &no) && no.Status == http.StatusBadRequest && len(no.Fields) > 0 {
		drop := true
		for name := range no.Fields {
			drop = drop && slices.Contains(optional, name)
		}
		if drop {
			for name := range no.Fields {
				delete(f, name)
			}
			err = j.do(ctx, http.MethodPost, "/rest/api/2/issue", map[string]any{"fields": f}, &out)
		}
	}
	if err != nil {
		return "", err
	}
	if !issueKey.MatchString(out.Key) {
		return "", errors.New("Jira gave no key for the ticket")
	}
	return out.Key, nil
}

// State is what Jira says of a ticket.
type State struct {
	Key      string
	Title    string
	Status   string
	Assignee string
	DoneAt   *time.Time // nil until done
}

// ErrGone is a ticket deleted, or hidden from our account.
var ErrGone = errors.New("ticket not found in Jira")

// Read returns the state of a ticket. A moved ticket comes with its new key.
func (j *Client) Read(ctx context.Context, key string) (State, error) {
	var out struct {
		Key    string `json:"key"`
		Fields struct {
			Summary string `json:"summary"`
			Status  struct {
				Name     string `json:"name"`
				Category struct {
					Key string `json:"key"`
				} `json:"statusCategory"`
			} `json:"status"`
			Assignee *struct {
				Name string `json:"displayName"`
			} `json:"assignee"`
			Resolved string `json:"resolutiondate"`
		} `json:"fields"`
	}
	err := j.do(ctx, http.MethodGet, "/rest/api/2/issue/"+url.PathEscape(key)+"?fields=summary,status,assignee,resolutiondate", nil, &out)
	var no *RefusedError
	if errors.As(err, &no) && no.Status == http.StatusNotFound {
		return State{}, ErrGone
	}
	if err != nil {
		return State{}, err
	}
	if !issueKey.MatchString(out.Key) || out.Fields.Status.Name == "" {
		return State{}, errors.New("unexpected answer of Jira")
	}
	s := State{Key: out.Key, Title: out.Fields.Summary, Status: out.Fields.Status.Name}
	if out.Fields.Assignee != nil {
		s.Assignee = out.Fields.Assignee.Name
	}
	// The category is the same in every workflow, the name of a status is not.
	if out.Fields.Status.Category.Key == "done" {
		at, err := time.Parse("2006-01-02T15:04:05.000-0700", out.Fields.Resolved)
		if err != nil { // a workflow that sets no resolution
			at = time.Now()
		}
		s.DoneAt = &at
	}
	return s, nil
}

// Find returns the key of the ticket labelled ref, empty if there is none.
func (j *Client) Find(ctx context.Context, ref string) (string, error) {
	path := "/rest/api/2/search"
	if j.cloud { // the first one is gone from Jira Cloud
		path = "/rest/api/2/search/jql"
	}
	q := url.Values{"jql": {fmt.Sprintf(`project = "%s" AND labels = "%s"`, j.c.Project, ref)}, "fields": {"status"}, "maxResults": {"1"}}
	var out struct {
		Issues *[]struct {
			Key string `json:"key"`
		} `json:"issues"`
	}
	if err := j.do(ctx, http.MethodGet, path+"?"+q.Encode(), nil, &out); err != nil {
		return "", err
	}
	if out.Issues == nil {
		return "", errors.New("unexpected answer of Jira")
	}
	if len(*out.Issues) == 0 {
		return "", nil
	}
	return (*out.Issues)[0].Key, nil
}

func (j *Client) do(ctx context.Context, method, path string, in, out any) error {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return err
		}
		body = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, j.c.URL+path, body)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if j.c.User != "" {
		req.SetBasicAuth(j.c.User, j.c.Token)
	} else {
		req.Header.Set("Authorization", "Bearer "+j.c.Token)
	}
	res, err := j.http.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	b, err := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	if err != nil {
		return err
	}
	switch {
	case res.StatusCode >= 300 && res.StatusCode < 500:
		e := &RefusedError{Status: res.StatusCode}
		var msg struct {
			Messages []string          `json:"errorMessages"`
			Errors   map[string]string `json:"errors"`
		}
		_ = json.Unmarshal(b, &msg)
		e.Fields = msg.Errors
		parts := msg.Messages
		for _, k := range slices.Sorted(maps.Keys(msg.Errors)) {
			parts = append(parts, k+": "+msg.Errors[k])
		}
		e.Message = strings.Join(parts, "; ")
		if e.Message == "" {
			e.Message = http.StatusText(res.StatusCode)
		}
		return e
	case res.StatusCode >= 300 || res.StatusCode < 200:
		return fmt.Errorf("Jira answered %d", res.StatusCode)
	}
	return json.Unmarshal(b, out)
}
