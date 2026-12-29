package digest

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestLast(t *testing.T) {
	s, err := ParseSchedule("Mon 08:00", "Europe/Paris")
	if err != nil {
		t.Fatal(err)
	}
	paris := s.Loc
	for _, c := range []struct{ now, want time.Time }{
		{time.Date(2026, 12, 28, 8, 0, 0, 0, paris), time.Date(2026, 12, 28, 8, 0, 0, 0, paris)},  // Monday, at the time
		{time.Date(2026, 12, 28, 7, 59, 0, 0, paris), time.Date(2026, 12, 21, 8, 0, 0, 0, paris)}, // just before
		{time.Date(2026, 12, 31, 15, 0, 0, 0, paris), time.Date(2026, 12, 28, 8, 0, 0, 0, paris)}, // Thursday
		{time.Date(2027, 1, 3, 23, 0, 0, 0, paris), time.Date(2026, 12, 28, 8, 0, 0, 0, paris)},   // Sunday
	} {
		if got := s.Last(c.now); !got.Equal(c.want) {
			t.Errorf("Last(%s) = %s, want %s", c.now, got, c.want)
		}
	}
	for _, bad := range []string{"", "Mon", "Someday 08:00", "Mon 25:00"} {
		if _, err := ParseSchedule(bad, ""); err == nil {
			t.Errorf("%q: want an error", bad)
		}
	}
}

func sample() Summary {
	d := time.Date(2027, 1, 2, 0, 0, 0, 0, time.UTC)
	return Summary{
		Levels: map[string]int{"urgent": 2, "high": 5, "planned": 30}, Overdue: 1, NewUrgent: 1, NewHigh: 3, EndOfSupport: 4,
		Top: []Item{{ID: 7, Name: "orders-db", Source: "demo", Location: "shop", Level: "urgent", KEV: 1, Deadline: &d, Fixes: []string{"PostgreSQL 15.3 → 15.8"}}},
		URL: "https://patchscape.example.org",
	}
}

func TestText(t *testing.T) {
	s := sample()
	slack := s.Slack()
	for _, want := range []string{"*2 composants en urgence*", "1 composant a dépassé son échéance", "1 nouvelle faille urgente, 3 prioritaires",
		"4 composants n’ont plus de support éditeur", "<https://patchscape.example.org/#/list/7|orders-db> (demo · shop) : urgence, 1 faille exploitée, avant le 02/01 → PostgreSQL 15.3 → 15.8"} {
		if !strings.Contains(slack, want) {
			t.Errorf("Slack text lacks %q:\n%s", want, slack)
		}
	}
	if p := s.Plain(); strings.Contains(p, "*") || !strings.Contains(p, "orders-db (https://patchscape.example.org/#/list/7)") {
		t.Errorf("plain text:\n%s", p)
	}
	quiet := Summary{Levels: map[string]int{}}
	if !strings.Contains(quiet.Slack(), "Aucune nouvelle faille") {
		t.Errorf("quiet week:\n%s", quiet.Slack())
	}
}

func TestWebhook(t *testing.T) {
	var got map[string]string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		json.NewDecoder(r.Body).Decode(&got)
	}))
	defer srv.Close()
	if err := Send(context.Background(), Config{Webhook: srv.URL}, sample()); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(got["text"], "orders-db") {
		t.Errorf("sent: %v", got)
	}
	down := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", http.StatusForbidden) }))
	defer down.Close()
	if err := Send(context.Background(), Config{Webhook: down.URL + "/secret-path"}, sample()); err == nil || strings.Contains(err.Error(), "secret-path") {
		t.Errorf("a refused webhook is an error that hides the address: %v", err)
	}
}

// fakeSMTP accepts one message and returns it.
func fakeSMTP(t *testing.T) (string, <-chan string) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	out := make(chan string, 1)
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		r, w := bufio.NewReader(c), c
		io.WriteString(w, "220 test\r\n")
		var data strings.Builder
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return
			}
			switch cmd := strings.ToUpper(strings.TrimSpace(line)); {
			case strings.HasPrefix(cmd, "EHLO"), strings.HasPrefix(cmd, "HELO"):
				io.WriteString(w, "250 test\r\n")
			case cmd == "DATA":
				io.WriteString(w, "354 go\r\n")
				for {
					l, err := r.ReadString('\n')
					if err != nil || l == ".\r\n" {
						break
					}
					data.WriteString(l)
				}
				io.WriteString(w, "250 ok\r\n")
				out <- data.String()
			case cmd == "QUIT":
				io.WriteString(w, "221 bye\r\n")
				return
			default:
				io.WriteString(w, "250 ok\r\n")
			}
		}
	}()
	return l.Addr().String(), out
}

func TestMail(t *testing.T) {
	addr, got := fakeSMTP(t)
	c := Config{SMTP: "smtp://" + addr, From: "patchscape@example.org", To: []string{"ops@example.org"}}
	if err := Send(context.Background(), c, sample()); err != nil {
		t.Fatal(err)
	}
	msg := <-got
	for _, want := range []string{"From: patchscape@example.org", "To: ops@example.org", "Subject: =?utf-8?B?", "orders-db (https://patchscape.example.org/#/list/7)"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message lacks %q:\n%s", want, msg)
		}
	}
	if err := Send(context.Background(), Config{SMTP: "http://x", To: []string{"a@example.org"}}, sample()); err == nil {
		t.Error("a bad address is an error")
	}
}
