// Package digest writes and sends the weekly summary of the inventory: to a
// webhook that takes Slack messages, and by email.
package digest

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/smtp"
	"net/url"
	"strings"
	"time"
)

// Item is a component to fix first.
type Item struct {
	ID       int64      `json:"id"`
	Name     string     `json:"name"`
	Source   string     `json:"source"`
	Location string     `json:"location"`
	Level    string     `json:"level"`
	KEV      int        `json:"kev"`
	CVEs     int        `json:"cves"`
	Deadline *time.Time `json:"deadline"`
	// Upgrades of its products, such as "MongoDB 7.0.6 → 7.0.48".
	Fixes []string `json:"fixes"`
}

// Summary is the state of the inventory at a time.
type Summary struct {
	At time.Time `json:"at"`
	// Components by triage level.
	Levels map[string]int `json:"levels"`
	// Components past their deadline.
	Overdue int `json:"overdue"`
	// Findings opened in the last seven days, urgent or high priority.
	NewUrgent int `json:"newUrgent"`
	NewHigh   int `json:"newHigh"`
	// Components running a version past its end of support.
	EndOfSupport int    `json:"endOfSupport"`
	Top          []Item `json:"top"`
	URL          string `json:"url,omitempty"`
}

var levelName = map[string]string{"urgent": "urgence", "high": "prioritaire", "planned": "planifié", "watch": "suivi", "none": "rien à faire"}

func plural(n int, one, many string) string {
	if n > 1 {
		return fmt.Sprintf("%d %s", n, many)
	}
	return fmt.Sprintf("%d %s", n, one)
}

// lines writes the summary; link formats a link, bold a strong text.
func (s Summary) lines(link func(url, text string) string, bold func(string) string) []string {
	title := "Patchscape : point de la semaine"
	if s.URL != "" {
		title = link(s.URL, title)
	}
	out := []string{bold(title), ""}
	out = append(out, fmt.Sprintf("%s · %s · %s", bold(plural(s.Levels["urgent"], "composant en urgence", "composants en urgence")),
		plural(s.Levels["high"], "prioritaire", "prioritaires"), plural(s.Levels["planned"], "planifié", "planifiés")))
	if s.Overdue > 0 {
		out = append(out, "⏰ "+bold(plural(s.Overdue, "composant a dépassé son échéance", "composants ont dépassé leur échéance")))
	}
	if s.NewUrgent+s.NewHigh > 0 {
		out = append(out, fmt.Sprintf("🆕 Cette semaine : %s, %s", plural(s.NewUrgent, "nouvelle faille urgente", "nouvelles failles urgentes"), plural(s.NewHigh, "prioritaire", "prioritaires")))
	} else {
		out = append(out, "🆕 Aucune nouvelle faille urgente ou prioritaire cette semaine")
	}
	if s.EndOfSupport > 0 {
		out = append(out, "⌛ "+plural(s.EndOfSupport, "composant n’a plus de support éditeur", "composants n’ont plus de support éditeur"))
	}
	if len(s.Top) > 0 {
		out = append(out, "", bold("À traiter en premier"))
		for i, it := range s.Top {
			name := it.Name
			if s.URL != "" {
				name = link(fmt.Sprintf("%s/#/list/%d", s.URL, it.ID), it.Name)
			}
			l := fmt.Sprintf("%d. %s (%s%s) : %s", i+1, name, it.Source, where(it.Location), levelName[it.Level])
			if it.KEV > 0 {
				l += ", " + plural(it.KEV, "faille exploitée", "failles exploitées")
			}
			if it.Deadline != nil {
				l += ", avant le " + it.Deadline.Format("02/01")
			}
			if len(it.Fixes) > 0 {
				l += " → " + strings.Join(it.Fixes, ", ")
			}
			out = append(out, l)
		}
	}
	return out
}

func where(loc string) string {
	if loc == "" {
		return ""
	}
	return " · " + loc
}

// Slack writes the summary in Slack markup.
func (s Summary) Slack() string {
	return strings.Join(s.lines(func(u, t string) string { return "<" + u + "|" + t + ">" }, func(t string) string { return "*" + t + "*" }), "\n")
}

// Plain writes the summary as plain text, links in full.
func (s Summary) Plain() string {
	return strings.Join(s.lines(func(u, t string) string { return t + " (" + u + ")" }, func(t string) string { return t }), "\n")
}

// Subject is the subject of the email.
func (s Summary) Subject() string {
	return fmt.Sprintf("Patchscape : %s, %s",
		plural(s.Levels["urgent"], "urgence", "urgences"), plural(s.Overdue, "échéance dépassée", "échéances dépassées"))
}

// Config says where the summary goes.
type Config struct {
	Webhook string   // takes {"text": …}: Slack, Mattermost, Rocket.Chat
	SMTP    string   // smtp://user:password@host:587
	From    string   // sender address
	To      []string // recipients
	Client  *http.Client
}

// Enabled: the summary has somewhere to go.
func (c Config) Enabled() bool { return c.Webhook != "" || (c.SMTP != "" && len(c.To) > 0) }

// Send sends the summary everywhere configured. One channel that fails
// does not stop the other.
func Send(ctx context.Context, c Config, s Summary) error {
	var errs []error
	if c.Webhook != "" {
		if err := webhook(ctx, c, s.Slack()); err != nil {
			errs = append(errs, fmt.Errorf("webhook: %w", err))
		}
	}
	if c.SMTP != "" && len(c.To) > 0 {
		if err := mail(c, s.Subject(), s.Plain()); err != nil {
			errs = append(errs, fmt.Errorf("email: %w", err))
		}
	}
	return errors.Join(errs...)
}

func webhook(ctx context.Context, c Config, text string) error {
	body, _ := json.Marshal(map[string]string{"text": text})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.Webhook, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	client := c.Client
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	res, err := client.Do(req)
	if err != nil {
		// The address holds a secret: say where, not what.
		var ue *url.Error
		if errors.As(err, &ue) {
			return ue.Err
		}
		return err
	}
	res.Body.Close()
	if res.StatusCode/100 != 2 {
		return fmt.Errorf("answered %s", res.Status)
	}
	return nil
}

func mail(c Config, subject, text string) error {
	u, err := url.Parse(c.SMTP)
	if err != nil || u.Scheme != "smtp" || u.Host == "" {
		return errors.New("PATCHSCAPE_DIGEST_SMTP must look like smtp://user:password@host:587")
	}
	host := u.Hostname()
	addr := u.Host
	if u.Port() == "" {
		addr = net.JoinHostPort(host, "587")
	}
	var a smtp.Auth
	if u.User != nil {
		pw, _ := u.User.Password()
		// PlainAuth refuses to send the password without TLS, except to
		// localhost: SendMail starts TLS when the server offers it.
		a = smtp.PlainAuth("", u.User.Username(), pw, host)
	}
	from := c.From
	if from == "" && u.User != nil {
		from = u.User.Username()
	}
	if from == "" {
		return errors.New("set PATCHSCAPE_DIGEST_FROM")
	}
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\n",
		from, strings.Join(c.To, ", "), mimeWord(subject), time.Now().Format(time.RFC1123Z))
	b.WriteString(strings.ReplaceAll(text, "\n", "\r\n"))
	b.WriteString("\r\n")
	return smtp.SendMail(addr, a, from, c.To, []byte(b.String()))
}

// mimeWord encodes a header with accents.
func mimeWord(s string) string {
	for _, r := range s {
		if r > 127 {
			return "=?utf-8?B?" + base64.StdEncoding.EncodeToString([]byte(s)) + "?="
		}
	}
	return s
}

// Schedule is a weekly time, such as "Mon 08:00".
type Schedule struct {
	Day       time.Weekday
	Hour, Min int
	Loc       *time.Location
}

// ParseSchedule reads "Mon 08:00" in the given time zone.
func ParseSchedule(s, zone string) (Schedule, error) {
	loc := time.UTC
	if zone != "" {
		var err error
		if loc, err = time.LoadLocation(zone); err != nil {
			return Schedule{}, fmt.Errorf("time zone %q: %w", zone, err)
		}
	}
	f := strings.Fields(s)
	if len(f) != 2 {
		return Schedule{}, fmt.Errorf("schedule %q: want a day and a time, such as \"Mon 08:00\"", s)
	}
	days := map[string]time.Weekday{"sun": time.Sunday, "mon": time.Monday, "tue": time.Tuesday, "wed": time.Wednesday, "thu": time.Thursday, "fri": time.Friday, "sat": time.Saturday}
	d, ok := days[strings.ToLower(f[0])[:min(3, len(f[0]))]]
	if !ok {
		return Schedule{}, fmt.Errorf("schedule %q: unknown day", s)
	}
	t, err := time.Parse("15:04", f[1])
	if err != nil {
		return Schedule{}, fmt.Errorf("schedule %q: %w", s, err)
	}
	return Schedule{Day: d, Hour: t.Hour(), Min: t.Minute(), Loc: loc}, nil
}

// Last is the last slot at or before now.
func (s Schedule) Last(now time.Time) time.Time {
	n := now.In(s.Loc)
	slot := time.Date(n.Year(), n.Month(), n.Day(), s.Hour, s.Min, 0, 0, s.Loc)
	slot = slot.AddDate(0, 0, -((int(n.Weekday()) - int(s.Day) + 7) % 7))
	if slot.After(n) {
		slot = slot.AddDate(0, 0, -7)
	}
	return slot
}
