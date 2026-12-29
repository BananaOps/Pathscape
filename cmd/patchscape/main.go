package main

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strings"
	"syscall"
	"time"
	_ "time/tzdata" // the image has no time zone files

	"github.com/bananaops/patchscape/internal/api"
	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/collector"
	"github.com/bananaops/patchscape/internal/digest"
	"github.com/bananaops/patchscape/internal/feeds"
	"github.com/bananaops/patchscape/internal/jira"
	"github.com/bananaops/patchscape/internal/mcp"
	"github.com/bananaops/patchscape/internal/nvd"
	"github.com/bananaops/patchscape/internal/products"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
	"github.com/bananaops/patchscape/web"
)

// version is set at build time: -ldflags "-X main.version=1.2.3".
var version = "dev"

const usage = `Usage: patchscape <command>

  serve           run the server; it also refreshes the public feeds every day
  collect         read this Kubernetes cluster once and send the result
  source <name>   create a source, or replace its token
  feeds           download the public feeds (KEV, EPSS, endoflife.date) once
  digest          send the weekly summary now
  mcp             answer an MCP client over stdio, with the read API of a server; the
                  server itself answers MCP over HTTP at /mcp

Environment:
  PATCHSCAPE_DATABASE_URL   PostgreSQL address (serve, source)
  PATCHSCAPE_READ_TOKEN     shared token that opens the read API, for trials (serve)
  PATCHSCAPE_OIDC_ISSUER    OpenID Connect provider; turns on single sign-on (serve)
  PATCHSCAPE_OIDC_CLIENT_ID, PATCHSCAPE_OIDC_CLIENT_SECRET
                            client registered at the provider (serve)
  PATCHSCAPE_PUBLIC_URL     address of Patchscape in a browser, such as https://patchscape.example.org (serve)
  PATCHSCAPE_OIDC_ROLES     roles of each group, as "reader=<group>,security=<group>"; roles are
                            reader, ops, security and admin (serve)
  PATCHSCAPE_OIDC_ROLES_CLAIM claim that holds the groups: groups (default), roles, realm_access.roles (serve)
  PATCHSCAPE_OIDC_AUDIENCE  audience of access tokens sent by scripts, the client by default (serve)
  PATCHSCAPE_SESSION_TTL    length of a session, 12h by default (serve)
  PATCHSCAPE_LISTEN         address to listen on, :8080 by default (serve)
  PATCHSCAPE_SOURCE_TOKEN   token of the source (collect; optional for source)
  PATCHSCAPE_SERVER         address of the server (collect)
  PATCHSCAPE_KUBE_URL       Kubernetes proxy, outside a cluster only (collect)
  PATCHSCAPE_INGRESS_CLASSES exposure of Ingress classes with no address, as
                            "public=exposed,private=internal" (collect)
  PATCHSCAPE_NODE_PORTS     exposure of NodePort Services: unknown (default), exposed or internal (collect)
  PATCHSCAPE_TRIAGE_RULES   file of triage rules, built-in defaults if unset (serve)
  PATCHSCAPE_FEEDS          "off" to never download the public feeds nor ask NVD (serve)
  PATCHSCAPE_NVD_API_KEY    NVD API key, optional: raises its rate limit (serve)
  PATCHSCAPE_CATALOGUE      file of products recognized in images, before the built-in ones (serve)
  PATCHSCAPE_RECOGNIZE      off: recognize no product in images (serve)
  PATCHSCAPE_NVD_CVE_URL, PATCHSCAPE_NVD_CPE_URL
                            addresses of the NVD API, to use a mirror (serve)
  PATCHSCAPE_KEV_URL        address of the KEV catalogue, to use a mirror (serve, feeds)
  PATCHSCAPE_EPSS_URL       address of the EPSS file, to use a mirror (serve, feeds)
  PATCHSCAPE_EOL_URL        address of the endoflife.date product list, to use a mirror (serve, feeds)
  PATCHSCAPE_DIGEST_WEBHOOK webhook that takes Slack messages, for the weekly summary (serve, digest)
  PATCHSCAPE_DIGEST_SMTP    smtp://user:password@host:587, to send the summary by email (serve, digest)
  PATCHSCAPE_DIGEST_FROM, PATCHSCAPE_DIGEST_TO
                            sender, and recipients separated by commas (serve, digest)
  PATCHSCAPE_DIGEST_SCHEDULE day and time of the summary, "Mon 08:00" by default (serve)
  PATCHSCAPE_DIGEST_TZ      time zone of the schedule, such as Europe/Paris; UTC by default (serve)
  PATCHSCAPE_JIRA_URL       address of Jira, to make tickets; https://api.atlassian.com/ex/jira/<cloud id>
                            for a scoped token of Jira Cloud (serve)
  PATCHSCAPE_JIRA_SITE      address people open, when it is not the one above (serve)
  PATCHSCAPE_JIRA_USER      email of the account, for Jira Cloud; empty for Data Center (serve)
  PATCHSCAPE_JIRA_TOKEN     API token (Cloud) or personal access token (Data Center) (serve)
  PATCHSCAPE_JIRA_PROJECT   key of the project tickets go to, such as OPS (serve)
  PATCHSCAPE_JIRA_ISSUE_TYPE, PATCHSCAPE_JIRA_LABELS
                            type of the tickets, Task by default, and labels separated by commas (serve)
  PATCHSCAPE_JIRA_PRIORITIES priority of each level, as "urgent=Highest,high=High" (serve)
  PATCHSCAPE_JIRA_FIELDS    JSON sent with each ticket, for the fields the project requires (serve)
  PATCHSCAPE_JIRA_LANGUAGE  language of the tickets, fr by default, or en (serve)
  PATCHSCAPE_MCP_SCOPES     scopes an MCP client asks the provider for, separated by spaces (serve)
  PATCHSCAPE_TOKEN          token for the read API: an access token of the provider, or the read token (mcp)
  PATCHSCAPE_TOKEN_COMMAND  command that prints a fresh token, run again when the server refuses it (mcp)
`

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	var err error
	switch cmd := os.Args[1]; {
	case cmd == "serve" && len(os.Args) == 2:
		err = serve(ctx, log)
	case cmd == "collect" && len(os.Args) == 2:
		err = collect(ctx)
	case cmd == "source" && len(os.Args) == 3:
		err = source(ctx, os.Args[2])
	case cmd == "feeds" && len(os.Args) == 2:
		err = refreshFeeds(ctx, log)
	case cmd == "digest" && len(os.Args) == 2:
		err = sendDigest(ctx)
	case cmd == "mcp" && len(os.Args) == 2:
		err = runMCP(ctx)
	default:
		fmt.Fprint(os.Stderr, usage)
		os.Exit(2)
	}
	if err != nil {
		log.Error(os.Args[1], "error", err)
		os.Exit(1)
	}
}

func env(name string) (string, error) {
	if v := os.Getenv(name); v != "" {
		return v, nil
	}
	return "", errors.New(name + " is required")
}

func open(ctx context.Context) (*store.Store, error) {
	url, err := env("PATCHSCAPE_DATABASE_URL")
	if err != nil {
		return nil, err
	}
	// The database may start after us, as in a fresh install: wait for it
	// a minute before giving up.
	var s *store.Store
	for wait := time.Second; ; wait *= 2 {
		try, cancel := context.WithTimeout(ctx, 5*time.Second)
		s, err = store.Open(try, url)
		cancel()
		if err == nil || wait > 30*time.Second {
			break
		}
		slog.Warn("database not reachable yet, retrying", "in", wait.String(), "error", err)
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-time.After(wait):
		}
	}
	if err != nil {
		return nil, err
	}
	if err := s.Migrate(ctx); err != nil {
		s.Close()
		return nil, fmt.Errorf("migrate: %w", err)
	}
	return s, nil
}

func serve(ctx context.Context, log *slog.Logger) error {
	roleMap, err := auth.ParseRoleMap(os.Getenv("PATCHSCAPE_OIDC_ROLES"))
	if err != nil {
		return err
	}
	cfg := auth.Config{
		Issuer: os.Getenv("PATCHSCAPE_OIDC_ISSUER"), ClientID: os.Getenv("PATCHSCAPE_OIDC_CLIENT_ID"),
		ClientSecret: os.Getenv("PATCHSCAPE_OIDC_CLIENT_SECRET"), PublicURL: os.Getenv("PATCHSCAPE_PUBLIC_URL"),
		Audience: os.Getenv("PATCHSCAPE_OIDC_AUDIENCE"), RolesClaim: os.Getenv("PATCHSCAPE_OIDC_ROLES_CLAIM"),
		RoleMap: roleMap, ReadToken: os.Getenv("PATCHSCAPE_READ_TOKEN"), MCPScopes: strings.Fields(os.Getenv("PATCHSCAPE_MCP_SCOPES")),
	}
	if v := os.Getenv("PATCHSCAPE_SESSION_TTL"); v != "" {
		if cfg.SessionTTL, err = time.ParseDuration(v); err != nil {
			return fmt.Errorf("PATCHSCAPE_SESSION_TTL: %w", err)
		}
	}
	if cfg.Issuer == "" && cfg.ReadToken == "" {
		return errors.New("set PATCHSCAPE_OIDC_ISSUER for single sign-on, or PATCHSCAPE_READ_TOKEN for a trial: nobody could read")
	}
	rules, err := triage.Load(os.Getenv("PATCHSCAPE_TRIAGE_RULES"))
	if err != nil {
		return err
	}
	tracker, err := jira.FromEnv(os.Getenv)
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	au, err := auth.New(cfg, s, log)
	if err != nil {
		return err
	}
	var prod *products.Service
	if os.Getenv("PATCHSCAPE_FEEDS") != "off" {
		go feedLoop(ctx, s, log)
		client := &nvd.Client{APIKey: os.Getenv("PATCHSCAPE_NVD_API_KEY"), CVEURL: os.Getenv("PATCHSCAPE_NVD_CVE_URL"), CPEURL: os.Getenv("PATCHSCAPE_NVD_CPE_URL")}
		prod = products.New(s, client, log, rules.DeclarationMaxAge())
		if os.Getenv("PATCHSCAPE_RECOGNIZE") != "off" {
			if prod.Catalogue, err = products.LoadCatalogue(os.Getenv("PATCHSCAPE_CATALOGUE")); err != nil {
				return err
			}
		}
		go prod.Run(ctx)
	}
	if tracker != nil {
		go ticketLoop(ctx, s, tracker, log)
	}
	dc := digestConfig()
	if dc.Enabled() {
		sched, err := digest.ParseSchedule(cmp.Or(os.Getenv("PATCHSCAPE_DIGEST_SCHEDULE"), "Mon 08:00"), os.Getenv("PATCHSCAPE_DIGEST_TZ"))
		if err != nil {
			return err
		}
		go digestLoop(ctx, s, rules, au.PublicURL(), dc, sched, log)
	}
	addr := os.Getenv("PATCHSCAPE_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return err
	}
	var p api.Products
	if prod != nil {
		p = prod
	}
	api.Version = version
	apiHandler, mux := api.New(s, log, au, rules, p, tracker), http.NewServeMux()
	for _, p := range []string{"/api/", "/auth/", "/healthz", "/readyz", "/mcp", "/.well-known/oauth-protected-resource", "/.well-known/oauth-protected-resource/"} {
		mux.Handle(p, apiHandler)
	}
	mux.Handle("/", api.Static(dist))
	srv := &http.Server{Addr: addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 5 * time.Minute, IdleTimeout: 2 * time.Minute}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServe() }()
	log.Info("listening", "address", addr)
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		stop, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		return srv.Shutdown(stop)
	}
}

func source(ctx context.Context, name string) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	given := os.Getenv("PATCHSCAPE_SOURCE_TOKEN")
	token, err := s.SetSource(ctx, name, given)
	if err != nil {
		return err
	}
	if given == "" {
		fmt.Println(token)
	}
	return nil
}

func collect(ctx context.Context) error {
	server, err := env("PATCHSCAPE_SERVER")
	if err != nil {
		return err
	}
	token, err := env("PATCHSCAPE_SOURCE_TOKEN")
	if err != nil {
		return err
	}
	var k *collector.Kube
	if url := os.Getenv("PATCHSCAPE_KUBE_URL"); url != "" {
		k = collector.Proxy(url)
	} else if k, err = collector.InCluster(); err != nil {
		return err
	}
	opt, err := collector.ParseOptions(os.Getenv("PATCHSCAPE_INGRESS_CLASSES"), os.Getenv("PATCHSCAPE_NODE_PORTS"))
	if err != nil {
		return err
	}
	return collector.Run(ctx, k, opt, server, token)
}

func feedConfig() feeds.Config {
	return feeds.Config{KEVURL: os.Getenv("PATCHSCAPE_KEV_URL"), EPSSURL: os.Getenv("PATCHSCAPE_EPSS_URL"), EOLURL: os.Getenv("PATCHSCAPE_EOL_URL")}
}

// feedLoop refreshes the feeds at start, then every day. With several
// replicas, only one downloads at a time.
func feedLoop(ctx context.Context, s *store.Store, log *slog.Logger) {
	for {
		if _, err := s.WithFeedLock(ctx, func() error { return feeds.Refresh(ctx, s, feedConfig(), log) }); err != nil {
			log.Error("feeds", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(24 * time.Hour):
		}
	}
}

// ticketLoop reads the tickets back every five minutes. With several
// replicas, only one reads at a time.
func ticketLoop(ctx context.Context, s *store.Store, j *jira.Client, log *slog.Logger) {
	for {
		if _, err := s.WithTicketLock(ctx, func() error { return jira.Sync(ctx, s, j, log) }); err != nil && ctx.Err() == nil {
			log.Error("tickets", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
	}
}

func refreshFeeds(ctx context.Context, log *slog.Logger) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	return feeds.Refresh(ctx, s, feedConfig(), log)
}

func digestConfig() digest.Config {
	var to []string
	for _, a := range strings.Split(os.Getenv("PATCHSCAPE_DIGEST_TO"), ",") {
		if a = strings.TrimSpace(a); a != "" {
			to = append(to, a)
		}
	}
	return digest.Config{Webhook: os.Getenv("PATCHSCAPE_DIGEST_WEBHOOK"), SMTP: os.Getenv("PATCHSCAPE_DIGEST_SMTP"), From: os.Getenv("PATCHSCAPE_DIGEST_FROM"), To: to}
}

// digestLate: a slot missed by more is skipped rather than sent late.
const digestLate = 6 * time.Hour

// digestLoop sends the weekly summary at each slot. The slot is claimed in
// the database first, so several replicas or a restart send it once; a
// failed send is tried again until the slot is too old.
func digestLoop(ctx context.Context, s *store.Store, rules triage.Rules, publicURL string, c digest.Config, sched digest.Schedule, log *slog.Logger) {
	for {
		now := time.Now()
		if slot := sched.Last(now); now.Sub(slot) < digestLate {
			if ok, err := s.ClaimDigest(ctx, slot); err != nil {
				log.Error("digest", "error", err)
			} else if ok {
				sum, err := api.Digest(ctx, s, rules, publicURL)
				if err == nil {
					err = digest.Send(ctx, c, sum)
				}
				if err != nil {
					log.Error("digest", "slot", slot, "error", err)
				} else {
					log.Info("digest sent", "slot", slot)
				}
				if err := s.DigestDone(ctx, slot, err); err != nil {
					log.Error("digest", "error", err)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Minute):
		}
	}
}

func sendDigest(ctx context.Context) error {
	c := digestConfig()
	if !c.Enabled() {
		return errors.New("set PATCHSCAPE_DIGEST_WEBHOOK, or PATCHSCAPE_DIGEST_SMTP and PATCHSCAPE_DIGEST_TO")
	}
	rules, err := triage.Load(os.Getenv("PATCHSCAPE_TRIAGE_RULES"))
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	sum, err := api.Digest(ctx, s, rules, strings.TrimSuffix(os.Getenv("PATCHSCAPE_PUBLIC_URL"), "/"))
	if err != nil {
		return err
	}
	return digest.Send(ctx, c, sum)
}

// runMCP answers an MCP client on stdin and stdout. Logs go to stderr: stdout
// belongs to the protocol.
func runMCP(ctx context.Context) error {
	server, err := env("PATCHSCAPE_SERVER")
	if err != nil {
		return err
	}
	a := mcp.API{Server: server, Token: os.Getenv("PATCHSCAPE_TOKEN")}
	if cmd := os.Getenv("PATCHSCAPE_TOKEN_COMMAND"); cmd != "" {
		a.Refresh = func(ctx context.Context) (string, error) {
			out, err := exec.CommandContext(ctx, "sh", "-c", cmd).Output()
			if err != nil {
				return "", err
			}
			t := strings.TrimSpace(string(out))
			if t == "" {
				return "", errors.New("it printed nothing")
			}
			return t, nil
		}
	} else if a.Token == "" {
		return errors.New("set PATCHSCAPE_TOKEN, or PATCHSCAPE_TOKEN_COMMAND: a command that prints a fresh token")
	}
	return mcp.Serve(ctx, a, version, os.Stdin, os.Stdout)
}
