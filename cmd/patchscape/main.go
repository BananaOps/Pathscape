package main

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/bananaops/patchscape/internal/api"
	"github.com/bananaops/patchscape/internal/auth"
	"github.com/bananaops/patchscape/internal/collector"
	"github.com/bananaops/patchscape/internal/feeds"
	"github.com/bananaops/patchscape/internal/nvd"
	"github.com/bananaops/patchscape/internal/products"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/internal/triage"
	"github.com/bananaops/patchscape/web"
)

const usage = `Usage: patchscape <command>

  serve           run the server; it also refreshes the public feeds every day
  collect         read this Kubernetes cluster once and send the result
  source <name>   create a source, or replace its token
  feeds           download the public feeds (KEV, EPSS) once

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
		RoleMap: roleMap, ReadToken: os.Getenv("PATCHSCAPE_READ_TOKEN"),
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
	apiHandler, mux := api.New(s, log, au, rules, p), http.NewServeMux()
	for _, p := range []string{"/api/", "/auth/", "/healthz", "/readyz"} {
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
	return feeds.Config{KEVURL: os.Getenv("PATCHSCAPE_KEV_URL"), EPSSURL: os.Getenv("PATCHSCAPE_EPSS_URL")}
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

func refreshFeeds(ctx context.Context, log *slog.Logger) error {
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	return feeds.Refresh(ctx, s, feedConfig(), log)
}
