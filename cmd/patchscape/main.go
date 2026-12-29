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
	"github.com/bananaops/patchscape/internal/collector"
	"github.com/bananaops/patchscape/internal/store"
	"github.com/bananaops/patchscape/web"
)

const usage = `Usage: patchscape <command>

  serve           run the server
  collect         read this Kubernetes cluster once and send the result
  source <name>   create a source, or replace its token

Environment:
  PATCHSCAPE_DATABASE_URL   PostgreSQL address (serve, source)
  PATCHSCAPE_READ_TOKEN     token that opens the read API (serve)
  PATCHSCAPE_LISTEN         address to listen on, :8080 by default (serve)
  PATCHSCAPE_SOURCE_TOKEN   token of the source (collect; optional for source)
  PATCHSCAPE_SERVER         address of the server (collect)
  PATCHSCAPE_KUBE_URL       Kubernetes proxy, outside a cluster only (collect)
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
	s, err := store.Open(ctx, url)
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
	token, err := env("PATCHSCAPE_READ_TOKEN")
	if err != nil {
		return err
	}
	s, err := open(ctx)
	if err != nil {
		return err
	}
	defer s.Close()
	addr := os.Getenv("PATCHSCAPE_LISTEN")
	if addr == "" {
		addr = ":8080"
	}
	dist, err := fs.Sub(web.Dist, "dist")
	if err != nil {
		return err
	}
	apiHandler, mux := api.New(s, log, token), http.NewServeMux()
	for _, p := range []string{"/api/", "/healthz", "/readyz"} {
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
	return collector.Run(ctx, k, server, token)
}
