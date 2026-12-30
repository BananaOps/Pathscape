package api

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/bananaops/patchscape/internal/digest"
	"github.com/bananaops/patchscape/internal/feeds"
	"github.com/bananaops/patchscape/internal/store"
)

func TestDigest(t *testing.T) {
	e := setup(t)
	const exploited, plain = "CVE-0000-0001", "CVE-0000-0003"
	web := target("1", true, exploited, plain)
	web.Findings[1].Fixed = "2"
	e.want("scan", success(targets{"web": web}), 2, 0, 0)
	kev := `{"catalogVersion":"1","count":1,"vulnerabilities":[{"cveID":"CVE-0000-0001","dateAdded":"2026-01-01"}]}`
	epss := "#model_version:t,score_date:2026-01-01\ncve,epss,percentile\nCVE-0000-0003,0.01,0.5\n"
	s, err := store.Open(context.Background(), os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	if err := feeds.Refresh(context.Background(), s, feedServer(t, &kev, &epss), slog.New(slog.NewTextHandler(io.Discard, nil))); err != nil {
		t.Fatal(err)
	}

	var got struct {
		digest.Summary
		Text string
	}
	if code := e.get("/api/v1/digest", "reader", &got); code != 200 {
		t.Fatalf("digest: %d", code)
	}
	// The exploited flaw is urgent, found long ago: past its deadline, not new.
	if got.Levels["urgent"] != 1 || got.Overdue != 1 || got.NewUrgent != 0 || len(got.Top) != 1 || got.Top[0].Name != "web" || got.Top[0].KEV != 1 {
		t.Fatalf("summary: %+v", got.Summary)
	}
	if !strings.Contains(got.Text, "1 composant en urgence") || !strings.Contains(got.Text, "1. web") || !strings.Contains(got.Text, "dépassé son échéance") {
		t.Errorf("text:\n%s", got.Text)
	}
	if code := e.get("/api/v1/digest", "", nil); code != 401 {
		t.Errorf("anonymous: %d", code)
	}

	// A slot goes out once; a failed send can be tried again.
	slot := time.Date(2026, 12, 28, 7, 0, 0, 0, time.UTC)
	ctx := context.Background()
	if ok, err := s.ClaimDigest(ctx, slot); err != nil || !ok {
		t.Fatalf("first claim: %v %v", ok, err)
	}
	if ok, _ := s.ClaimDigest(ctx, slot); ok {
		t.Error("a slot in progress cannot be claimed twice")
	}
	s.DigestDone(ctx, slot, errors.New("down"))
	if ok, _ := s.ClaimDigest(ctx, slot); !ok {
		t.Error("a failed slot can be claimed again")
	}
	s.DigestDone(ctx, slot, nil)
	if ok, _ := s.ClaimDigest(ctx, slot); ok {
		t.Error("a sent slot is never sent again")
	}
}
