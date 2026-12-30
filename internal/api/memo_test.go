package api

import (
	"context"
	"errors"
	"os"
	"slices"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"

	"github.com/bananaops/patchscape/internal/store"
)

// A new table must be either watched, or listed here as one no kept list
// reads. The history reads finding_events, which are only written along with
// findings, in the same transaction.
func TestChangesAreNoted(t *testing.T) {
	e := setup(t)
	apart := []string{"changes", "context_events", "digests", "feeds", "finding_events", "link_events", "nvd_cves", "nvd_products",
		"product_events", "products", "recognized_products", "schema_migrations", "sessions"}
	rows, _ := e.db.Query(context.Background(), `SELECT c.relname FROM pg_class c WHERE c.relkind = 'r' AND c.relnamespace = 'public'::regnamespace
		AND NOT EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid = c.oid AND g.tgname = 'note_change') ORDER BY c.relname COLLATE "C"`)
	got, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, apart) {
		t.Errorf("tables without the trigger note_change:\n%v, want\n%v", got, apart)
	}
}

func TestVersion(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	last := ""
	check := func(what string, changed bool) {
		t.Helper()
		v, err := s.Version(ctx)
		if err != nil {
			t.Fatal(err)
		}
		if (v != last) != changed {
			t.Errorf("%s: version %q after %q", what, v, last)
		}
		last = v
	}
	run := func(q interface {
		Query(context.Context, string, ...any) (pgx.Rows, error)
	}, sql string) {
		t.Helper()
		rows, err := q.Query(ctx, sql)
		if err == nil {
			rows.Close()
			err = rows.Err()
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	other, err := pgx.Connect(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	defer other.Close(ctx)

	check("start", true)
	check("nothing", false)
	// The first to write is the last to commit.
	tx, err := e.db.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	run(tx, `INSERT INTO sources (name, token_hash) VALUES ('slow', 'a')`)
	check("not committed", false)
	run(other, `INSERT INTO sources (name, token_hash) VALUES ('fast', 'b')`)
	check("another committed", true)
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	check("committed late", true)
	run(other, `INSERT INTO tickets (ref, title, created_subject, created_by) VALUES ('r', 't', 's', 'n')`)
	check("ticket", true)
	run(other, `UPDATE tickets SET done_at = NULL, checked_at = now()`)
	check("ticket read, same state", false)
	run(other, `UPDATE tickets SET done_at = now()`)
	check("ticket done", true)
	run(other, `INSERT INTO acceptances (reason, until, created_subject, created_by) VALUES ('r', now() + interval '1 second', 's', 'n')`)
	check("risk accepted", true)
	run(other, `SELECT pg_sleep(1.1)`)
	check("acceptance ended by itself", true)
	for range 150 {
		run(other, `UPDATE sources SET name = name`)
		check("many changes", true)
	}
	var n int
	if err := other.QueryRow(ctx, `SELECT count(*) FROM changes`).Scan(&n); err != nil || n > 110 {
		t.Errorf("%d rows kept, %v", n, err)
	}
}

func TestRemember(t *testing.T) {
	e := setup(t)
	ctx := context.Background()
	s, err := store.Open(ctx, os.Getenv("PATCHSCAPE_TEST_DATABASE_URL"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.Close)
	a := &server{store: s}
	var runs atomic.Int32
	hold := make(chan struct{})
	work := func(context.Context) (int32, error) { <-hold; return runs.Add(1), nil }
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if n, err := remember(ctx, a, "k", work); n != 1 || err != nil {
				t.Errorf("got %d, %v", n, err)
			}
		})
	}
	close(hold)
	wg.Wait()
	if _, err := e.db.Exec(ctx, `UPDATE sources SET name = 'renamed'`); err != nil {
		t.Fatal(err)
	}
	if n, _ := remember(ctx, a, "k", work); n != 2 {
		t.Errorf("after a change: %d", n)
	}
	// A failure is not kept.
	bad := errors.New("bad")
	if _, err := remember(ctx, a, "f", func(context.Context) (int, error) { return 0, bad }); !errors.Is(err, bad) {
		t.Errorf("got %v", err)
	}
	if n, err := remember(ctx, a, "f", func(context.Context) (int, error) { return 7, nil }); n != 7 || err != nil {
		t.Errorf("after a failure: %d, %v", n, err)
	}
}
