package api

import (
	"context"
	"errors"
	"sync"
	"time"
)

// memo keeps the lists that take long to work out, until the data changes.
// Its zero value is ready.
type memo struct {
	mu   sync.Mutex
	kept map[string]*kept
}

type kept struct {
	version string
	done    chan struct{}
	val     any
	err     error
}

// remember returns what work gave for this version of the data. Those who ask
// while it runs wait for it, rather than ask the database again. The result is
// shared: nobody may change it.
func remember[T any](ctx context.Context, a *server, key string, work func(context.Context) (T, error)) (T, error) {
	var zero T
	// Read before the work: a change made meanwhile makes it run again.
	version, err := a.store.Version(ctx)
	if err != nil {
		return zero, err
	}
	m := &a.memo
	m.mu.Lock()
	k := m.kept[key]
	if k == nil || k.version != version {
		k = &kept{version: version, done: make(chan struct{}), err: errors.New("interrupted")}
		if m.kept == nil {
			m.kept = map[string]*kept{}
		}
		m.kept[key] = k
		m.mu.Unlock()
		defer func() {
			if k.err != nil {
				m.mu.Lock()
				if m.kept[key] == k {
					delete(m.kept, key)
				}
				m.mu.Unlock()
			}
			close(k.done)
		}()
		// Others may wait for it: it goes on if the first one leaves.
		wctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		v, err := work(wctx)
		k.val, k.err = v, err
		return v, err
	}
	m.mu.Unlock()
	select {
	case <-k.done:
	case <-ctx.Done():
		return zero, ctx.Err()
	}
	if k.err != nil {
		return zero, k.err
	}
	return k.val.(T), nil
}
