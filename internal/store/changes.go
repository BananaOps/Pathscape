package store

import "context"

// Version names the state of the data the lists read: two equal versions give
// equal lists. Besides the changes, it holds what moves with time alone: the
// day, for the end of support, and the acceptances in force.
func (s *Store) Version(ctx context.Context) (string, error) {
	var v string
	err := s.pool.QueryRow(ctx, `SELECT concat_ws('/', (SELECT coalesce(sum(id), 0) FROM changes), current_date,
		(SELECT count(*) FROM acceptances WHERE revoked_at IS NULL AND until > now()))`).Scan(&v)
	return v, err
}
