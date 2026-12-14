package sqlitetl

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
)

// ErrRootKeyConflict is returned by RootKeyStore.AppendIfAbsent when
// the keyhash is already published with a different line. Verifiers
// resolve a kid to the first line with the kid's keyhash (ANS-6
// section 4.5), so a second line under the same keyhash would never be
// used.
var ErrRootKeyConflict = errors.New("sqlitetl: keyhash already published with a different line")

// RootKeyRecord is one published /root-keys verification line.
type RootKeyRecord struct {
	ID                 int64  `db:"id"`
	Origin             string `db:"origin"`
	KeyHash            string `db:"key_hash"`
	Line               string `db:"line"`
	FirstPublishedAtMs int64  `db:"first_published_at_ms"`
}

// RootKeyStore keeps every verification line the TL has published on
// /root-keys. Lines are only ever appended (ANS-4 section 5.1).
type RootKeyStore struct{ db *DB }

// NewRootKeyStore returns a RootKeyStore on the shared DB.
func NewRootKeyStore(db *DB) *RootKeyStore { return &RootKeyStore{db: db} }

// List returns every published line in publication order, oldest first.
func (s *RootKeyStore) List(ctx context.Context) ([]RootKeyRecord, error) {
	var out []RootKeyRecord
	err := s.db.db.SelectContext(ctx, &out,
		`SELECT id, origin, key_hash, line, first_published_at_ms
         FROM tl_root_keys ORDER BY id`)
	if err != nil {
		return nil, mapSQLErr(err)
	}
	return out, nil
}

// AppendIfAbsent publishes line under keyHash unless that keyhash is
// already published. It reports whether a row was added. The same line
// again is a no-op; a different line under a published keyhash returns
// ErrRootKeyConflict.
func (s *RootKeyStore) AppendIfAbsent(ctx context.Context, origin, keyHash, line string) (bool, error) {
	tx, err := s.db.db.BeginTxx(ctx, nil)
	if err != nil {
		return false, fmt.Errorf("sqlitetl: begin root-key append: %w", err)
	}
	defer func() { _ = tx.Rollback() }()

	var existing string
	err = tx.GetContext(ctx, &existing,
		`SELECT line FROM tl_root_keys WHERE key_hash = ?`, keyHash)
	switch {
	case err == nil:
		if existing != line {
			return false, fmt.Errorf("%w: keyhash %s", ErrRootKeyConflict, keyHash)
		}
		return false, nil
	case !errors.Is(err, sql.ErrNoRows):
		return false, fmt.Errorf("sqlitetl: read root key %s: %w", keyHash, err)
	}

	if _, err := tx.ExecContext(ctx,
		`INSERT INTO tl_root_keys(origin, key_hash, line, first_published_at_ms)
         VALUES (?, ?, ?, ?)`,
		origin, keyHash, line, nowMs()); err != nil {
		return false, fmt.Errorf("sqlitetl: insert root key %s: %w", keyHash, err)
	}
	if err := tx.Commit(); err != nil {
		return false, fmt.Errorf("sqlitetl: commit root key %s: %w", keyHash, err)
	}
	return true, nil
}
