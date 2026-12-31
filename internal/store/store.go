// Package store persists signed statements, audit events and encrypted
// recording chunks. SQLite serves a single control server, PostgreSQL lets
// several run side by side.
package store

import (
	"bytes"
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	_ "github.com/jackc/pgx/v5/stdlib"
	_ "modernc.org/sqlite"
)

var ErrConflict = errors.New("conflicts with stored data")

type Rec struct {
	Kind, ID string
	Rev      int64
	Data     []byte // nil when deleted
}

type AuditRec struct {
	Emitter string
	Seq     int64
	Data    []byte
}

type Store struct {
	db   *sql.DB
	pg   bool
	mu   sync.Mutex
	wake chan struct{}
	stop context.CancelFunc

	// ID names this database. It is another one after a restore, which tells
	// the nodes that the server may have forgotten something they know.
	ID string
	// Restored is when the content came back from a backup, zero if never.
	Restored time.Time

	// Blobs takes new recordings instead of the database, if set.
	Blobs Blobs
}

// Blobs is a place for large data, such as a bucket.
type Blobs interface {
	// Put stores data once. A second, different one is ErrConflict. The place
	// itself refuses to delete it before keep, if it can.
	Put(ctx context.Context, id string, n int64, data []byte, keep time.Time) error
	Get(ctx context.Context, id string, n int64) ([]byte, error) // nil if there is none
	Delete(ctx context.Context, id string) error                 // all of a recording
}

const ddl = `
CREATE TABLE IF NOT EXISTS meta (one INTEGER PRIMARY KEY, rev BIGINT NOT NULL);
INSERT INTO meta (one, rev) VALUES (1, 0) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS items (kind TEXT NOT NULL, id TEXT NOT NULL, rev BIGINT NOT NULL, data BYTEA, PRIMARY KEY (kind, id));
CREATE UNIQUE INDEX IF NOT EXISTS items_rev ON items (rev);
CREATE TABLE IF NOT EXISTS claims (key TEXT PRIMARY KEY, holder TEXT NOT NULL, until BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS audit (emitter TEXT NOT NULL, seq BIGINT NOT NULL, at BIGINT NOT NULL, data BYTEA NOT NULL, PRIMARY KEY (emitter, seq));
CREATE TABLE IF NOT EXISTS ident (one INTEGER PRIMARY KEY, id TEXT NOT NULL, restored BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS recordings (id TEXT PRIMARY KEY, n BIGINT NOT NULL, at BIGINT NOT NULL, gone BIGINT NOT NULL);
CREATE TABLE IF NOT EXISTS chunks (id TEXT NOT NULL, n BIGINT NOT NULL, data BYTEA NOT NULL, PRIMARY KEY (id, n));
`

// Open accepts a postgres:// URL or a SQLite file path.
func Open(ctx context.Context, dsn string) (*Store, error) {
	s := &Store{wake: make(chan struct{})}
	var err error
	schema := ddl
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		s.pg = true
		if s.db, err = sql.Open("pgx", dsn); err != nil {
			return nil, err
		}
		s.db.SetMaxOpenConns(20)
		s.db.SetConnMaxIdleTime(time.Minute)
		// Two servers may start at once on an empty database.
		schema = "BEGIN; SELECT pg_advisory_xact_lock(7203114);" + ddl + "COMMIT;"
	} else {
		s.db, err = sql.Open("sqlite", "file:"+dsn+"?_txlock=immediate&_pragma=busy_timeout(10000)&_pragma=journal_mode(WAL)&_pragma=synchronous(FULL)")
		if err != nil {
			return nil, err
		}
		s.db.SetMaxOpenConns(4)
		schema = strings.ReplaceAll(ddl, "BYTEA", "BLOB")
	}
	if _, err := s.db.ExecContext(ctx, schema); err != nil {
		s.db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	if err := s.identify(ctx); err != nil {
		s.db.Close()
		return nil, fmt.Errorf("open database: %w", err)
	}
	ctx, s.stop = context.WithCancel(context.Background())
	if s.pg {
		go s.listen(ctx, dsn)
	}
	return s, nil
}

func (s *Store) identify(ctx context.Context) error {
	if _, err := s.db.ExecContext(ctx, s.q("INSERT INTO ident (one, id, restored) VALUES (1, $1, 0) ON CONFLICT DO NOTHING"), rand.Text()); err != nil {
		return err
	}
	var at int64
	if err := s.db.QueryRowContext(ctx, "SELECT id, restored FROM ident WHERE one = 1").Scan(&s.ID, &at); err != nil {
		return err
	}
	if s.Restored = (time.Time{}); at > 0 {
		s.Restored = time.UnixMilli(at)
	}
	// Versions before 0.1.2 had no list of recordings.
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO recordings (id, n, at, gone) SELECT id, MAX(n) + 1, $1, 0 FROM chunks
		WHERE NOT EXISTS (SELECT 1 FROM recordings) GROUP BY id ON CONFLICT DO NOTHING`), time.Now().UnixMilli())
	return err
}

func (s *Store) Close() error { s.stop(); return s.db.Close() }

func (s *Store) Ping(ctx context.Context) error { return s.db.PingContext(ctx) }

func (s *Store) q(q string) string {
	if s.pg {
		return q
	}
	return strings.ReplaceAll(q, "$", "?")
}

func (s *Store) notify() {
	s.mu.Lock()
	close(s.wake)
	s.wake = make(chan struct{})
	s.mu.Unlock()
}

// Changed returns a channel that is closed at the next change.
func (s *Store) Changed() <-chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.wake
}

// listen wakes local readers when another control server writes.
func (s *Store) listen(ctx context.Context, dsn string) {
	for ctx.Err() == nil {
		c, err := pgx.Connect(ctx, dsn)
		if err == nil {
			if _, err = c.Exec(ctx, "LISTEN lockdown"); err == nil {
				s.notify()
				for {
					if _, err = c.WaitForNotification(ctx); err != nil {
						break
					}
					s.notify()
				}
			}
			c.Close(context.Background())
		}
		select {
		case <-ctx.Done():
		case <-time.After(time.Second):
		}
	}
}

// Put writes an item and assigns the next revision. The counter row stays
// locked until commit, so revisions become visible strictly in order.
// With create set, an existing different item is a conflict.
func (s *Store) Put(ctx context.Context, kind, id string, data []byte, create bool) (int64, error) {
	return s.write(ctx, kind, id, func(old []byte) ([]byte, error) {
		if create && old != nil {
			return nil, ErrConflict
		}
		return data, nil
	}, true)
}

// Change replaces what is stored by what f makes of it. Nobody else can change
// it in between. When f returns nothing, it stays as it is.
func (s *Store) Change(ctx context.Context, kind, id string, f func(old []byte) []byte) (int64, error) {
	return s.write(ctx, kind, id, func(old []byte) ([]byte, error) { return f(old), nil }, false)
}

func (s *Store) write(ctx context.Context, kind, id string, f func(old []byte) ([]byte, error), empty bool) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var rev int64
	if err := tx.QueryRowContext(ctx, "UPDATE meta SET rev = rev + 1 WHERE one = 1 RETURNING rev").Scan(&rev); err != nil {
		return 0, err
	}
	// The statement above lets only one writer in at a time.
	var old []byte
	var was int64
	err = tx.QueryRowContext(ctx, s.q("SELECT data, rev FROM items WHERE kind = $1 AND id = $2"), kind, id).Scan(&old, &was)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return 0, err
	}
	data, err := f(old)
	if err != nil {
		return 0, err
	}
	if data == nil && !empty {
		return was, nil
	}
	if _, err := tx.ExecContext(ctx, s.q(`INSERT INTO items (kind, id, rev, data) VALUES ($1, $2, $3, $4)
		ON CONFLICT (kind, id) DO UPDATE SET rev = excluded.rev, data = excluded.data`), kind, id, rev, data); err != nil {
		return 0, err
	}
	if s.pg {
		if _, err := tx.ExecContext(ctx, "NOTIFY lockdown"); err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	s.notify()
	return rev, nil
}

// It returns fewer than there are when they are large, and more tells that.
func (s *Store) Since(ctx context.Context, rev int64, limit int) (out []Rec, more bool, err error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT kind, id, rev, data FROM items WHERE rev > $1 ORDER BY rev LIMIT $2"), rev, limit)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()
	for size := 0; rows.Next(); {
		var r Rec
		if err := rows.Scan(&r.Kind, &r.ID, &r.Rev, &r.Data); err != nil {
			return nil, false, err
		}
		if out = append(out, r); len(out) == limit {
			return out, true, nil
		}
		if size += len(r.Data); size > maxRead {
			return out, true, nil
		}
	}
	return out, false, rows.Err()
}

// maxRead is about how much one reading returns. Clients take no more than
// 64 MB at once, and nobody may be able to make an answer too large for them.
const maxRead = 8 << 20

// Claimed tells whether somebody holds a claim.
func (s *Store) Claimed(ctx context.Context, key string) (ok bool, err error) {
	err = s.db.QueryRowContext(ctx, s.q("SELECT EXISTS (SELECT 1 FROM claims WHERE key = $1 AND until >= $2)"), key, time.Now().UnixMilli()).Scan(&ok)
	return ok, err
}

// Claim takes or renews an exclusive lease. ttl 0 claims forever (one-time use).
func (s *Store) Claim(ctx context.Context, key, holder string, ttl time.Duration) (bool, error) {
	now := time.Now()
	until := int64(1<<63 - 1)
	if ttl > 0 {
		until = now.Add(ttl).UnixMilli()
	}
	q := `INSERT INTO claims (key, holder, until) VALUES ($1, $2, $3)
		ON CONFLICT (key) DO UPDATE SET holder = excluded.holder, until = excluded.until
		WHERE claims.until < $4`
	if ttl > 0 {
		q += " OR claims.holder = excluded.holder"
	}
	r, err := s.db.ExecContext(ctx, s.q(q), key, holder, until, now.UnixMilli())
	if err != nil {
		return false, err
	}
	n, err := r.RowsAffected()
	return n == 1, err
}

// AppendAudit stores events once. A different event under the same sequence
// number is refused, so history cannot be rewritten through the API.
func (s *Store) AppendAudit(ctx context.Context, recs []AuditRec) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, r := range recs {
		res, err := tx.ExecContext(ctx, s.q("INSERT INTO audit (emitter, seq, at, data) VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING"),
			r.Emitter, r.Seq, time.Now().UnixMilli(), r.Data)
		if err != nil {
			return err
		}
		if n, _ := res.RowsAffected(); n == 0 {
			var old []byte
			if err := tx.QueryRowContext(ctx, s.q("SELECT data FROM audit WHERE emitter = $1 AND seq = $2"), r.Emitter, r.Seq).Scan(&old); err != nil {
				return err
			}
			if !bytes.Equal(old, r.Data) {
				return ErrConflict
			}
		}
	}
	return tx.Commit()
}

func (s *Store) Audit(ctx context.Context, emitter string, after int64, limit int) ([]AuditRec, error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT emitter, seq, data FROM audit WHERE emitter = $1 AND seq > $2 ORDER BY seq LIMIT $3"), emitter, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AuditRec
	for size := 0; size <= maxRead && rows.Next(); {
		var r AuditRec
		if err := rows.Scan(&r.Emitter, &r.Seq, &r.Data); err != nil {
			return nil, err
		}
		out = append(out, r)
		size += len(r.Data)
	}
	return out, rows.Err()
}

func (s *Store) AuditHeads(ctx context.Context) (map[string]int64, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT emitter, MAX(seq) FROM audit GROUP BY emitter")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]int64{}
	for rows.Next() {
		var e string
		var n int64
		if err := rows.Scan(&e, &n); err != nil {
			return nil, err
		}
		out[e] = n
	}
	return out, rows.Err()
}

// AuditHead returns the newest stored sequence number of one node.
func (s *Store) AuditHead(ctx context.Context, emitter string) (n int64, err error) {
	return n, s.db.QueryRowContext(ctx, s.q("SELECT COALESCE(MAX(seq), 0) FROM audit WHERE emitter = $1"), emitter).Scan(&n)
}

// Recording is a line in the list of recordings.
type Recording struct {
	ID     string    `json:"id"`
	Chunks int64     `json:"chunks"`
	Stored time.Time `json:"stored"` // when the newest chunk came in
	Gone   time.Time `json:"gone"`   // when it was deleted, zero if it wasn't
}

// PutChunk stores a part of a recording. What was deleted stays deleted.
func (s *Store) PutChunk(ctx context.Context, id string, n int64, data []byte, keep time.Time) error {
	if r, err := s.Recording(ctx, id); err != nil || r != nil && !r.Gone.IsZero() {
		return err
	}
	if s.Blobs != nil {
		if err := s.Blobs.Put(ctx, id, n, data, keep); err != nil {
			return err
		}
	} else {
		res, err := s.db.ExecContext(ctx, s.q("INSERT INTO chunks (id, n, data) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING"), id, n, data)
		if err != nil {
			return err
		}
		if c, _ := res.RowsAffected(); c == 0 {
			old, err := s.Chunk(ctx, id, n)
			if err != nil {
				return err
			}
			if !bytes.Equal(old, data) {
				return ErrConflict
			}
		}
	}
	_, err := s.db.ExecContext(ctx, s.q(`INSERT INTO recordings (id, n, at, gone) VALUES ($1, $2, $3, 0)
		ON CONFLICT (id) DO UPDATE SET n = excluded.n, at = excluded.at WHERE recordings.n < excluded.n`), id, n+1, time.Now().UnixMilli())
	return err
}

// Chunk returns nil when there is no such part.
func (s *Store) Chunk(ctx context.Context, id string, n int64) ([]byte, error) {
	var b []byte
	err := s.db.QueryRowContext(ctx, s.q("SELECT data FROM chunks WHERE id = $1 AND n = $2"), id, n).Scan(&b)
	if errors.Is(err, sql.ErrNoRows) {
		if s.Blobs != nil {
			return s.Blobs.Get(ctx, id, n)
		}
		return nil, nil
	}
	return b, err
}

// Recording returns nil when nothing was ever stored under this id.
func (s *Store) Recording(ctx context.Context, id string) (*Recording, error) {
	r, err := scanRecording(s.db.QueryRowContext(ctx, s.q("SELECT id, n, at, gone FROM recordings WHERE id = $1"), id).Scan)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	return r, err
}

func scanRecording(scan func(...any) error) (*Recording, error) {
	r := &Recording{}
	var at, gone int64
	if err := scan(&r.ID, &r.Chunks, &at, &gone); err != nil {
		return nil, err
	}
	r.Stored = time.UnixMilli(at)
	if gone > 0 {
		r.Gone = time.UnixMilli(gone)
	}
	return r, nil
}

// Recordings lists them by id, starting after one.
func (s *Store) Recordings(ctx context.Context, after string, limit int) ([]*Recording, error) {
	rows, err := s.db.QueryContext(ctx, s.q("SELECT id, n, at, gone FROM recordings WHERE id > $1 ORDER BY id LIMIT $2"), after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Recording{}
	for rows.Next() {
		r, err := scanRecording(rows.Scan)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteRecording removes the content for good and keeps the line in the list.
func (s *Store) DeleteRecording(ctx context.Context, id string) error {
	if s.Blobs != nil {
		if err := s.Blobs.Delete(ctx, id); err != nil {
			return err
		}
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.q("DELETE FROM chunks WHERE id = $1"), id); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.q("UPDATE recordings SET gone = $1 WHERE id = $2 AND gone = 0"), time.Now().UnixMilli(), id); err != nil {
		return err
	}
	return tx.Commit()
}
