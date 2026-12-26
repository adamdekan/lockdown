package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"time"
)

// Row is one row of the database on its way into or out of a backup.
type Row struct {
	Table string `json:"t"`
	Kind  string `json:"k,omitempty"` // items
	ID    string `json:"i,omitempty"` // items, claims (key), audit (emitter), chunks
	N     int64  `json:"n,omitempty"` // items (rev), claims (until), audit (seq), chunks
	At    int64  `json:"a,omitempty"` // audit, recordings
	Who   string `json:"w,omitempty"` // claims (holder), recordings (gone)
	Data  []byte `json:"d,omitempty"` // nil when an item was deleted
}

// ErrNotEmpty protects a database in use from being overwritten.
var ErrNotEmpty = errors.New("the database is not empty")

// Statements come first, because the rest is checked against them. The log is
// in the order of its chains.
var tables = []struct {
	name, read, write string
	args              func(Row) []any
}{
	{"meta", "SELECT '', '', rev, 0, '', NULL FROM meta",
		"UPDATE meta SET rev = $1 WHERE one = 1",
		func(r Row) []any { return []any{r.N + skip} }},
	{"items", "SELECT kind, id, rev, 0, '', data FROM items ORDER BY rev",
		"INSERT INTO items (kind, id, rev, data) VALUES ($1, $2, $3, $4)",
		func(r Row) []any { return []any{r.Kind, r.ID, r.N, r.Data} }},
	{"claims", "SELECT '', key, until, 0, holder, NULL FROM claims",
		"INSERT INTO claims (key, holder, until) VALUES ($1, $2, $3)",
		func(r Row) []any { return []any{r.ID, r.Who, r.N} }},
	{"audit", "SELECT '', emitter, seq, at, '', data FROM audit ORDER BY emitter, seq",
		"INSERT INTO audit (emitter, seq, at, data) VALUES ($1, $2, $3, $4)",
		func(r Row) []any { return []any{r.ID, r.N, r.At, r.Data} }},
	{"recordings", "SELECT '', id, n, at, CAST(gone AS TEXT), NULL FROM recordings",
		"INSERT INTO recordings (id, n, at, gone) VALUES ($1, $2, $3, $4)",
		func(r Row) []any { gone, _ := strconv.ParseInt(r.Who, 10, 64); return []any{r.ID, r.N, r.At, gone} }},
	{"chunks", "SELECT '', id, n, 0, '', data FROM chunks ORDER BY id, n",
		"INSERT INTO chunks (id, n, data) VALUES ($1, $2, $3)",
		func(r Row) []any { return []any{r.ID, r.N, r.Data} }},
}

// Dump reads everything as it was at one moment while the servers go on.
func (s *Store) Dump(ctx context.Context, f func(Row) error) error {
	o := &sql.TxOptions{ReadOnly: true}
	if s.pg {
		o.Isolation = sql.LevelRepeatableRead
	}
	tx, err := s.db.BeginTx(ctx, o)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, t := range tables {
		rows, err := tx.QueryContext(ctx, t.read)
		if err != nil {
			return err
		}
		for rows.Next() {
			r := Row{Table: t.name}
			if err = rows.Scan(&r.Kind, &r.ID, &r.N, &r.At, &r.Who, &r.Data); err == nil {
				err = f(r)
			}
			if err != nil {
				rows.Close()
				return err
			}
		}
		if err := rows.Err(); err != nil {
			return err
		}
	}
	return nil
}

// skip is far more than a network writes between a backup and its loss. Nodes
// that ask for what came after the last revision they saw miss nothing.
const skip = 1 << 32

// Fill writes the rows that next returns into an empty database, all or
// nothing. next ends with a zero Row.
func (s *Store) Fill(ctx context.Context, next func() (Row, error)) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, "UPDATE meta SET rev = rev WHERE one = 1"); err != nil { // one restore at a time
		return err
	}
	var used bool
	if err := tx.QueryRowContext(ctx, "SELECT EXISTS (SELECT 1 FROM items) OR EXISTS (SELECT 1 FROM audit) OR EXISTS (SELECT 1 FROM chunks)").Scan(&used); err != nil {
		return err
	}
	if used {
		return ErrNotEmpty
	}
	put := map[string]func(Row) error{}
	for _, t := range tables {
		p, err := tx.PrepareContext(ctx, s.q(t.write))
		if err != nil {
			return err
		}
		defer p.Close()
		put[t.name] = func(r Row) error { _, err := p.ExecContext(ctx, t.args(r)...); return err }
	}
	for {
		r, err := next()
		if err != nil {
			return err
		}
		if r.Table == "" {
			break
		}
		if put[r.Table] == nil {
			return fmt.Errorf("the backup has an unknown part %q, a newer version of Lockdown is needed", r.Table)
		}
		if err := put[r.Table](r); err != nil {
			return err
		}
	}
	if _, err := tx.ExecContext(ctx, s.q("UPDATE ident SET id = $1, restored = $2 WHERE one = 1"), rand.Text(), time.Now().UnixMilli()); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	return s.identify(ctx)
}
