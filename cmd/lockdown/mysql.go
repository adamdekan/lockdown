package main

import (
	"context"
	"database/sql"
	"encoding/hex"
	"fmt"
	"net"
	"regexp"
	"time"
	"unicode/utf8"

	"github.com/adamdekan/lockdown/internal/node"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/go-sql-driver/mysql"
)

// Statements that can answer with rows. The others report how many they changed.
var myRows = regexp.MustCompile(`(?is)^(\s|\(|/\*.*?\*/|--[^\n]*\n|#[^\n]*\n)*(SELECT|SHOW|WITH|DESC|DESCRIBE|EXPLAIN|TABLE|VALUES|CALL|ANALYZE|CHECK|CHECKSUM|EXECUTE)\b|\bRETURNING\b`)

func myQuery(ctx context.Context, l *node.Local, r *policy.Resource, profile, q string, maxRows int, out *dbResult) error {
	c := mysql.NewConfig()
	c.User, c.Net, c.Addr, c.DBName, c.Timeout = profile, "tcp", "lockdown", r.Database, 20*time.Second
	c.DialFunc = func(ctx context.Context, _, _ string) (net.Conn, error) {
		return l.Dial(ctx, fmt.Sprintf("%s:%d", r.Name, r.Port))
	}
	cn, err := mysql.NewConnector(c)
	if err != nil {
		return err
	}
	db := sql.OpenDB(cn)
	defer db.Close()
	db.SetMaxOpenConns(1)
	if !myRows.MatchString(q) {
		x, err := db.ExecContext(ctx, q)
		if err != nil {
			return err
		}
		n, _ := x.RowsAffected()
		out.Result = fmt.Sprintf("OK, %d rows changed", n)
		return nil
	}
	rows, err := db.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rows.Close()
	if out.Columns, err = rows.Columns(); err != nil {
		return err
	}
	for rows.Next() {
		if len(out.Rows) == maxRows {
			out.Truncated = true
			break
		}
		v := make([]any, len(out.Columns))
		p := make([]any, len(v))
		for i := range v {
			p[i] = &v[i]
		}
		if err := rows.Scan(p...); err != nil {
			return err
		}
		for i := range v {
			if b, ok := v[i].([]byte); ok {
				if v[i] = string(b); !utf8.Valid(b) {
					v[i] = "0x" + hex.EncodeToString(b)
				}
			}
		}
		out.Rows = append(out.Rows, v)
	}
	if err := rows.Err(); err != nil {
		return err
	}
	out.Result = fmt.Sprintf("%d rows", len(out.Rows))
	return nil
}
