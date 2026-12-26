package netx

import (
	"bytes"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
)

func TestBudget(t *testing.T) {
	b := &Budget{Total: 100, Share: 40}
	read := func(who string, n int) (func(), error) {
		_, done, err := b.Read(who, bytes.NewReader(make([]byte, n)))
		return done, err
	}
	a, err := read("a", 40)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read("a", 1); !errors.Is(err, ErrShare) {
		t.Fatal(err)
	}
	c, err := read("c", 40)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := read("d", 21); !errors.Is(err, ErrFull) {
		t.Fatal(err)
	}
	a()
	a() // twice does no harm
	c()
	if _, err := read("a", 0); err != nil {
		t.Fatal(err)
	}
	if b.used != 0 || len(b.by) != 0 {
		t.Fatal(b.used, b.by)
	}
}

func TestNetwork(t *testing.T) {
	for in, want := range map[string]string{"192.0.2.7:99": "192.0.2.7", "[::ffff:192.0.2.7]:9": "192.0.2.7", "[2001:db8:1:2:3::4]:9": "2001:db8:1:2::/64", "@": ""} {
		if got := Network(in); got != want {
			t.Error(in, got)
		}
	}
}

// Every HTTP server in this program must close connections that nobody uses.
func TestServersCloseIdleConnections(t *testing.T) {
	root, n := "../..", 0
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && (d.Name() == "node_modules" || strings.HasPrefix(d.Name(), ".") && p != root) {
			return filepath.SkipDir
		}
		if !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return nil
		}
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		ast.Inspect(f, func(x ast.Node) bool {
			l, ok := x.(*ast.CompositeLit)
			if !ok {
				return true
			}
			if s, ok := l.Type.(*ast.SelectorExpr); !ok || s.Sel.Name != "Server" || s.X.(*ast.Ident).Name != "http" {
				return true
			}
			n++
			set := map[string]bool{}
			for _, e := range l.Elts {
				if kv, ok := e.(*ast.KeyValueExpr); ok {
					set[kv.Key.(*ast.Ident).Name] = true
				}
			}
			if !set["IdleTimeout"] || !set["ReadHeaderTimeout"] {
				t.Errorf("%s: an http.Server without IdleTimeout or ReadHeaderTimeout", p)
			}
			return true
		})
		return nil
	})
	if err != nil || n < 3 {
		t.Fatal(n, err)
	}
}
