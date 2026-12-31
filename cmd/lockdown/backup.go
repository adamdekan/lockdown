package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"filippo.io/age"
	"github.com/adamdekan/lockdown/internal/backup"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

func cmdBackup(ctx context.Context, args []string) error {
	f := newFlags("backup")
	dir := f.String("dir", "server", "directory of a control server")
	db := f.String("db", "", "PostgreSQL URL or SQLite file (default DIR/lockdown.db)")
	dbFile := f.String("db-file", "", "file that holds the PostgreSQL URL")
	out := f.String("out", "", "file or directory for the backup (default: a name with the time, here)")
	to := f.String("to", "", "comma separated public keys that can open it (default: the auditors in the policy)")
	if err := f.parse(args); err != nil {
		return err
	}
	st, err := openStore(ctx, *dir, *db, *dbFile)
	if err != nil {
		return err
	}
	defer st.Close()
	var rs []string
	if *to != "" {
		rs = strings.Split(*to, ",")
	} else if rs, err = auditors(ctx, *dir, st); err != nil {
		return err
	}
	p := *out
	if i, err := os.Stat(p); p == "" || err == nil && i.IsDir() {
		p = filepath.Join(p, "lockdown-"+time.Now().UTC().Format("20060102T150405Z")+".backup")
	}
	if _, err := os.Stat(p); err == nil {
		return fmt.Errorf("%s already exists", p)
	}
	w, err := os.CreateTemp(filepath.Dir(p), ".lockdown-backup-*") // readable by the owner only
	if err != nil {
		return err
	}
	defer os.Remove(w.Name())
	err = backup.Write(ctx, st, *dir, rs, w)
	if err == nil {
		err = w.Sync()
	}
	if err := errors.Join(err, w.Close()); err != nil {
		return err
	}
	if err := os.Rename(w.Name(), p); err != nil {
		return err
	}
	i, err := os.Stat(p)
	if err != nil {
		return err
	}
	fmt.Printf("%s written, %d KB, %d keys can open it.\nCheck it now and then: lockdown restore --check --from %s --identity auditor.key\n", p, i.Size()>>10, len(rs), p)
	return nil
}

// auditors returns who may read recordings and therefore a backup too.
func auditors(ctx context.Context, dir string, st *store.Store) ([]string, error) {
	b, err := os.ReadFile(filepath.Join(dir, "genesis.json"))
	if err != nil {
		return nil, err
	}
	g := &trust.Envelope{}
	if err := json.Unmarshal(b, g); err != nil {
		return nil, err
	}
	l := trust.NewLedger(trust.NetID(g))
	for rev := int64(0); ; {
		recs, _, err := st.Since(ctx, rev, 500)
		if err != nil {
			return nil, err
		}
		if len(recs) == 0 {
			break
		}
		for _, r := range recs {
			rev = r.Rev
			e := &trust.Envelope{}
			if r.Data != nil && json.Unmarshal(r.Data, e) == nil {
				l.Put(&trust.Item{Kind: r.Kind, ID: r.ID, Rev: r.Rev, Env: e})
			}
		}
	}
	p := l.State().Policy
	if p == nil || len(p.Auditors) == 0 {
		return nil, errors.New("the policy names no auditor, so say with --to who can open the backup (lockdown keygen makes a key)")
	}
	var out []string
	for _, a := range p.Auditors {
		out = append(out, a.Recipient)
	}
	return out, nil
}

func cmdRestore(ctx context.Context, args []string) error {
	f := newFlags("restore")
	from := f.String("from", "", "backup file")
	idf := f.String("identity", "auditor.key", "key file that can open it")
	pass := f.String("passphrase-file", "", "file with the passphrase of the key")
	dir := f.String("dir", "server", "directory of the new control server")
	db := f.String("db", "", "empty PostgreSQL database (URL) or SQLite file (default DIR/lockdown.db)")
	dbFile := f.String("db-file", "", "file that holds the PostgreSQL URL")
	check := f.Bool("check", false, "only read and verify the backup")
	files := f.Bool("files-only", false, "only write the directory, for a further server on the same database")
	force := f.Bool("force", false, "restore although the backup does not verify")
	if err := f.parse(args); err != nil {
		return err
	}
	if *from == "" {
		return errors.New("--from is required")
	}
	pw, err := passphrase(*pass, "Passphrase of "+*idf, false)
	if err != nil {
		return err
	}
	b, err := trust.UnlockFile(*idf, pw)
	if err != nil {
		return err
	}
	id, err := age.ParseHybridIdentity(string(b))
	if err != nil {
		return err
	}
	read := func() (*backup.Reader, func() error, error) {
		r, err := os.Open(*from)
		if err != nil {
			return nil, nil, err
		}
		x, err := backup.NewReader(r, id)
		if err != nil {
			r.Close()
			return nil, nil, err
		}
		return x, r.Close, nil
	}
	// All of it is verified before anything is written.
	x, done, err := read()
	if err != nil {
		return err
	}
	if !*files {
		if err := x.Check(); err != nil {
			return errors.Join(err, done())
		}
		fmt.Println(x.Report.String())
	}
	done()
	if len(x.Problems) > 0 && !*force {
		return errors.New("this backup does not verify, nothing was written (--force restores it anyway)")
	}
	if *check {
		return nil
	}
	if err := x.WriteFiles(*dir); err != nil {
		return err
	}
	if *files {
		fmt.Printf("%s is ready. Start it on the restored database: lockdown control --dir %s\n", *dir, *dir)
		return nil
	}
	st, err := openStore(ctx, *dir, *db, *dbFile)
	if err != nil {
		return err
	}
	defer st.Close()
	if x, done, err = read(); err != nil {
		return err
	}
	defer done()
	if err := st.Fill(ctx, x.Next); err != nil {
		return err
	}
	fmt.Printf(`Restored. Next:
  1. Start it: lockdown control --dir %s
  2. Gateways and devices connect on their own and send back what they have that is newer than the backup.
  3. Then check: lockdown audit verify
One-time approvals from before the restore count as used.
`, *dir)
	return nil
}
