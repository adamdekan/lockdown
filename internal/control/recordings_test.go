package control

import (
	"database/sql"
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/audit"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/store"
	"github.com/adamdekan/lockdown/internal/trust"
)

// A captured gateway holds a valid key and can sign whatever it likes. It still
// can't have a recording deleted before its time.
func TestRecordingsAreKept(t *testing.T) {
	x := newLab(t)
	ctx := t.Context()
	gw, gk := x.node("gateway", "gw")
	_, ok := x.node("gateway", "other")
	sess := gw.ID + "-" + trust.NewID()
	if c := x.call(gk, "PUT", "/v1/rec/"+sess+"/0", []byte("part")); c != 200 {
		t.Fatal(c)
	}
	sign := func(k *trust.Key, typ, session, resource string, at time.Time) *trust.Envelope {
		e, _ := trust.Sign(x.s.Net, audit.Kind, audit.Event{Emitter: trust.NodeID(k.Public()), Seq: 1, Time: at, Type: typ, Session: session, Resource: resource}, k)
		return e
	}
	ask := func(k *trust.Key, proof, record *trust.Envelope) int {
		b, _ := json.Marshal(Expiry{proof, record})
		return x.call(k, "DELETE", "/v1/rec/"+sess, b)
	}
	old := time.Now().Add(-1000 * time.Hour)
	rec := sign(gk, "recording.expire", sess, "db", time.Now())
	end := sign(gk, "session.end", sess, "db", old)
	logged, _ := json.Marshal(end)
	if err := x.st.AppendAudit(ctx, []store.AuditRec{{Emitter: gw.ID, Seq: 1, Data: logged}}); err != nil {
		t.Fatal(err)
	}
	refused := func(what string, code int) {
		t.Helper()
		if r, _ := x.st.Recording(ctx, sess); code != http.StatusForbidden || !r.Gone.IsZero() {
			t.Error(what, code)
		}
	}
	refused("without a time in the policy", ask(gk, end, rec))
	epoch := int64(1)
	keep := func(r *policy.Recordings) {
		epoch++
		x.put(trust.KPolicy, &policy.Doc{Epoch: epoch, Cedar: `permit(principal, action, resource);`, Recordings: r}, x.admin)
	}
	keep(&policy.Recordings{Keep: policy.Days(time.Hour)})
	refused("with a forged end long ago", ask(gk, end, rec))
	// Time passes.
	db, err := sql.Open("sqlite", x.path)
	if err == nil {
		_, err = db.Exec("UPDATE recordings SET at = ?", old.UnixMilli())
	}
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	refused("without a record", ask(gk, end, nil))
	refused("with the record of another session", ask(gk, end, sign(gk, "recording.expire", gw.ID+"-x", "db", time.Now())))
	refused("without a proof", ask(gk, nil, rec))
	refused("with a session that still runs", ask(gk, sign(gk, "session.start", sess, "db", old), rec))
	refused("with an end that is too recent", ask(gk, sign(gk, "session.end", sess, "db", time.Now().Add(-time.Minute)), rec))
	refused("by another gateway", ask(ok, end, sign(ok, "recording.expire", sess, "db", time.Now())))
	keep(&policy.Recordings{Keep: policy.Days(time.Hour), Hold: []string{sess}})
	refused("on hold", ask(gk, end, rec))
	keep(&policy.Recordings{Keep: policy.Days(time.Hour), ByResource: map[string]policy.Days{"db": policy.Days(5000 * time.Hour)}})
	refused("before the time of its resource", ask(gk, end, rec))

	refused("with a proof that tells another story than the log", ask(gk, sign(gk, "session.end", sess, "test", old), rec))

	keep(&policy.Recordings{Keep: policy.Days(time.Hour)})
	if c := ask(gk, end, rec); c != 200 {
		t.Fatal("not deleted after its time", c)
	}
	if b, err := x.st.Chunk(ctx, sess, 0); b != nil || err != nil {
		t.Fatal("still there", err)
	}
	if c := x.call(gk, "PUT", "/v1/rec/"+sess+"/0", []byte("part")); c != 200 {
		t.Fatal(c)
	}
	if b, _ := x.st.Chunk(ctx, sess, 0); b != nil {
		t.Fatal("it came back")
	}
}
