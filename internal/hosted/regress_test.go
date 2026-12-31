package hosted

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"
)

func (w *world) refresh(id, rt string) (int, map[string]any) {
	return w.token(url.Values{"grant_type": {"refresh_token"}, "client_id": {id}, "refresh_token": {rt}})
}

// Not only the refresh token before the current one shows that somebody has a copy.
func TestAnyOldRefreshTokenEndsTheSignIn(t *testing.T) {
	w := newWorld(t)
	id := w.register(app)
	_, tok := w.redeem(id, w.code(id, w.h.URL+"/bot"))
	first, rt := tok["refresh_token"].(string), tok["refresh_token"].(string)
	for range 3 {
		_, tok = w.refresh(id, rt)
		rt = tok["refresh_token"].(string)
	}
	if c, _ := w.refresh(id, first); c != 400 {
		t.Fatal("an old token works", c)
	}
	if c, _ := w.refresh(id, rt); c != 400 {
		t.Error("the sign-in goes on")
	}
}

func TestAgentTakenOut(t *testing.T) {
	w := newWorld(t)
	id := w.register(app)
	_, tok := w.redeem(id, w.code(id, w.h.URL+"/bot"))
	delete(w.s.agents, "bot")
	if c, m := w.refresh(id, tok["refresh_token"].(string)); c != 400 || m["error"] != "invalid_grant" {
		t.Error(c, m)
	}
}

// The way back works once, and a stranger without a login leaves nothing in the
// agent's log.
func TestCallbackOnce(t *testing.T) {
	w := newWorld(t)
	x := &ask{ID: "i1", Agent: "bot", Until: time.Now().Add(time.Minute).Unix()}
	if !w.s.first(x) || w.s.first(x) {
		t.Error("the same request twice")
	}
	id := w.register(app)
	_, p, _ := w.open(ask0(id, w.h.URL+"/bot"))
	w.idp.mut = func(c map[string]any) { c["aud"] = "wiki" }
	if q := w.agree(p); q.Get("error") != "access_denied" || len(w.told) != 0 {
		t.Error(q, w.told)
	}
	_, p, _ = w.open(ask0(id, w.h.URL+"/bot"))
	w.idp.mut = func(c map[string]any) { c["email_verified"] = "false" }
	if q := w.agree(p); q.Get("error") != "access_denied" {
		t.Error("an unchecked address, written as text", q)
	}
}

// A node that restarts doesn't sign anybody out.
func TestAwayKeepsSignIns(t *testing.T) {
	w := newWorld(t)
	id := w.register(app)
	_, tok := w.redeem(id, w.code(id, w.h.URL+"/bot"))
	a := w.s.agents["bot"]
	who := a.Who
	a.Who = func(context.Context) (string, string, error) { return "", "", fmt.Errorf("%w: no answer", ErrAway) }
	if c, m := w.refresh(id, tok["refresh_token"].(string)); c != 503 {
		t.Error(c, m)
	}
	a.Who = who
	if c, m := w.refresh(id, tok["refresh_token"].(string)); c != 200 {
		t.Error("the sign-in is gone", c, m)
	}
}
