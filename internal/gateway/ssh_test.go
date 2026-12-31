package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/adamdekan/lockdown/internal/control"
	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"golang.org/x/crypto/ssh"
)

// sshBox is a target that runs nothing and tells what it got.
func sshBox(t *testing.T, cedar string, perCall bool, prepare ...func(*fix)) (*fix, *ssh.Client, chan string) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	hs, _ := ssh.NewSignerFromKey(k)
	pb, _ := ssh.MarshalPrivateKey(k, "")
	got := make(chan string, 1)
	up, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { up.Close() })
	go func() {
		c, err := up.Accept()
		if err != nil {
			return
		}
		cfg := &ssh.ServerConfig{PublicKeyCallback: func(ssh.ConnMetadata, ssh.PublicKey) (*ssh.Permissions, error) { return nil, nil }}
		cfg.AddHostKey(hs)
		_, ch, rq, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			return
		}
		go ssh.DiscardRequests(rq)
		s, r, _ := (<-ch).Accept()
		x := <-r
		x.Reply(true, nil)
		b, _ := io.ReadAll(s)
		got <- string(x.Payload[4:]) + "<" + string(b)
		exitWith(s, 0)
	}()
	res := &policy.Resource{Name: "box", Type: "ssh", Gateway: "tag:gw", Upstream: up.Addr().String(), Port: 22, Logins: []string{"root"}, Secret: "k", HostKey: string(ssh.MarshalAuthorizedKey(hs.PublicKey())),
		Limits: policy.Limits{MaxSession: policy.Duration(time.Hour)}, Approval: policy.Approval{PerRequest: perCall, By: []string{"alice@x.test"}, Count: 1, MaxWindow: policy.Duration(time.Hour)}}
	f := fixture(t, &policy.Doc{Cedar: cedar, Resources: []*policy.Resource{res}, Secrets: []*policy.Secret{{Name: "k", Kind: "ssh-key", Gateway: "tag:gw", Resource: "box"}}}, map[string]string{"private_key": string(pem.EncodeToMemory(pb))})
	f.g.HostKey = hs
	who := f.alice
	for _, p := range prepare {
		p(f)
		who = f.agent
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	served := make(chan bool)
	t.Cleanup(func() { ln.Close(); <-served })
	go func() {
		defer close(served)
		if c, err := ln.Accept(); err == nil {
			f.g.serveSSH(context.Background(), c, who, "box")
		}
	}()
	c, err := ssh.Dial("tcp", ln.Addr().String(), &ssh.ClientConfig{User: "root", HostKeyCallback: ssh.InsecureIgnoreHostKey()})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	return f, c, got
}

func TestSSHInput(t *testing.T) {
	_, c, got := sshBox(t, `permit(principal, action, resource) when { context.command == "tee x" };`, false)
	s, _ := c.NewSession()
	s.Stdin = strings.NewReader("hello")
	if out, err := s.CombinedOutput("tee x"); err != nil || <-got != "tee x<hello" {
		t.Errorf("%s %v", out, err)
	}
}

// An approver reads the command. What else comes in was not part of that.
func TestSSHInputWithoutApproval(t *testing.T) {
	_, c, got := sshBox(t, `permit(principal, action, resource) when { context.approved };`, true, func(f *fix) {
		a := &Access{Node: f.agent}
		a.command("root", "tee x")
		r := &trust.Request{ID: trust.NewID(), Node: f.agent.ID, Resource: "box", Action: "ssh:exec", Op: a.Op, Via: f.g.Self.ID, Created: time.Now(), Window: time.Minute}
		f.put(trust.KRequest, r, f.g.Key)
		f.put(trust.KApproval, &trust.Approval{ID: trust.NewID(), Request: r.ID, RequestHash: f.g.Ledger.State().ReqHash[r.ID], Node: f.alice.ID, Approve: true, Created: time.Now(), NotAfter: time.Now().Add(time.Minute)}, f.appr)
		if g := f.g.Ledger.State().Granted(f.agent, "box", "ssh:exec", a.Op, time.Now()); g == nil {
			st := f.g.Ledger.State()
			t.Fatal("not approved", st.Requests[r.ID], st.ReqHash[r.ID], st.Approvals[r.ID], st.ApproverOK(r, f.alice))
		}
		h := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, `{"ok":true}`) }))
		t.Cleanup(h.Close)
		var err error
		if f.g.Ctl, err = control.NewClient(f.g.Ledger.Net, f.g.Key, []string{h.URL + "#" + netx.Pin(h.Certificate())}); err != nil {
			t.Fatal(err)
		}
		if ok, err := f.g.Ctl.Claim(t.Context(), "x", 0); err != nil || !ok {
			t.Fatal(ok, err)
		}
	})
	s, _ := c.NewSession()
	s.Stdin = strings.NewReader("evil")
	out, err := s.CombinedOutput("tee x")
	if err != nil {
		t.Fatalf("%s %v", out, err)
	}
	if x := <-got; x != "tee x<" {
		t.Error("the target got", x)
	}
}

// Nobody can make a gateway keep any number of sessions that never say what
// they want.
func TestSSHSessionsAreBounded(t *testing.T) {
	f, c, _ := sshBox(t, `forbid(principal, action, resource);`, false)
	n := 0
	for range maxShells + 20 {
		ch, rq, err := c.OpenChannel("session", nil)
		if err != nil {
			continue
		}
		go ssh.DiscardRequests(rq)
		defer ch.Close()
		n++
	}
	if n != maxShells {
		t.Error("open:", n)
	}
	c.Close()
	for range 100 {
		f.g.shells.mu.Lock()
		n = len(f.g.shells.n)
		f.g.shells.mu.Unlock()
		if n == 0 {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Error("still counted after the end")
}
