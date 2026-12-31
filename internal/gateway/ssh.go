package gateway

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/adamdekan/lockdown/internal/netx"
	"github.com/adamdekan/lockdown/internal/policy"
	"github.com/adamdekan/lockdown/internal/trust"
	"golang.org/x/crypto/ssh"
)

// sshSigner turns a stored credential into an authentication method. With an
// SSH CA each connection gets its own key and a certificate valid for minutes.
func sshAuth(kind string, f map[string]string, login, keyID string) (ssh.AuthMethod, error) {
	switch kind {
	case "password":
		return ssh.Password(f["password"]), nil
	case "ssh-key":
		s, err := ssh.ParsePrivateKey([]byte(f["private_key"]))
		return ssh.PublicKeys(s), err
	case "ssh-ca":
		ca, err := ssh.ParsePrivateKey([]byte(f["private_key"]))
		if err != nil {
			return nil, err
		}
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			return nil, err
		}
		s, err := ssh.NewSignerFromKey(priv)
		if err != nil {
			return nil, err
		}
		var serial [8]byte
		rand.Read(serial[:])
		c := &ssh.Certificate{Key: s.PublicKey(), Serial: binary.BigEndian.Uint64(serial[:]), CertType: ssh.UserCert, KeyId: keyID,
			ValidPrincipals: []string{login}, ValidAfter: uint64(time.Now().Add(-time.Minute).Unix()), ValidBefore: uint64(time.Now().Add(3 * time.Minute).Unix()),
			Permissions: ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}}}
		if err := c.SignCert(rand.Reader, ca); err != nil {
			return nil, err
		}
		cs, err := ssh.NewCertSigner(c, s)
		return ssh.PublicKeys(cs), err
	}
	return nil, fmt.Errorf("a %s credential cannot open SSH", kind)
}

func sshDial(ctx context.Context, res *policy.Resource, login string, auth ssh.AuthMethod) (*ssh.Client, error) {
	hk, _, _, _, err := ssh.ParseAuthorizedKey([]byte(res.HostKey))
	if err != nil {
		return nil, fmt.Errorf("host_key: %w", err)
	}
	c, err := netx.Dial(ctx, "tcp", res.Upstream)
	if err != nil {
		return nil, err
	}
	c.SetDeadline(time.Now().Add(15 * time.Second))
	algos := []string{hk.Type()}
	if hk.Type() == ssh.KeyAlgoRSA {
		algos = []string{ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256}
	}
	cc, ch, rq, err := ssh.NewClientConn(c, res.Upstream, &ssh.ClientConfig{User: login, Auth: []ssh.AuthMethod{auth},
		HostKeyCallback: ssh.FixedHostKey(hk), HostKeyAlgorithms: algos})
	if err != nil {
		c.Close()
		return nil, err
	}
	c.SetDeadline(time.Time{})
	return ssh.NewClient(cc, ch, rq), nil
}

func (g *Gateway) sshUpstream(ctx context.Context, res *policy.Resource, login, keyID string) (*ssh.Client, error) {
	decl := g.Ledger.State().Policy.Secret(res.Secret)
	fs, err := g.candidates(res.Secret)
	if err != nil {
		return nil, err
	}
	var last error
	for _, f := range fs {
		a, err := sshAuth(decl.Kind, f, login, keyID)
		if err != nil {
			return nil, err
		}
		c, err := sshDial(ctx, res, login, a)
		if err == nil {
			return c, nil
		}
		last = err
	}
	return nil, last
}

// Each session can make the gateway keep 2 MB that the target hasn't taken yet.
const (
	maxShells = 100 // of one node
	askWithin = 10 * time.Second
)

func (g *Gateway) serveSSH(ctx context.Context, c net.Conn, n *trust.Node, name string) {
	// The mesh has already authenticated the peer with its node key.
	cfg := &ssh.ServerConfig{NoClientAuth: true, ServerVersion: "SSH-2.0-lockdown"}
	cfg.AddHostKey(g.HostKey)
	c.SetDeadline(time.Now().Add(20 * time.Second))
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	c.SetDeadline(time.Time{})
	defer sc.Close()
	go ssh.DiscardRequests(reqs) // no port forwarding, no agent forwarding
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var wg sync.WaitGroup
	for nc := range chans {
		if nc.ChannelType() != "session" {
			nc.Reject(ssh.Prohibited, "only sessions are brokered")
			continue
		}
		if !g.shells.add(n.ID, maxShells) {
			nc.Reject(ssh.ResourceShortage, fmt.Sprintf("more than %d sessions at once", maxShells))
			continue
		}
		ch, rq, err := nc.Accept()
		if err != nil {
			g.shells.done(n.ID)
			continue
		}
		wg.Go(func() {
			defer g.shells.done(n.ID)
			g.sshSession(ctx, n, name, sc.User(), ch, rq)
		})
	}
	cancel()
	wg.Wait()
}

type ptyReq struct {
	Term          string
	Cols, Rows    uint32
	Width, Height uint32
	Modes         string
}

func exitWith(ch ssh.Channel, code uint32) {
	ch.SendRequest("exit-status", false, ssh.Marshal(struct{ C uint32 }{code}))
	ch.Close()
}

func (a *Access) command(login, cmd string) {
	a.Action = "ssh:exec"
	a.describe(login + "$ " + cmd)
	a.Facts.Command, a.Facts.Simple = cmd, simpleRE.MatchString(cmd)
	a.exact("ssh:exec", login, cmd)
}

func (g *Gateway) sshSession(ctx context.Context, n *trust.Node, name, login string, ch ssh.Channel, rq <-chan *ssh.Request) {
	defer ch.Close()
	var pty *ptyReq
	a := &Access{Node: n, Resource: name, Facts: policy.Facts{Login: login}}
	sub := ""
	late := time.AfterFunc(askWithin, func() { ch.Close() })
	defer late.Stop()
	for a.Action == "" {
		r, ok := <-rq
		if !ok {
			return
		}
		switch r.Type {
		case "pty-req":
			p := &ptyReq{}
			if ssh.Unmarshal(r.Payload, p) == nil && p.Cols < 1000 && p.Rows < 1000 {
				pty = p
			}
			r.Reply(pty != nil, nil)
		case "shell":
			a.Action, a.Summary = "ssh:shell", "interactive shell as "+login
			r.Reply(true, nil)
		case "exec", "subsystem":
			var v struct{ S string }
			if ssh.Unmarshal(r.Payload, &v) != nil {
				r.Reply(false, nil)
				return
			}
			if r.Type == "subsystem" {
				if v.S != "sftp" {
					r.Reply(false, nil)
					return
				}
				a.Action, sub, a.Summary = "ssh:sftp", v.S, "file transfer as "+login
			} else {
				a.command(login, v.S)
			}
			r.Reply(true, nil)
		default:
			r.Reply(false, nil) // env, x11, agent forwarding
		}
	}
	if !late.Stop() {
		return
	}
	say := func(s string) { fmt.Fprintf(ch.Stderr(), "lockdown: %s\r\n", s) }
	res := g.Ledger.State().Policy.Resource(name)
	if res == nil || !slices.Contains(res.Logins, login) {
		say("login " + login + " is not offered on " + name)
		exitWith(ch, 254)
		return
	}
	head := map[string]any{"version": 2, "width": 80, "height": 24, "timestamp": time.Now().Unix(), "title": a.Summary, "type": "ssh"}
	if pty != nil {
		head["width"], head["height"] = pty.Cols, pty.Rows
	}
	s, z, err := g.open(ctx, a, head)
	var de *DeniedError
	if errors.As(err, &de) && de.Outcome == policy.NeedsApproval && pty != nil && de.Request != "" {
		say(de.Msg)
		if g.waitApproval(ctx, a) {
			s, z, err = g.open(ctx, a, head)
		} else {
			err = errors.New("the request was refused or timed out")
		}
	}
	if err != nil {
		say(err.Error())
		exitWith(ch, 254)
		return
	}
	defer s.End("closed")
	defer context.AfterFunc(s.Ctx, func() {
		if r := s.Reason(); r != "closed" && r != "" {
			say("session ended: " + r)
		}
		ch.Close()
	})()
	up, err := g.sshUpstream(s.Ctx, z.res, login, fmt.Sprintf("%s via lockdown session %s", g.Ledger.State().Principal(n), s.ID))
	if err != nil {
		g.Log.Warn("ssh upstream", "resource", name, "err", err)
		say("the target cannot be reached or refused the gateway")
		s.End("upstream failed: " + err.Error())
		exitWith(ch, 254)
		return
	}
	defer up.Close()
	defer context.AfterFunc(s.Ctx, func() { up.Close() })()
	us, err := up.NewSession()
	if err != nil {
		say("the target refused a session")
		exitWith(ch, 254)
		return
	}
	if pty != nil {
		us.RequestPty(pty.Term, int(pty.Rows), int(pty.Cols), ssh.TerminalModes{})
	}
	in, _ := us.StdinPipe()
	out, _ := us.StdoutPipe()
	errOut, _ := us.StderrPipe()
	raw := sub != ""
	if raw {
		err = us.RequestSubsystem(sub)
	} else if a.Action == "ssh:exec" {
		s.Rec.Add("x", a.Facts.Command)
		err = us.Start(a.Facts.Command)
	} else {
		err = us.Shell()
	}
	if err != nil {
		say("the target refused the request")
		exitWith(ch, 254)
		return
	}
	go func() {
		for r := range rq {
			switch r.Type {
			case "window-change":
				var w struct{ Cols, Rows, W, H uint32 }
				if ssh.Unmarshal(r.Payload, &w) == nil {
					us.WindowChange(int(w.Rows), int(w.Cols))
					s.Rec.Add("r", fmt.Sprintf("%dx%d", w.Cols, w.Rows))
				}
			case "signal":
				var v struct{ S string }
				if ssh.Unmarshal(r.Payload, &v) == nil {
					us.Signal(ssh.Signal(v.S))
				}
			}
			if r.WantReply {
				r.Reply(false, nil)
			}
		}
	}()
	rec := func(t string) func([]byte) {
		return func(b []byte) { s.Rec.Add(t, string(b)) }
	}
	go func() {
		defer in.Close()
		if s.single && a.Action == "ssh:exec" {
			// The approver has read the command and nothing else.
			in.Close()
			if n, _ := io.Copy(io.Discard, ch); n > 0 {
				s.Note("input", "left out")
				say("the approval is for the command alone, so your input was left out")
			}
			return
		}
		tee(in, ch, rec("i"))
	}()
	var wg sync.WaitGroup
	wg.Go(func() { tee(ch, out, rec("o")) })
	wg.Go(func() { tee(ch.Stderr(), errOut, rec("o")) })
	wg.Wait()
	code := uint32(0)
	if err := us.Wait(); err != nil {
		code = 255
		var ee *ssh.ExitError
		if errors.As(err, &ee) {
			code = uint32(ee.ExitStatus())
		}
	}
	s.Note("exit", fmt.Sprint(code))
	exitWith(ch, code)
}

// tee copies and records. Data is recorded before it is delivered.
func tee(dst io.Writer, src io.Reader, rec func([]byte)) int64 {
	buf := make([]byte, 32<<10)
	var n int64
	for {
		k, err := src.Read(buf)
		if k > 0 {
			rec(buf[:k])
			n += int64(k)
			if _, werr := dst.Write(buf[:k]); werr != nil {
				return n
			}
		}
		if err != nil {
			return n
		}
	}
}

func (g *Gateway) sshTest(ctx context.Context, res *policy.Resource, f map[string]string) error {
	for _, l := range res.Logins {
		a, err := sshAuth("ssh-key", f, l, "")
		if err != nil {
			return err
		}
		c, err := sshDial(ctx, res, l, a)
		if err != nil {
			return fmt.Errorf("login %s: %w", l, err)
		}
		c.Close()
	}
	return nil
}

// sshSetKey installs the new key next to the old one, proves that it works and
// only then removes the old one.
func (g *Gateway) sshSetKey(ctx context.Context, res *policy.Resource, old, next map[string]string) error {
	np, err := sshPublic(next)
	if err != nil {
		return err
	}
	for _, l := range res.Logins {
		if err := sshRunKey(ctx, res, l, old, fmt.Sprintf("umask 077; echo '%s lockdown' >> ~/.ssh/authorized_keys", np)); err != nil {
			return fmt.Errorf("login %s: %w", l, err)
		}
	}
	if err := g.sshTest(ctx, res, next); err != nil {
		return err
	}
	return g.sshDropKey(ctx, res, next, old)
}

// sshDropKey removes a key from every login, signed in with another one.
func (g *Gateway) sshDropKey(ctx context.Context, res *policy.Resource, keep, old map[string]string) error {
	op, err := sshPublic(old)
	if err != nil {
		return err
	}
	if kp, err := sshPublic(keep); err != nil || kp == op {
		return err
	}
	for _, l := range res.Logins {
		if err := sshRunKey(ctx, res, l, keep, fmt.Sprintf("umask 077; cd ~/.ssh && { grep -vF '%s' authorized_keys > .ld.tmp; cat .ld.tmp > authorized_keys; rm -f .ld.tmp; }", op)); err != nil {
			return fmt.Errorf("login %s: %w", l, err)
		}
	}
	return nil
}

func sshPublic(f map[string]string) (string, error) {
	s, err := ssh.ParsePrivateKey([]byte(f["private_key"]))
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(s.PublicKey()))), nil
}

func sshRunKey(ctx context.Context, res *policy.Resource, login string, f map[string]string, cmd string) error {
	a, err := sshAuth("ssh-key", f, login, "")
	if err != nil {
		return err
	}
	c, err := sshDial(ctx, res, login, a)
	if err != nil {
		return err
	}
	defer c.Close()
	s, err := c.NewSession()
	if err != nil {
		return err
	}
	return s.Run(cmd)
}
