package gateway

import (
	"bufio"
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"io"
	"net"
	"testing"
	"time"
)

func testDesk(action string, allowed ...string) *desk {
	d := &desk{s: &Session{Access: &Access{Action: action}, Rec: &Recorder{start: time.Now(), stop: make(chan struct{})}, detail: map[string]string{}, g: &Gateway{}}, perms: map[string]perm{}}
	for _, a := range []string{"desktop:control", "desktop:clipboard", "desktop:files"} {
		d.perms[a] = perm{false, time.Now().Add(time.Hour)}
	}
	for _, a := range allowed {
		d.perms[a] = perm{true, time.Now().Add(time.Hour)}
	}
	return d
}

// The example of MS-NLMP 4.2.4.
func TestNTLMKey(t *testing.T) {
	if got := hex.EncodeToString(ntowf("User", "Domain", "Password")); got != "0c868a403bfd7a93a3001ef22ef02e3f" {
		t.Fatal(got)
	}
}

func TestVNCResponse(t *testing.T) {
	// An all-zero key turns the exchange into plain DES of zeros.
	if got := hex.EncodeToString(vncResponse("", make([]byte, 16))); got != "8ca64de9c1b123a78ca64de9c1b123a7" {
		t.Fatal(got)
	}
}

func infoPacket(user, pass, shell string) []byte {
	b := []byte{0x40, 0, 0, 0, 9, 4, 0, 0}
	b = binary.LittleEndian.AppendUint32(b, 0x10|0x80|0x0400)
	var text []byte
	for _, s := range []string{"", user, pass, shell, ""} {
		u := utf16le(s)
		b = binary.LittleEndian.AppendUint16(b, uint16(len(u)))
		text = append(append(text, u...), 0, 0)
	}
	return append(append(b, text...), 1, 2, 3, 4)
}

func TestSignInInfo(t *testing.T) {
	got, err := signInInfo(infoPacket("mallory", "guess", "cmd.exe"), map[string]string{"username": `LAB\operator`, "password": "synthetic"})
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"mallory", "guess", "cmd.exe"} {
		if bytes.Contains(got, utf16le(s)) {
			t.Error("still there:", s)
		}
	}
	for _, s := range []string{"LAB", "operator", "synthetic"} {
		if !bytes.Contains(got, utf16le(s)) {
			t.Error("missing:", s)
		}
	}
	if f := binary.LittleEndian.Uint32(got[8:]); f&0x1e80 != 0 || f&8 == 0 {
		t.Errorf("flags %#x", f)
	}
	if !bytes.HasSuffix(got, []byte{1, 2, 3, 4}) {
		t.Error("the rest is lost")
	}
}

func connectInitial(names ...string) []byte {
	core := make([]byte, 212)
	n := binary.LittleEndian.AppendUint32(nil, uint32(len(names)))
	for _, x := range names {
		n = append(append(n, (x + "\x00\x00\x00\x00\x00\x00\x00\x00")[:8]...), 0, 0, 0, 0x80)
	}
	block := func(typ uint16, p []byte) []byte {
		return append(binary.LittleEndian.AppendUint16(binary.LittleEndian.AppendUint16(nil, typ), uint16(len(p)+4)), p...)
	}
	s := append(block(0xc001, core), block(0xc003, n)...)
	return tpkt(append(append([]byte{0x7f, 0x65}, "head Duca"...), append(binary.BigEndian.AppendUint16(nil, uint16(len(s))|0x8000), s...)...))
}

func TestRDPChannels(t *testing.T) {
	r := &rdpRelay{d: testDesk("desktop:control", "desktop:clipboard"), proto: rdpNLA, channels: map[uint16]string{}, open: map[string]bool{}}
	out, err := r.fromClient(connectInitial("rdpdr", "cliprdr", "drdynvc", "rail", "rdpsnd"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"rdpdr", "drdynvc", "rail"} {
		if bytes.Contains(out, []byte(s)) {
			t.Error("still offered:", s)
		}
	}
	if !bytes.Contains(out, []byte("cliprdr")) || !bytes.Contains(out, []byte("rdpsnd")) {
		t.Error("an allowed channel is gone")
	}
	if _, err := r.fromClient(connectInitial()); err == nil {
		t.Error("settings are accepted twice")
	}
	// Two markers could show the gateway other settings than the server.
	r.names = nil
	two := connectInitial("rdpdr")
	two = append(bytes.Clone(two[:9]), append([]byte("Duca\x00"), two[9:]...)...)
	if _, err := r.fromClient(two); err == nil {
		t.Error("an ambiguous message passes")
	}
}

func TestRDPClipboardFiles(t *testing.T) {
	r := &rdpRelay{d: testDesk("desktop:control", "desktop:clipboard"), channels: map[uint16]string{1004: "cliprdr"}, io: 1003, signedIn: true, open: map[string]bool{}}
	msg := func(typ byte) []byte {
		m := append([]byte{40, 0, 0, 0, 3, 0, 0, 0, typ, 0, 0, 0}, make([]byte, 36)...)
		return sendData(0x64, 1005, 1004, m)
	}
	if b, err := r.fromClient(msg(2)); err != nil || b == nil {
		t.Error("text is blocked", err)
	}
	if b, err := r.fromClient(msg(9)); err != nil || b != nil {
		t.Error("file contents pass", err)
	}
	r.d = testDesk("desktop:control", "desktop:clipboard", "desktop:files")
	if b, err := r.fromClient(msg(9)); err != nil || b == nil {
		t.Error("allowed file contents are blocked", err)
	}
}

func TestWatchOnly(t *testing.T) {
	r := &rdpRelay{d: testDesk("desktop:view", "desktop:control", "desktop:clipboard"), active: true, signedIn: true, io: 1003}
	if b, err := r.fromClient([]byte{4, 4, 0, 30}); err != nil || b != nil {
		t.Error("fast input passes", err)
	}
	slow := append([]byte{20, 0, 0x17, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x1c}, make([]byte, 5)...)
	if b, err := r.fromClient(sendData(0x64, 1005, 1003, slow)); err != nil || b != nil {
		t.Error("slow input passes", err)
	}
}

func TestRDPStage(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	done := make(chan error, 1)
	go func() { done <- RDPStage(b, 1) }()
	r := bufio.NewReader(a)
	step := func(p []byte) []byte {
		a.SetDeadline(time.Now().Add(5 * time.Second))
		if _, err := a.Write(p); err != nil {
			t.Fatal(err)
		}
		out, err := readRDP(r)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	answer := step(connectInitial("rdpsnd", "cliprdr", "x"))
	rl := &rdpRelay{names: []string{"rdpsnd", "cliprdr", "x"}, channels: map[uint16]string{}, offered: 1}
	if err := rl.serverSettings(answer); err != nil || rl.io != 1003 || rl.channels[1005] != "cliprdr" {
		t.Fatal(err, rl.io, rl.channels)
	}
	step(tpkt([]byte{0x28}))
	step(tpkt([]byte{0x38, 0, 1, 3, 0xeb}))
	step(sendData(0x64, 1002, 1003, infoPacket("", "", "")))
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func FuzzRDP(f *testing.F) {
	f.Add(connectInitial("rdpdr", "cliprdr"), true)
	f.Add(sendData(0x64, 1005, 1003, infoPacket("u", "p", "")), true)
	f.Add(sendData(0x64, 1005, 1003, append([]byte{60, 0, 0x13, 0}, make([]byte, 56)...)), true)
	f.Add(sendData(0x68, 1002, 1004, make([]byte, 40)), false)
	f.Fuzz(func(t *testing.T, b []byte, client bool) {
		p, err := readRDP(bufio.NewReader(bytes.NewReader(b)))
		if err != nil {
			return
		}
		for _, signed := range []bool{false, true} {
			r := &rdpRelay{d: testDesk("desktop:control", "desktop:clipboard"), names: nil, io: 1003, channels: map[uint16]string{1004: "cliprdr"}, open: map[string]bool{}, signedIn: signed, active: signed}
			if client {
				r.fromClient(bytes.Clone(p))
			} else {
				r.names = []string{"cliprdr"}
				r.fromServer(bytes.Clone(p))
			}
		}
		RDPStarted(p)
		RDPReplay(p)
		rdpHello(p)
		rdpAnswer(p)
	})
}

type drain struct {
	net.Conn
	io.Writer
}

func (d drain) Write(b []byte) (int, error) { return d.Writer.Write(b) }

func FuzzVNC(f *testing.F) {
	rect := func(enc int32, w, h uint16, data ...byte) []byte {
		b := []byte{0, 0, 0, 1, 0, 0, 0, 0}
		b = binary.BigEndian.AppendUint16(binary.BigEndian.AppendUint16(b, w), h)
		return append(binary.BigEndian.AppendUint32(b, uint32(enc)), data...)
	}
	f.Add(rect(0, 1, 1, 1, 2, 3, 4), false)
	f.Add(rect(7, 2, 2, 0x80, 1, 2, 3), false)
	f.Add(rect(21, 2, 2, 0xff, 0xd8, 0xff, 0xda, 0, 2, 1, 0xff, 0, 0xff, 0xd9), false)
	f.Add([]byte{2, 0, 0, 2, 0, 0, 0, 7, 0xff, 0xff, 0xff, 0x11, 4, 1, 0, 0, 0, 0, 0, 65}, true)
	f.Fuzz(func(t *testing.T, b []byte, client bool) {
		var out bytes.Buffer
		in := bufio.NewReader(bytes.NewReader(b))
		r := &vncRelay{d: testDesk("desktop:view"), cl: drain{Writer: &out}, up: drain{Writer: &out}, cr: in, ur: in}
		if client {
			r.fromClient()
			for p := out.Bytes(); len(p) > 0; p = nil {
				if p[0] == 4 || p[0] == 5 || p[0] == 6 {
					t.Fatal("input passes while watching")
				}
			}
		} else {
			r.fromServer()
		}
	})
}
