package gateway

import (
	"bufio"
	"bytes"
	"crypto/hmac"
	"crypto/md5"
	"crypto/rand"
	"crypto/rc4"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"
	"unicode/utf16"

	"golang.org/x/crypto/md4"
)

// Network Level Authentication: CredSSP (MS-CSSP) over TLS, with NTLMv2
// (MS-NLMP) inside. The old ciphers are what the protocol prescribes. They run
// inside TLS, and the server proves that it knows the account before the
// password is sent to it.

type tsToken struct {
	Token []byte `asn1:"explicit,tag:0"`
}

type tsRequest struct {
	Version     int       `asn1:"explicit,tag:0"`
	NegoTokens  []tsToken `asn1:"explicit,optional,omitempty,tag:1"`
	AuthInfo    []byte    `asn1:"explicit,optional,omitempty,tag:2"`
	PubKeyAuth  []byte    `asn1:"explicit,optional,omitempty,tag:3"`
	ErrorCode   int       `asn1:"explicit,optional,omitempty,tag:4"`
	ClientNonce []byte    `asn1:"explicit,optional,omitempty,tag:5"`
}

type tsPassword struct {
	Domain   []byte `asn1:"explicit,tag:0"`
	User     []byte `asn1:"explicit,tag:1"`
	Password []byte `asn1:"explicit,tag:2"`
}

type tsCredentials struct {
	Type  int    `asn1:"explicit,tag:0"`
	Creds []byte `asn1:"explicit,tag:1"`
}

func utf16le(s string) []byte {
	var b []byte
	for _, u := range utf16.Encode([]rune(s)) {
		b = binary.LittleEndian.AppendUint16(b, u)
	}
	return b
}

func hmacMD5(key []byte, parts ...[]byte) []byte {
	h := hmac.New(md5.New, key)
	for _, p := range parts {
		h.Write(p)
	}
	return h.Sum(nil)
}

// readTS reads one DER encoded TSRequest.
func readTS(r *bufio.Reader) (*tsRequest, error) {
	h, err := r.Peek(2)
	if err != nil {
		return nil, err
	}
	n := 2 + int(h[1])
	if h[1] >= 0x80 {
		k := int(h[1] & 0x7f)
		if k == 0 || k > 3 {
			return nil, errors.New("bad answer to the sign-in")
		}
		if h, err = r.Peek(2 + k); err != nil {
			return nil, err
		}
		n = 0
		for _, b := range h[2:] {
			n = n<<8 | int(b)
		}
		n += 2 + k
	}
	if n > 1<<16 {
		return nil, errors.New("bad answer to the sign-in")
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	var t tsRequest
	if _, err := asn1.Unmarshal(b, &t); err != nil {
		return nil, errors.New("bad answer to the sign-in")
	}
	if t.ErrorCode != 0 {
		return nil, fmt.Errorf("the server refused the account (%s)", ntStatus(uint32(t.ErrorCode)))
	}
	return &t, nil
}

func ntStatus(c uint32) string {
	if s, ok := map[uint32]string{0xc000006d: "wrong user name or password", 0xc000006e: "account restriction", 0xc0000064: "no such user", 0xc000006a: "wrong password",
		0xc0000071: "password expired", 0xc0000224: "password must be changed", 0xc0000072: "account disabled", 0xc0000234: "account locked", 0xc000015b: "no right to sign in with Remote Desktop"}[c]; ok {
		return s
	}
	return fmt.Sprintf("status %#08x", c)
}

type ntlm struct {
	negotiate    []byte
	key          []byte // exported session key
	sealC, sealS *rc4.Cipher
	signC, signS []byte
	seqC, seqS   uint32
}

const ntlmFlags = 0x00000001 | 0x00000004 | 0x00000010 | 0x00000020 | 0x00000200 | 0x00008000 | 0x00080000 | 0x00800000 | 0x02000000 | 0x20000000 | 0x40000000 | 0x80000000

var ntlmVersion = []byte{10, 0, 0x61, 0x58, 0, 0, 0, 15}

func (n *ntlm) hello() []byte {
	b := append([]byte("NTLMSSP\x00"), 1, 0, 0, 0)
	b = binary.LittleEndian.AppendUint32(b, ntlmFlags)
	b = append(b, make([]byte, 16)...)
	n.negotiate = append(b, ntlmVersion...)
	return n.negotiate
}

func ntowf(user, domain, pass string) []byte {
	h := md4.New()
	h.Write(utf16le(pass))
	return hmacMD5(h.Sum(nil), utf16le(strings.ToUpper(user)+domain))
}

// answer builds the authenticate message for the server's challenge.
func (n *ntlm) answer(ch []byte, user, domain, pass string) ([]byte, error) {
	if len(ch) < 48 || string(ch[:8]) != "NTLMSSP\x00" || binary.LittleEndian.Uint32(ch[8:]) != 2 {
		return nil, errors.New("the server doesn't offer NTLM, which this gateway needs for the sign-in")
	}
	flags := binary.LittleEndian.Uint32(ch[20:]) & ntlmFlags
	if need := uint32(0x00000001 | 0x00080000 | 0x20000000 | 0x40000000); flags&need != need {
		return nil, errors.New("the server asks for a weaker sign-in than NTLMv2 with 128 bits")
	}
	size, off := int(binary.LittleEndian.Uint16(ch[40:])), int(binary.LittleEndian.Uint32(ch[44:]))
	if off < 48 || off+size > len(ch) {
		return nil, errors.New("bad answer to the sign-in")
	}
	var info, stamp []byte
	for av := ch[off : off+size]; len(av) >= 4; {
		id, l := binary.LittleEndian.Uint16(av), int(binary.LittleEndian.Uint16(av[2:]))
		if id == 0 {
			break
		}
		if len(av) < 4+l {
			return nil, errors.New("bad answer to the sign-in")
		}
		if id == 7 && l == 8 {
			stamp = av[4:12]
		}
		if id != 6 {
			info = append(info, av[:4+l]...)
		}
		av = av[4+l:]
	}
	if stamp == nil {
		stamp = binary.LittleEndian.AppendUint64(nil, uint64(time.Now().UnixNano()/100)+116444736000000000)
	}
	info = append(info, 6, 0, 4, 0, 2, 0, 0, 0) // a MIC is present
	info = append(info, 0, 0, 0, 0)

	var cc [8]byte
	rand.Read(cc[:])
	v2 := ntowf(user, domain, pass)
	temp := append([]byte{1, 1, 0, 0, 0, 0, 0, 0}, stamp...)
	temp = append(append(append(temp, cc[:]...), 0, 0, 0, 0), info...)
	temp = append(temp, 0, 0, 0, 0)
	proof := hmacMD5(v2, ch[24:32], temp)
	base := hmacMD5(v2, proof)
	n.key = make([]byte, 16)
	rand.Read(n.key)
	wrapped := make([]byte, 16)
	c, _ := rc4.NewCipher(base)
	c.XORKeyStream(wrapped, n.key)

	const head = 88
	fields := [][]byte{make([]byte, 24), append(proof, temp...), utf16le(domain), utf16le(user), nil, wrapped}
	b := append([]byte("NTLMSSP\x00"), 3, 0, 0, 0)
	at := head
	for _, f := range fields {
		b = binary.LittleEndian.AppendUint16(b, uint16(len(f)))
		b = binary.LittleEndian.AppendUint16(b, uint16(len(f)))
		b = binary.LittleEndian.AppendUint32(b, uint32(at))
		at += len(f)
	}
	b = binary.LittleEndian.AppendUint32(b, flags)
	b = append(append(b, ntlmVersion...), make([]byte, 16)...)
	for _, f := range fields {
		b = append(b, f...)
	}
	copy(b[72:], hmacMD5(n.key, n.negotiate, ch, b))

	sub := func(what string) []byte {
		s := md5.Sum(append(bytes.Clone(n.key), "session key to "+what+" key magic constant\x00"...))
		return s[:]
	}
	n.signC, n.signS = sub("client-to-server signing"), sub("server-to-client signing")
	n.sealC, _ = rc4.NewCipher(sub("client-to-server sealing"))
	n.sealS, _ = rc4.NewCipher(sub("server-to-client sealing"))
	return b, nil
}

func (n *ntlm) seal(p []byte) []byte {
	out := make([]byte, 16+len(p))
	n.sealC.XORKeyStream(out[16:], p)
	seq := binary.LittleEndian.AppendUint32(nil, n.seqC)
	n.sealC.XORKeyStream(out[4:12], hmacMD5(n.signC, seq, p)[:8])
	out[0] = 1
	copy(out[12:], seq)
	n.seqC++
	return out
}

func (n *ntlm) open(b []byte) ([]byte, error) {
	if len(b) < 16 {
		return nil, errors.New("bad answer to the sign-in")
	}
	p := make([]byte, len(b)-16)
	n.sealS.XORKeyStream(p, b[16:])
	seq := binary.LittleEndian.AppendUint32(nil, n.seqS)
	mac := make([]byte, 8)
	n.sealS.XORKeyStream(mac, hmacMD5(n.signS, seq, p)[:8])
	n.seqS++
	if subtle.ConstantTimeCompare(mac, b[4:12]) != 1 || !bytes.Equal(seq, b[12:16]) {
		return nil, errors.New("the server couldn't prove that it knows the account")
	}
	return p, nil
}

// credSSP signs in on an established TLS connection.
func credSSP(c *tls.Conn, user, domain, pass string) error {
	return credSSPOver(c, c.ConnectionState().PeerCertificates[0], user, domain, pass)
}

func credSSPOver(c io.ReadWriter, cert *x509.Certificate, user, domain, pass string) error {
	var spki struct {
		Alg asn1.RawValue
		Key asn1.BitString
	}
	if _, err := asn1.Unmarshal(cert.RawSubjectPublicKeyInfo, &spki); err != nil {
		return err
	}
	key := spki.Key.Bytes
	r := bufio.NewReaderSize(c, 1<<10)
	send := func(t tsRequest) error {
		t.Version = 6
		b, err := asn1.Marshal(t)
		if err == nil {
			_, err = c.Write(b)
		}
		return err
	}
	n := &ntlm{}
	if err := send(tsRequest{NegoTokens: []tsToken{{n.hello()}}}); err != nil {
		return err
	}
	t, err := readTS(r)
	if err != nil {
		return err
	}
	if t.Version < 5 {
		return errors.New("the server's sign-in is open to CVE-2018-0886, install its updates")
	}
	if len(t.NegoTokens) == 0 {
		return errors.New("bad answer to the sign-in")
	}
	auth, err := n.answer(t.NegoTokens[0].Token, user, domain, pass)
	if err != nil {
		return err
	}
	nonce := make([]byte, 32)
	rand.Read(nonce)
	bind := func(way string) []byte {
		h := sha256.New()
		fmt.Fprintf(h, "CredSSP %s Binding Hash\x00", way)
		h.Write(nonce)
		h.Write(key)
		return h.Sum(nil)
	}
	if err := send(tsRequest{NegoTokens: []tsToken{{auth}}, PubKeyAuth: n.seal(bind("Client-To-Server")), ClientNonce: nonce}); err != nil {
		return err
	}
	if t, err = readTS(r); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return errors.New("the server refused the account")
		}
		return err
	}
	got, err := n.open(t.PubKeyAuth)
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(got, bind("Server-To-Client")) != 1 {
		return errors.New("the server's proof belongs to another certificate, somebody may be in between")
	}
	pw, err := asn1.Marshal(tsPassword{utf16le(domain), utf16le(user), utf16le(pass)})
	if err != nil {
		return err
	}
	cr, err := asn1.Marshal(tsCredentials{1, pw})
	if err != nil {
		return err
	}
	return send(tsRequest{AuthInfo: n.seal(cr)})
}
