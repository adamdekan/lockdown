package mesh

import (
	"bytes"
	"crypto/hkdf"
	"crypto/mlkem"
	"crypto/sha256"
	"encoding/binary"
	"sync"
	"time"
)

// WireGuard's handshake is X25519 only, so traffic recorded today could be
// decrypted by a future quantum computer. WireGuard has a slot for a pre-shared
// key for this purpose. Each pair of nodes fills it with an ML-KEM-768 secret:
//
//	initiator (smaller node key)  -> responder : seq, H(responder KEM key), ciphertext
//	responder -> initiator                     : seq
//
// Both messages travel in authenticated disco boxes. The KEM keys are published
// under the node's signature, live in memory only and are replaced every hour.
// A peer is not configured in WireGuard at all until this has succeeded.
const pqRekey = time.Hour

type pqState struct {
	ready   bool
	psk     [32]byte
	seq     int64
	kemHash [32]byte
	ct      []byte
	next    [32]byte
	sent    time.Time
	done    time.Time
}

type kemKeys struct {
	mu        sync.Mutex
	cur, prev *mlkem.DecapsulationKey768
	at        time.Time
}

// public returns the current encapsulation key, rotating it when it is due.
func (k *kemKeys) public() []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.cur == nil || time.Since(k.at) > pqRekey {
		n, err := mlkem.GenerateKey768()
		if err != nil {
			panic(err)
		}
		k.prev, k.cur, k.at = k.cur, n, time.Now()
	} else if k.prev != nil && time.Since(k.at) > 5*time.Minute {
		k.prev = nil // forward secrecy: old secrets can no longer be recovered
	}
	return k.cur.EncapsulationKey().Bytes()
}

func (k *kemKeys) decap(hash, ct []byte) []byte {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, d := range []*mlkem.DecapsulationKey768{k.cur, k.prev} {
		if d == nil {
			continue
		}
		if h := sha256.Sum256(d.EncapsulationKey().Bytes()); bytes.Equal(h[:], hash) {
			ss, err := d.Decapsulate(ct)
			if err != nil {
				return nil
			}
			return ss
		}
	}
	return nil
}

func derivePSK(net string, initiator, responder [32]byte, ss, ct []byte) (out [32]byte) {
	salt := sha256.Sum256(ct)
	b, err := hkdf.Key(sha256.New, ss, salt[:], "lockdown psk v1 "+net+string(initiator[:])+string(responder[:]), 32)
	if err != nil {
		panic(err)
	}
	copy(out[:], b)
	return out
}

func (e *Engine) pqInitiator(p *Peer) bool { return bytes.Compare(e.bind.self[:], p.Key[:]) < 0 }

// pqTick starts or repeats the exchange where this node is the initiator.
func (e *Engine) pqTick(p *Peer, kem []byte) {
	if !e.pqInitiator(p) || len(kem) == 0 {
		return
	}
	h := sha256.Sum256(kem)
	p.mu.Lock()
	q := &p.pq
	if q.ready && q.ct == nil && q.kemHash == h {
		p.mu.Unlock()
		return
	}
	if q.ct == nil || q.kemHash != h {
		ek, err := mlkem.NewEncapsulationKey768(kem)
		if err != nil {
			p.mu.Unlock()
			return
		}
		ss, ct := ek.Encapsulate()
		q.seq, q.kemHash, q.ct, q.sent = time.Now().UnixNano(), h, ct, time.Time{}
		q.next = derivePSK(e.net, e.bind.self, p.Key, ss, ct)
	}
	if time.Since(q.sent) < 900*time.Millisecond {
		p.mu.Unlock()
		return
	}
	q.sent = time.Now()
	msg := binary.BigEndian.AppendUint64(nil, uint64(q.seq))
	msg = append(append(msg, h[:]...), q.ct...)
	p.mu.Unlock()
	e.bind.sendDisco(p, mPQInit, msg)
}

func (e *Engine) onPQ(p *Peer, t byte, b []byte) {
	if len(b) < 8 {
		return
	}
	seq := int64(binary.BigEndian.Uint64(b))
	switch t {
	case mPQInit:
		if e.pqInitiator(p) || len(b) != 8+32+mlkem.CiphertextSize768 {
			return
		}
		p.mu.Lock()
		if seq < p.pq.seq { // replay
			p.mu.Unlock()
			return
		}
		fresh := seq > p.pq.seq
		p.mu.Unlock()
		if fresh {
			ss := e.kem.decap(b[8:40], b[40:])
			if ss == nil {
				return
			}
			psk := derivePSK(e.net, p.Key, e.bind.self, ss, b[40:])
			p.mu.Lock()
			p.pq = pqState{ready: true, psk: psk, seq: seq, done: time.Now()}
			p.mu.Unlock()
			e.configurePeer(p)
		}
		e.bind.sendDisco(p, mPQAck, b[:8])
	case mPQAck:
		p.mu.Lock()
		q := &p.pq
		if q.ct == nil || seq != q.seq {
			p.mu.Unlock()
			return
		}
		q.psk, q.ready, q.ct, q.done = q.next, true, nil, time.Now()
		q.next = [32]byte{}
		p.mu.Unlock()
		e.configurePeer(p)
	}
}
