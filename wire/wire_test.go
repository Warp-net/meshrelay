// Copyright 2026 Vadim Filin
// SPDX-License-Identifier: AGPL-3.0-or-later

package wire

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"testing"
	"time"

	"github.com/Warp-net/meshrelay/core"
)

const recipient = 0x1234abcd

// peerIDLen is the length of an ed25519 libp2p peer ID.
const peerIDLen = 38

func newKey(t *testing.T) (ed25519.PrivateKey, Key, string) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	return priv, Key(pub), string(bytes.Repeat([]byte{'p'}, peerIDLen))
}

// maxAddrs are as long as /ip4/…/tcp/… and /ip6/…/tcp/… multiaddrs.
func maxAddrs() [][]byte {
	return [][]byte{bytes.Repeat([]byte{4}, 8), bytes.Repeat([]byte{6}, 20)}
}

func TestSizes(t *testing.T) {
	c := NewCodec("warpnet")
	key, pub, id := newKey(t)

	hello := c.MarshalHello(&Hello{Key: pub})
	if len(hello) != 34 {
		t.Errorf("HELLO is %d bytes, want 34", len(hello))
	}
	if n := len(c.MarshalWhoHas(&WhoHas{})); n != 10 {
		t.Errorf("WHO_HAS is %d bytes, want 10", n)
	}

	at := time.Now()
	req, err := c.SignPunchReq(&PunchReq{Peer: id, Addrs: maxAddrs(), At: at}, key, recipient)
	if err != nil {
		t.Fatal(err)
	}
	ack, err := c.SignPunchAck(&PunchAck{Addrs: maxAddrs(), At: at}, key, recipient)
	if err != nil {
		t.Fatal(err)
	}
	nack, err := c.SignPunchNack(&PunchNack{Reason: ReasonBusy}, key, recipient)
	if err != nil {
		t.Fatal(err)
	}
	for name, n := range map[string]int{"PUNCH_REQ": len(req), "PUNCH_ACK": len(ack), "PUNCH_NACK": len(nack)} {
		if n > core.MaxDirect {
			t.Errorf("%s is %d bytes, over %d", name, n, core.MaxDirect)
		}
		t.Logf("%s with the longest addresses: %d bytes", name, n)
	}
	if len(nack) != 75 {
		t.Errorf("PUNCH_NACK is %d bytes, want 75", len(nack))
	}
	if len(hello) > core.MaxBroadcast {
		t.Errorf("HELLO over %d", core.MaxBroadcast)
	}
}

func TestRoundTrip(t *testing.T) {
	c := NewCodec("warpnet")
	key, pub, id := newKey(t)
	at := time.UnixMilli(time.Now().UnixMilli())
	sess := SessionID{1, 2, 3, 4, 5, 6, 7, 8}

	m, err := c.Decode(c.MarshalHello(&Hello{Key: pub}))
	if err != nil {
		t.Fatal(err)
	}
	if m.(*Hello).Key != pub {
		t.Error("HELLO key differs")
	}

	hash := HashKey(pub)
	m, err = c.Decode(c.MarshalWhoHas(&WhoHas{Hash: hash}))
	if err != nil || m.(*WhoHas).Hash != hash {
		t.Fatalf("WHO_HAS: %v", err)
	}

	b, err := c.SignPunchReq(&PunchReq{Session: sess, Peer: id, Addrs: maxAddrs(), At: at}, key, recipient)
	if err != nil {
		t.Fatal(err)
	}
	m, err = c.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	req := m.(*PunchReq)
	if req.Session != sess || req.Peer != id || !req.At.Equal(at) || len(req.Addrs) != 2 || !bytes.Equal(req.Addrs[1], maxAddrs()[1]) {
		t.Fatalf("PUNCH_REQ differs: %+v", req)
	}
	if err := c.VerifyPunchReq(req, pub, recipient); err != nil {
		t.Fatal(err)
	}

	b, err = c.SignPunchAck(&PunchAck{Session: sess, Addrs: maxAddrs()[:1], At: at}, key, recipient)
	if err != nil {
		t.Fatal(err)
	}
	m, err = c.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	ack := m.(*PunchAck)
	if ack.Session != sess || !ack.At.Equal(at) || len(ack.Addrs) != 1 {
		t.Fatalf("PUNCH_ACK differs: %+v", ack)
	}
	if err := c.VerifyPunchAck(ack, pub, recipient); err != nil {
		t.Fatal(err)
	}

	b, err = c.SignPunchNack(&PunchNack{Session: sess, Reason: ReasonClock}, key, recipient)
	if err != nil {
		t.Fatal(err)
	}
	m, err = c.Decode(b)
	if err != nil {
		t.Fatal(err)
	}
	nack := m.(*PunchNack)
	if nack.Reason != ReasonClock {
		t.Fatalf("reason %v", nack.Reason)
	}
	if err := c.VerifyPunchNack(nack, pub, recipient); err != nil {
		t.Fatal(err)
	}
}

func TestSignatureBindings(t *testing.T) {
	c := NewCodec("warpnet")
	key, pub, id := newKey(t)
	_, other, _ := newKey(t)

	b, err := c.SignPunchReq(&PunchReq{Peer: id, Addrs: maxAddrs()[:1], At: time.Now()}, key, recipient)
	if err != nil {
		t.Fatal(err)
	}
	decode := func(b []byte) *PunchReq {
		m, err := c.Decode(b)
		if err != nil {
			t.Fatal(err)
		}
		return m.(*PunchReq)
	}

	if err := c.VerifyPunchReq(decode(b), pub, recipient+1); !errors.Is(err, ErrSignature) {
		t.Errorf("another recipient: %v", err)
	}

	tampered := append([]byte(nil), b...)
	tampered[len(tampered)-SigLen-1] ^= 1 // the start time
	if err := c.VerifyPunchReq(decode(tampered), pub, recipient); !errors.Is(err, ErrSignature) {
		t.Errorf("tampered: %v", err)
	}

	ack, _ := c.SignPunchAck(&PunchAck{At: time.Now()}, key, recipient)
	m, _ := c.Decode(ack)
	if err := c.VerifyPunchAck(m.(*PunchAck), other, recipient); !errors.Is(err, ErrSignature) {
		t.Errorf("another signer: %v", err)
	}

	testnet := NewCodec("testnet")
	if _, err := testnet.Decode(b); !errors.Is(err, ErrForeign) {
		t.Errorf("another service: %v", err)
	}
}

func TestDecodeRejects(t *testing.T) {
	c := NewCodec("warpnet")
	key, pub, id := newKey(t)
	hello := c.MarshalHello(&Hello{Key: pub})

	if _, err := c.Decode([]byte("hello, mesh")); !errors.Is(err, ErrForeign) {
		t.Errorf("text: %v", err)
	}
	if _, err := c.Decode(hello[:20]); !errors.Is(err, ErrMalformed) {
		t.Errorf("short HELLO: %v", err)
	}
	future := append([]byte(nil), hello...)
	future[1] = 2<<4 | byte(TypeHello)
	if _, err := c.Decode(future); !errors.Is(err, ErrVersion) {
		t.Errorf("version: %v", err)
	}

	three := append(maxAddrs(), []byte{4})
	if _, err := c.SignPunchReq(&PunchReq{Peer: id, Addrs: three, At: time.Now()}, key, recipient); !errors.Is(err, ErrTooManyAddr) {
		t.Errorf("three addresses: %v", err)
	}

	if _, err := c.SignPunchNack(&PunchNack{}, key[:32], recipient); !errors.Is(err, ErrKeyType) {
		t.Errorf("short key: %v", err)
	}

	req, _ := c.SignPunchReq(&PunchReq{Peer: id, At: time.Now()}, key, recipient)
	req[headerLen+SessionIDLen] = 0 // an empty peer ID
	if _, err := c.Decode(req); !errors.Is(err, ErrMalformed) {
		t.Errorf("empty peer ID: %v", err)
	}
}
