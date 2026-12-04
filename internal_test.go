// Copyright 2026 Vadim Filin
// SPDX-License-Identifier: AGPL-3.0-or-later

package meshrelay

import (
	"bytes"
	"testing"
	"time"

	"github.com/Warp-net/meshrelay/p2p"
)

func mustAddr(t *testing.T, s string) p2p.Multiaddr {
	t.Helper()
	a, err := p2p.NewMultiaddr(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestIsPunchable(t *testing.T) {
	for addr, want := range map[string]bool{
		"/ip4/93.184.215.14/tcp/4001":        true,
		"/ip6/2001:4860::1/tcp/4001":         true,
		"/ip6/::ffff:93.184.215.14/tcp/80":   true,
		"/ip4/93.184.215.14/tcp/0":           false,
		"/ip4/93.184.215.14/udp/4001":        false,
		"/ip4/93.184.215.14/tcp/4001/ws":     false,
		"/dns4/example.com/tcp/4001":         false,
		"/ip4/192.168.1.5/tcp/4001":          false,
		"/ip4/127.0.0.1/tcp/4001":            false,
		"/ip4/0.0.0.0/tcp/4001":              false,
		"/ip4/224.0.0.1/tcp/4001":            false,
		"/ip4/100.64.0.1/tcp/4001":           false,
		"/ip4/203.0.113.5/tcp/4001":          false,
		"/ip4/169.254.1.1/tcp/4001":          false,
		"/ip6/2001:db8::1/tcp/4001":          false,
		"/ip6/fd00::1/tcp/4001":              false,
		"/ip6/fe80::1/tcp/4001":              false,
		"/ip6zone/eth0/ip6/fe80::1/tcp/4001": false,
	} {
		if got := isPunchable(mustAddr(t, addr), false); got != want {
			t.Errorf("%s: %v, want %v", addr, got, want)
		}
	}
	if !isPunchable(mustAddr(t, "/ip4/127.0.0.1/tcp/4001"), true) {
		t.Error("loopback must pass with private addresses allowed")
	}
}

func TestPickAddrs(t *testing.T) {
	var in []p2p.Multiaddr
	for _, s := range []string{
		"/ip4/10.0.0.1/tcp/1",
		"/ip4/93.184.215.14/tcp/4001",
		"/ip4/93.184.215.15/tcp/4001",
		"/ip6/2001:4860::1/tcp/4001",
	} {
		in = append(in, mustAddr(t, s))
	}
	got := pickAddrs(in, false)
	if len(got) != 2 || !got[0].Equal(in[1]) || !got[1].Equal(in[3]) {
		t.Errorf("got %v", got)
	}
}

// The radio carries multiaddr bytes: /ip4/93.184.215.14/tcp/4001 takes 8.
func TestAddrWire(t *testing.T) {
	addrs := []p2p.Multiaddr{
		mustAddr(t, "/ip4/93.184.215.14/tcp/4001"),
		mustAddr(t, "/ip6/2001:4860::1/tcp/4001"),
	}
	raw := toWire(addrs)
	if len(raw) != 2 || !bytes.Equal(raw[0], []byte{0x04, 93, 184, 215, 14, 0x06, 0x0f, 0xa1}) || len(raw[1]) != 20 {
		t.Fatalf("encoded %x", raw)
	}
	got := fromWire(raw)
	if len(got) != 2 || !got[0].Equal(addrs[0]) || !got[1].Equal(addrs[1]) {
		t.Errorf("decoded %v", got)
	}
	if got := fromWire([][]byte{{0x04, 1, 2}, {0xff}}); len(got) != 0 {
		t.Errorf("garbage decoded: %v", got)
	}
}

func TestDeltaEstimator(t *testing.T) {
	d := newDeltaEstimator(Timings{Delta: 30 * time.Second, MinDelta: 5 * time.Second, MaxDelta: 2 * time.Minute})
	if d.delta() != 30*time.Second {
		t.Fatalf("default %s", d.delta())
	}
	d.observe(4 * time.Second)
	if d.delta() != 12*time.Second {
		t.Errorf("after 4s rtt %s", d.delta())
	}
	d.observe(time.Second)
	if d.delta() != 9750*time.Millisecond {
		t.Errorf("decay %s", d.delta())
	}
	d.observe(time.Millisecond)
	d.observe(time.Millisecond)
	d.observe(time.Millisecond)
	d.observe(time.Millisecond)
	d.observe(time.Millisecond)
	if d.delta() < 5*time.Second {
		t.Errorf("below the floor: %s", d.delta())
	}
	d.observe(time.Minute)
	if d.delta() != 2*time.Minute {
		t.Errorf("above the cap: %s", d.delta())
	}
}

func TestRefusals(t *testing.T) {
	now := time.Now()
	r := NewRadioRefusals()
	r.now = func() time.Time { return now }
	p := p2p.PeerID("peer")

	r.Failed(p)
	if r.AllowSession(p) {
		t.Error("allowed during backoff")
	}
	now = now.Add(61 * time.Second)
	if !r.AllowSession(p) {
		t.Error("backoff did not end")
	}
	r.Failed(p)
	now = now.Add(61 * time.Second)
	if r.AllowSession(p) {
		t.Error("second backoff must be two minutes")
	}
	r.Succeeded(p)
	if !r.AllowSession(p) {
		t.Error("success must clear the backoff")
	}

	r.Refuse(p, time.Hour)
	if !r.Blocked(p) || r.AllowSession(p) {
		t.Error("refused peer passes")
	}
	now = now.Add(time.Hour + time.Second)
	if r.Blocked(p) {
		t.Error("block did not expire")
	}
}

func TestLimiter(t *testing.T) {
	now := time.Now()
	l := newLimiter[uint32](time.Minute)
	if !l.allow(1, now) || l.allow(1, now.Add(30*time.Second)) || !l.allow(2, now) {
		t.Error("limiter within the period")
	}
	if !l.allow(1, now.Add(time.Minute)) {
		t.Error("limiter after the period")
	}
}
