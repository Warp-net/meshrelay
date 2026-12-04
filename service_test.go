// Copyright 2026 Vadim Filin
// SPDX-License-Identifier: AGPL-3.0-or-later

package meshrelay_test

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"sync"
	"testing"
	"time"

	"github.com/Warp-net/meshrelay"
	"github.com/Warp-net/meshrelay/memradio"
	"github.com/Warp-net/meshrelay/p2p"
	"github.com/Warp-net/meshrelay/wire"
	"github.com/libp2p/go-libp2p/core/crypto"
)

type fakeNetError string

func (e fakeNetError) Error() string {
	return string(e)
}

const errUnreachable fakeNetError = "fakenet: no route to the address"

func fastTimings() meshrelay.Timings {
	t := meshrelay.DefaultTimings()
	t.StartupJitter = 20 * time.Millisecond
	t.ReplyJitter = 20 * time.Millisecond
	t.WhoHasWait = 3 * time.Second
	t.Delta = 500 * time.Millisecond
	t.MinDelta = 100 * time.Millisecond
	t.MaxDelta = 10 * time.Second
	t.MinLead = 100 * time.Millisecond
	t.ClockSkew = 300 * time.Millisecond
	t.PunchWindow = 2 * time.Second
	t.ResponderIdle = 10 * time.Second
	return t
}

// fakeNet stands for the internet between test hosts: a punch connects two
// hosts when each dials the other's address while the other dials back.
type fakeNet struct {
	mx      sync.Mutex
	hosts   map[p2p.PeerID]*fakeHost
	dialing map[[2]p2p.PeerID]chan struct{}
	conns   map[[2]p2p.PeerID]bool
}

func newFakeNet() *fakeNet {
	return &fakeNet{
		hosts:   make(map[p2p.PeerID]*fakeHost),
		dialing: make(map[[2]p2p.PeerID]chan struct{}),
		conns:   make(map[[2]p2p.PeerID]bool),
	}
}

func pair(a, b p2p.PeerID) [2]p2p.PeerID {
	if b < a {
		a, b = b, a
	}
	return [2]p2p.PeerID{a, b}
}

func (n *fakeNet) newHost(t *testing.T) *fakeHost {
	t.Helper()
	key := newKey(t)
	pub, err := key.GetPublic().Raw()
	if err != nil {
		t.Fatal(err)
	}
	id, err := p2p.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := p2p.NewMultiaddr(fmt.Sprintf("/ip4/127.0.0.1/tcp/%d", 4001+len(n.hosts)))
	if err != nil {
		t.Fatal(err)
	}
	n.mx.Lock()
	defer n.mx.Unlock()
	h := &fakeHost{
		net:       n,
		id:        id,
		key:       key,
		addr:      addr,
		protected: make(map[p2p.PeerID]bool),
	}
	n.hosts[h.id] = h
	return h
}

func newKey(t *testing.T) p2p.PrivKey {
	t.Helper()
	key, _, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

func (n *fakeNet) connect(ctx context.Context, from, to p2p.PeerID, addrs []p2p.Multiaddr) error {
	n.mx.Lock()
	dst, ok := n.hosts[to]
	if !ok || !slices.ContainsFunc(addrs, dst.addr.Equal) {
		n.mx.Unlock()
		return errUnreachable
	}
	if n.conns[pair(from, to)] {
		n.mx.Unlock()
		return nil
	}
	if ch, ok := n.dialing[[2]p2p.PeerID{to, from}]; ok {
		delete(n.dialing, [2]p2p.PeerID{to, from})
		close(ch)
		n.conns[pair(from, to)] = true
		n.mx.Unlock()
		return nil
	}
	ch := make(chan struct{})
	n.dialing[[2]p2p.PeerID{from, to}] = ch
	n.mx.Unlock()

	select {
	case <-ch:
		return nil
	case <-ctx.Done():
	}
	n.mx.Lock()
	defer n.mx.Unlock()
	if n.dialing[[2]p2p.PeerID{from, to}] != ch {
		return nil // the peer met this dial just in time
	}
	delete(n.dialing, [2]p2p.PeerID{from, to})
	return ctx.Err()
}

func (n *fakeNet) connected(a, b p2p.PeerID) bool {
	n.mx.Lock()
	defer n.mx.Unlock()
	return n.conns[pair(a, b)]
}

// fakeHost has the meshrelay.Host methods of a go-libp2p host; its network,
// peerstore and connection manager implement only what the service calls.
type fakeHost struct {
	net       *fakeNet
	id        p2p.PeerID
	key       p2p.PrivKey
	addr      p2p.Multiaddr
	mx        sync.Mutex
	protected map[p2p.PeerID]bool
}

func (f *fakeHost) ID() p2p.PeerID               { return f.id }
func (f *fakeHost) Addrs() []p2p.Multiaddr       { return []p2p.Multiaddr{f.addr} }
func (f *fakeHost) Network() p2p.Network         { return fakeNetwork{h: f} }
func (f *fakeHost) ConnManager() p2p.ConnManager { return fakeConnMgr{h: f} }

func (f *fakeHost) Connect(ctx context.Context, pi p2p.AddrInfo) error {
	return f.net.connect(ctx, f.id, pi.ID, pi.Addrs)
}

func (f *fakeHost) isProtected(p p2p.PeerID) bool {
	f.mx.Lock()
	defer f.mx.Unlock()
	return f.protected[p]
}

type fakeNetwork struct {
	p2p.Network
	h *fakeHost
}

func (n fakeNetwork) Peerstore() p2p.Peerstore { return fakePeerstore{h: n.h} }
func (n fakeNetwork) Notify(p2p.Notifiee)      {}
func (n fakeNetwork) StopNotify(p2p.Notifiee)  {}

func (n fakeNetwork) ConnsToPeer(p p2p.PeerID) []p2p.Conn {
	if n.h.net.connected(n.h.id, p) {
		return []p2p.Conn{fakeConn{}}
	}
	return nil
}

type fakePeerstore struct {
	p2p.Peerstore
	h *fakeHost
}

func (s fakePeerstore) PrivKey(p p2p.PeerID) p2p.PrivKey {
	if p != s.h.id {
		return nil
	}
	return s.h.key
}

type fakeConnMgr struct {
	p2p.ConnManager
	h *fakeHost
}

func (m fakeConnMgr) Protect(p p2p.PeerID, tag string) {
	m.h.mx.Lock()
	defer m.h.mx.Unlock()
	m.h.protected[p] = tag == p2p.ProtectTag
}

// fakeConn is a direct connection: not limited, no /p2p-circuit.
type fakeConn struct {
	p2p.Conn
}

func (fakeConn) Stat() p2p.ConnStats            { return p2p.ConnStats{} }
func (fakeConn) RemoteMultiaddr() p2p.Multiaddr { return nil }

type found struct {
	mx    sync.Mutex
	peers map[p2p.PeerID]chan struct{}
}

func newFound() *found { return &found{peers: make(map[p2p.PeerID]chan struct{})} }

func (f *found) ch(p p2p.PeerID) chan struct{} {
	f.mx.Lock()
	defer f.mx.Unlock()
	c, ok := f.peers[p]
	if !ok {
		c = make(chan struct{})
		f.peers[p] = c
	}
	return c
}

func (f *found) HandlePeerFound(pi p2p.AddrInfo) {
	c := f.ch(pi.ID)
	f.mx.Lock()
	defer f.mx.Unlock()
	select {
	case <-c:
	default:
		close(c)
	}
}

func (f *found) wait(t *testing.T, p p2p.PeerID) {
	t.Helper()
	select {
	case <-f.ch(p):
	case <-time.After(5 * time.Second):
		t.Fatalf("peer %s not found", p)
	}
}

type recorder struct {
	mx     sync.Mutex
	events []any
}

func (r *recorder) Trace(e *meshrelay.Event) {
	r.mx.Lock()
	defer r.mx.Unlock()
	r.events = append(r.events, e.Evt)
}

func (r *recorder) count(match func(any) bool) int {
	r.mx.Lock()
	defer r.mx.Unlock()
	n := 0
	for _, e := range r.events {
		if match(e) {
			n++
		}
	}
	return n
}

type member struct {
	*fakeHost
	svc interface {
		meshrelay.Service
		Punch(context.Context, p2p.PeerID) error
	}
	found *found
	trace *recorder
}

func newMember(t *testing.T, net *fakeNet, mesh *memradio.Mesh, num uint32, timings meshrelay.Timings, opts ...meshrelay.Option) *member {
	t.Helper()
	n := &member{fakeHost: net.newHost(t), found: newFound(), trace: &recorder{}}
	opts = append([]meshrelay.Option{
		meshrelay.WithTimings(timings),
		meshrelay.WithPrivateAddrs(),
		meshrelay.WithTracer(n.trace),
	}, opts...)
	n.svc = meshrelay.NewMeshRelayService(n.fakeHost, mesh.Join(num), "", n.found, opts...)
	if err := n.svc.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = n.svc.Close() })
	return n
}

func isAck(e any) bool { _, ok := e.(meshrelay.PunchAckEvt); return ok }

func TestDiscoveryAndPunch(t *testing.T) {
	net := newFakeNet()
	mesh := memradio.NewMesh(memradio.WithLatency(20*time.Millisecond, 80*time.Millisecond))
	a := newMember(t, net, mesh, 1, fastTimings())
	b := newMember(t, net, mesh, 2, fastTimings())

	a.found.wait(t, b.id)
	b.found.wait(t, a.id)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := a.svc.Punch(ctx, b.id); err != nil {
		t.Fatalf("punch: %v", err)
	}
	if !net.connected(a.id, b.id) {
		t.Fatal("not connected")
	}
	if a.trace.count(isAck) != 1 {
		t.Error("the radio delay was not measured")
	}
	if !a.isProtected(b.id) {
		t.Error("the punched connection is not protected")
	}
}

func TestWhoHas(t *testing.T) {
	net := newFakeNet()
	mesh := memradio.NewMesh(memradio.WithLatency(10*time.Millisecond, 30*time.Millisecond))
	quiet := fastTimings()
	quiet.StartupJitter = time.Hour // nobody announces itself
	a := newMember(t, net, mesh, 1, quiet)
	b := newMember(t, net, mesh, 2, quiet)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	if err := a.svc.Punch(ctx, b.id); err != nil {
		t.Fatalf("punch: %v", err)
	}
	if a.trace.count(func(e any) bool { _, ok := e.(meshrelay.WhoHasSentEvt); return ok }) != 1 {
		t.Error("no WHO_HAS sent")
	}
	if !net.connected(a.id, b.id) {
		t.Fatal("not connected")
	}
}

func TestPeerNotFound(t *testing.T) {
	net := newFakeNet()
	mesh := memradio.NewMesh()
	timings := fastTimings()
	timings.WhoHasWait = 300 * time.Millisecond
	a := newMember(t, net, mesh, 1, timings)
	stranger := net.newHost(t)

	err := a.svc.Punch(context.Background(), stranger.id)
	if !errors.Is(err, meshrelay.ErrPeerNotFound) {
		t.Fatalf("got %v", err)
	}
	if err := a.svc.Punch(context.Background(), stranger.id); !errors.Is(err, meshrelay.ErrBackoff) {
		t.Fatalf("second try: %v", err)
	}
}

func TestSimultaneousSessions(t *testing.T) {
	net := newFakeNet()
	mesh := memradio.NewMesh(memradio.WithLatency(50*time.Millisecond, 50*time.Millisecond))
	a := newMember(t, net, mesh, 1, fastTimings())
	b := newMember(t, net, mesh, 2, fastTimings())
	a.found.wait(t, b.id)
	b.found.wait(t, a.id)

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	errs := make(chan error, 2)
	go func() { errs <- a.svc.Punch(ctx, b.id) }()
	go func() { errs <- b.svc.Punch(ctx, a.id) }()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatalf("punch: %v", err)
		}
	}
	if !net.connected(a.id, b.id) {
		t.Fatal("not connected")
	}
	nacks := a.trace.count(func(e any) bool { _, ok := e.(meshrelay.PunchNackEvt); return ok }) +
		b.trace.count(func(e any) bool { _, ok := e.(meshrelay.PunchNackEvt); return ok })
	if nacks != 1 {
		t.Errorf("want one conflict NACK, got %d", nacks)
	}
}

// A slow radio misses the first start times; Δ grows until ACK comes in time.
func TestSlowRadioAdaptsDelta(t *testing.T) {
	net := newFakeNet()
	mesh := memradio.NewMesh()
	timings := fastTimings()
	timings.Delta = 300 * time.Millisecond
	a := newMember(t, net, mesh, 1, timings)
	b := newMember(t, net, mesh, 2, timings)
	a.found.wait(t, b.id)

	mesh.SetLatency(500*time.Millisecond, 500*time.Millisecond)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := a.svc.Punch(ctx, b.id); err != nil {
		t.Fatalf("punch: %v", err)
	}
	sent := a.trace.count(func(e any) bool { _, ok := e.(meshrelay.PunchRequestSentEvt); return ok })
	if sent < 2 {
		t.Errorf("expected retries with a longer Δ, %d requests sent", sent)
	}
}

func TestNackWithoutPublicAddress(t *testing.T) {
	net := newFakeNet()
	mesh := memradio.NewMesh()
	a := newMember(t, net, mesh, 1, fastTimings())
	b := newMember(t, net, mesh, 2, fastTimings(),
		meshrelay.WithAddrsFactory(func() []p2p.Multiaddr { return nil }))
	a.found.wait(t, b.id)

	err := a.svc.Punch(context.Background(), b.id)
	var nack *meshrelay.NackError
	if !errors.As(err, &nack) || nack.Reason != wire.ReasonNoAddr {
		t.Fatalf("got %v", err)
	}
}

func TestOtherServiceIsIgnored(t *testing.T) {
	net := newFakeNet()
	mesh := memradio.NewMesh()
	a := newMember(t, net, mesh, 1, fastTimings())
	o := net.newHost(t)
	other := meshrelay.NewMeshRelayService(o, mesh.Join(2), "testnet", nil,
		meshrelay.WithTimings(fastTimings()), meshrelay.WithPrivateAddrs())
	if err := other.Start(); err != nil {
		t.Fatal(err)
	}
	defer other.Close()

	select {
	case <-a.found.ch(o.id):
		t.Fatal("a node of another service was found")
	case <-time.After(500 * time.Millisecond):
	}
}

func TestBusyChannelPostponesHello(t *testing.T) {
	mesh := memradio.NewMesh()
	timings := fastTimings()
	timings.BusyRetry = 200 * time.Millisecond
	radio := mesh.Join(1)
	radio.SetChannelUtilization(40)
	rec := &recorder{}
	svc := meshrelay.NewMeshRelayService(newFakeNet().newHost(t), radio, "", nil,
		meshrelay.WithTimings(timings), meshrelay.WithTracer(rec))
	if err := svc.Start(); err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	isHello := func(e any) bool { _, ok := e.(meshrelay.HelloSentEvt); return ok }
	time.Sleep(300 * time.Millisecond)
	if rec.count(isHello) != 0 {
		t.Fatal("HELLO sent on a busy channel")
	}
	radio.SetChannelUtilization(5)
	time.Sleep(500 * time.Millisecond)
	if rec.count(isHello) != 1 {
		t.Fatal("HELLO not sent once the channel is free")
	}
}

func TestForeignKeyIsRefused(t *testing.T) {
	n := newFakeNet().newHost(t)
	n.key = newKey(t) // not the key of n.id
	svc := meshrelay.NewMeshRelayService(n, memradio.NewMesh().Join(1), "", nil)
	if err := svc.Start(); !errors.Is(err, meshrelay.ErrKeyType) {
		t.Fatalf("got %v", err)
	}
}
