// Copyright 2026 Vadim Filin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package memradio is a Meshtastic mesh in memory: boards joined to one Mesh
// hear each other with a configurable delay and loss. It is for tests.
package memradio

import (
	"context"
	"math/rand/v2"
	"slices"
	"sync"
	"time"

	"github.com/Warp-net/meshrelay/core"
)

// Error is a string error, so errors can be constants.
type Error string

func (e Error) Error() string {
	return string(e)
}

const (
	ErrClosed      Error = "memradio: radio closed"
	ErrUnknownNode Error = "memradio: unknown node"
	ErrTooLarge    Error = "memradio: payload too large"
)

type Option func(*Mesh)

// WithLatency delays every delivery by a random duration in [lo, hi].
func WithLatency(lo, hi time.Duration) Option {
	return func(m *Mesh) { m.lo, m.hi = lo, hi }
}

// WithLoss drops this share of deliveries.
func WithLoss(share float64) Option {
	return func(m *Mesh) { m.loss = share }
}

type Mesh struct {
	mx     sync.Mutex
	radios map[uint32]*Radio
	lo, hi time.Duration
	loss   float64
}

func NewMesh(opts ...Option) *Mesh {
	m := &Mesh{radios: make(map[uint32]*Radio)}
	for _, opt := range opts {
		opt(m)
	}
	return m
}

func (m *Mesh) Join(nodeNum uint32) *Radio {
	m.mx.Lock()
	defer m.mx.Unlock()
	r := &Radio{mesh: m, num: nodeNum, in: make(chan core.RadioPacket, 64)}
	m.radios[nodeNum] = r
	return r
}

// SetLatency changes the delay of later deliveries.
func (m *Mesh) SetLatency(lo, hi time.Duration) {
	m.mx.Lock()
	defer m.mx.Unlock()
	m.lo, m.hi = lo, hi
}

func (m *Mesh) deliver(pkt core.RadioPacket, to *Radio) {
	m.mx.Lock()
	lo, hi, loss := m.lo, m.hi, m.loss
	m.mx.Unlock()

	if loss > 0 && rand.Float64() < loss {
		return
	}
	delay := lo
	if hi > lo {
		delay += rand.N(hi - lo)
	}
	pkt.Payload = slices.Clone(pkt.Payload)
	time.AfterFunc(delay, func() {
		pkt.Received = time.Now()
		to.push(pkt)
	})
}

type Radio struct {
	mesh   *Mesh
	num    uint32
	mx     sync.Mutex
	in     chan core.RadioPacket
	closed bool
	util   float32
}

var _ core.Radio = (*Radio)(nil)

func (r *Radio) Send(_ context.Context, to uint32, payload []byte) error {
	if len(payload) > core.MaxDirect {
		return ErrTooLarge
	}
	if r.isClosed() {
		return ErrClosed
	}
	r.mesh.mx.Lock()
	dst, ok := r.mesh.radios[to]
	r.mesh.mx.Unlock()
	if !ok {
		return ErrUnknownNode
	}
	r.mesh.deliver(core.RadioPacket{From: r.num, To: to, Hops: 0, Payload: payload}, dst)
	return nil
}

func (r *Radio) Broadcast(_ context.Context, channel uint32, _ uint32, payload []byte) error {
	if len(payload) > core.MaxBroadcast {
		return ErrTooLarge
	}
	if r.isClosed() {
		return ErrClosed
	}
	r.mesh.mx.Lock()
	dsts := make([]*Radio, 0, len(r.mesh.radios))
	for num, dst := range r.mesh.radios {
		if num != r.num {
			dsts = append(dsts, dst)
		}
	}
	r.mesh.mx.Unlock()

	for _, dst := range dsts {
		r.mesh.deliver(core.RadioPacket{
			From: r.num, To: core.BroadcastAddr, Channel: channel, Hops: 0, Payload: payload,
		}, dst)
	}
	return nil
}

func (r *Radio) Receive() <-chan core.RadioPacket { return r.in }

func (r *Radio) OwnNodeNum() uint32 { return r.num }

func (r *Radio) ChannelUtilization() float32 {
	r.mx.Lock()
	defer r.mx.Unlock()
	return r.util
}

// SetChannelUtilization fakes the airtime the board reports.
func (r *Radio) SetChannelUtilization(u float32) {
	r.mx.Lock()
	defer r.mx.Unlock()
	r.util = u
}

func (r *Radio) Close() error {
	r.mx.Lock()
	defer r.mx.Unlock()
	if !r.closed {
		r.closed = true
		close(r.in)
	}
	return nil
}

func (r *Radio) isClosed() bool {
	r.mx.Lock()
	defer r.mx.Unlock()
	return r.closed
}

func (r *Radio) push(pkt core.RadioPacket) {
	r.mx.Lock()
	defer r.mx.Unlock()
	if r.closed {
		return
	}
	select {
	case r.in <- pkt:
	default: // a full queue drops, like a busy board
	}
}
