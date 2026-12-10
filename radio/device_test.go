// Copyright 2026 Vadim Filin
// SPDX-License-Identifier: AGPL-3.0-or-later

package radio

import (
	"bytes"
	"context"
	"errors"
	"net"
	"testing"
	"time"

	mpb "buf.build/gen/go/meshtastic/protobufs/protocolbuffers/go/meshtastic"
	"github.com/Warp-net/meshrelay/core"
	"google.golang.org/protobuf/proto"
)

const (
	ownNode   = 0x0a0a0a0a
	knownNode = 0x0b0b0b0b
	newNode   = 0x0c0c0c0c
)

func TestFrameReaderSkipsLogs(t *testing.T) {
	var buf bytes.Buffer
	buf.WriteString("INFO | boot\r\n")
	buf.Write([]byte{start1, start1}) // a false start
	if err := writeFrame(&buf, []byte("one")); err != nil {
		t.Fatal(err)
	}
	buf.Write([]byte{start1, start2, 0xff, 0xff}) // corrupted length
	buf.WriteString("DEBUG | tick\n")
	if err := writeFrame(&buf, []byte("two")); err != nil {
		t.Fatal(err)
	}

	var logs []string
	fr := newFrameReader(&buf, func(s string) { logs = append(logs, s) })
	for _, want := range []string{"one", "two"} {
		got, err := fr.next()
		if err != nil || string(got) != want {
			t.Fatalf("got %q, %v; want %q", got, err, want)
		}
	}
	if len(logs) == 0 || logs[0] != "INFO | boot" {
		t.Errorf("logs %q", logs)
	}
}

// firmware is the board's side of the stream API.
type firmware struct {
	t    *testing.T
	conn net.Conn
	fr   *frameReader
}

func (f *firmware) recv() *mpb.ToRadio {
	f.t.Helper()
	_ = f.conn.SetReadDeadline(time.Now().Add(5 * time.Second))
	b, err := f.fr.next()
	if err != nil {
		f.t.Fatalf("firmware: read: %v", err)
	}
	var m mpb.ToRadio
	if err := proto.Unmarshal(b, &m); err != nil {
		f.t.Fatal(err)
	}
	return &m
}

func (f *firmware) send(m *mpb.FromRadio) {
	f.t.Helper()
	b, err := proto.Marshal(m)
	if err != nil {
		f.t.Fatal(err)
	}
	if err := writeFrame(f.conn, b); err != nil {
		f.t.Fatalf("firmware: write: %v", err)
	}
}

func (f *firmware) packet(p *mpb.MeshPacket) {
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_Packet{Packet: p}})
}

func (f *firmware) configure() {
	want := f.recv().GetWantConfigId()
	if want == 0 {
		f.t.Fatal("firmware: expected want_config_id")
	}
	util := float32(3.5)
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_MyInfo{MyInfo: &mpb.MyNodeInfo{MyNodeNum: ownNode}}})
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_NodeInfo{NodeInfo: &mpb.NodeInfo{
		Num: ownNode, DeviceMetrics: &mpb.DeviceMetrics{ChannelUtilization: &util},
	}}})
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_NodeInfo{NodeInfo: &mpb.NodeInfo{
		Num: knownNode, User: &mpb.User{PublicKey: bytes.Repeat([]byte{7}, 32)},
	}}})
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_Config{Config: &mpb.Config{
		PayloadVariant: &mpb.Config_Lora{Lora: &mpb.Config_LoRaConfig{HopLimit: 5}},
	}}})
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_Channel{Channel: &mpb.Channel{
		Index: 0, Role: mpb.Channel_PRIMARY, Settings: &mpb.ChannelSettings{Name: ""},
	}}})
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_Channel{Channel: &mpb.Channel{
		Index: 1, Role: mpb.Channel_SECONDARY, Settings: &mpb.ChannelSettings{Name: "warpnet"},
	}}})
	f.send(&mpb.FromRadio{PayloadVariant: &mpb.FromRadio_ConfigCompleteId{ConfigCompleteId: want}})
}

func connect(t *testing.T) (*Device, *firmware) {
	t.Helper()
	client, board := net.Pipe()
	fw := &firmware{t: t, conn: board, fr: newFrameReader(board, nil)}
	done := make(chan struct{})
	go func() {
		defer close(done)
		fw.configure()
	}()
	d, err := NewDevice(context.Background(), client, false)
	if err != nil {
		t.Fatal(err)
	}
	<-done
	t.Cleanup(func() {
		go func() { // drain the disconnect request
			_, _ = fw.fr.next()
		}()
		_ = d.Close()
		_ = board.Close()
	})
	return d, fw
}

func TestDeviceHandshake(t *testing.T) {
	d, _ := connect(t)
	if d.OwnNodeNum() != ownNode {
		t.Errorf("node %x", d.OwnNodeNum())
	}
	if d.ChannelUtilization() != 3.5 {
		t.Errorf("utilization %v", d.ChannelUtilization())
	}
	if d.defaultHops() != 5 {
		t.Errorf("hop limit %d", d.defaultHops())
	}
	if name, ok := d.ChannelName(1); !ok || name != "warpnet" {
		t.Errorf("channel 1 = %q, %t", name, ok)
	}
	if _, ok := d.ChannelName(3); ok {
		t.Error("channel 3 is not on the board")
	}
}

func TestDeviceSend(t *testing.T) {
	d, fw := connect(t)
	ctx := context.Background()

	errc := make(chan error, 1)
	go func() { errc <- d.Send(ctx, knownNode, []byte("punch")) }()
	p := fw.recv().GetPacket()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if p.GetTo() != knownNode || !p.GetWantAck() || !p.GetPkiEncrypted() || len(p.GetPublicKey()) != 32 {
		t.Errorf("direct packet %+v", p)
	}
	if p.GetDecoded().GetPortnum() != mpb.PortNum_PRIVATE_APP || string(p.GetDecoded().GetPayload()) != "punch" {
		t.Errorf("data %+v", p.GetDecoded())
	}
	if p.GetHopLimit() != 5 {
		t.Errorf("hop limit %d", p.GetHopLimit())
	}

	if err := d.Send(ctx, newNode, []byte("punch")); !errors.Is(err, ErrNoPublicKey) {
		t.Errorf("unknown key: %v", err)
	}

	go func() { errc <- d.Broadcast(ctx, 1, 2, []byte("hello")) }()
	p = fw.recv().GetPacket()
	if err := <-errc; err != nil {
		t.Fatal(err)
	}
	if p.GetTo() != core.BroadcastAddr || p.GetChannel() != 1 || p.GetHopLimit() != 2 || p.GetWantAck() {
		t.Errorf("broadcast %+v", p)
	}

	if err := d.Broadcast(ctx, 3, 0, []byte("hello")); !errors.Is(err, ErrChannel) {
		t.Errorf("disabled channel: %v", err)
	}
	if err := d.Send(ctx, knownNode, make([]byte, 220)); !errors.Is(err, ErrTooLarge) {
		t.Errorf("large payload: %v", err)
	}
}

func TestDeviceReceive(t *testing.T) {
	d, fw := connect(t)

	// A new node's NodeInfo makes direct messages to it possible.
	user, _ := proto.Marshal(&mpb.User{PublicKey: bytes.Repeat([]byte{9}, 32)})
	fw.packet(&mpb.MeshPacket{From: newNode, To: core.BroadcastAddr, PayloadVariant: &mpb.MeshPacket_Decoded{
		Decoded: &mpb.Data{Portnum: mpb.PortNum_NODEINFO_APP, Payload: user},
	}})
	// Telemetry of the own node updates the channel load.
	util := float32(31)
	tel, _ := proto.Marshal(&mpb.Telemetry{Variant: &mpb.Telemetry_DeviceMetrics{
		DeviceMetrics: &mpb.DeviceMetrics{ChannelUtilization: &util},
	}})
	fw.packet(&mpb.MeshPacket{From: ownNode, To: core.BroadcastAddr, PayloadVariant: &mpb.MeshPacket_Decoded{
		Decoded: &mpb.Data{Portnum: mpb.PortNum_TELEMETRY_APP, Payload: tel},
	}})
	// Another application on another port stays out.
	fw.packet(&mpb.MeshPacket{From: knownNode, To: ownNode, PayloadVariant: &mpb.MeshPacket_Decoded{
		Decoded: &mpb.Data{Portnum: mpb.PortNum_TEXT_MESSAGE_APP, Payload: []byte("hi")},
	}})
	fw.packet(&mpb.MeshPacket{
		From: knownNode, To: core.BroadcastAddr, Channel: 1, HopStart: 3, HopLimit: 1,
		PayloadVariant: &mpb.MeshPacket_Decoded{Decoded: &mpb.Data{Portnum: mpb.PortNum_PRIVATE_APP, Payload: []byte("hello")}},
	})

	select {
	case pkt := <-d.Receive():
		if pkt.From != knownNode || !pkt.IsBroadcast() || pkt.Channel != 1 || pkt.Hops != 2 || string(pkt.Payload) != "hello" {
			t.Errorf("packet %+v", pkt)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no packet")
	}
	if _, ok := d.publicKey(newNode); !ok {
		t.Error("NodeInfo key not remembered")
	}
	if d.ChannelUtilization() != 31 {
		t.Errorf("utilization %v", d.ChannelUtilization())
	}
}
