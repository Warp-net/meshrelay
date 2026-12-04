// Copyright 2026 Vadim Filin
// SPDX-License-Identifier: AGPL-3.0-or-later

package p2p

import (
	"bytes"
	"crypto/rand"
	"testing"

	"github.com/libp2p/go-libp2p/core/crypto"
	"github.com/libp2p/go-libp2p/core/host"
	"github.com/libp2p/go-libp2p/core/peer"
)

// A go-libp2p host is passed to the service as it is.
var _ Host = host.Host(nil)

func TestPubKey(t *testing.T) {
	_, pub, err := crypto.GenerateEd25519Key(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	id, err := peer.IDFromPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := pub.Raw()
	k := FromIDToPubKey(id)
	if !bytes.Equal(k, raw) {
		t.Fatalf("key %x", k)
	}
	if got, err := IDFromPublicKey(k); err != nil || got != id {
		t.Errorf("ID %s, %v", got, err)
	}
	rsa, err := peer.Decode("QmcgpsyWgH8Y8ajJz1Cu72KnS5uo2Aa2LpzU7kinSupNKC")
	if err != nil {
		t.Fatal(err)
	}
	if k := FromIDToPubKey(rsa); k != nil {
		t.Errorf("a non-ed25519 ID gave a key %x", k)
	}
}

func TestIsRelayMultiaddress(t *testing.T) {
	relay, _ := NewMultiaddr("/ip4/93.184.215.14/tcp/4001/p2p/QmcgpsyWgH8Y8ajJz1Cu72KnS5uo2Aa2LpzU7kinSupNKC/p2p-circuit")
	direct, _ := NewMultiaddr("/ip4/93.184.215.14/tcp/4001")
	if !IsRelayMultiaddress(relay) || IsRelayMultiaddress(direct) {
		t.Error("relay address not told apart")
	}
}
