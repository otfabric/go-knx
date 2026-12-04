// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/internal/leak"
	"github.com/otfabric/go-knx/knxnetip"
)

// C5 per source: a source holds at most an eighth of the connect
// decisions over UDP (at least one). Its next CONNECT_REQUEST is refused
// with E_NO_MORE_CONNECTIONS at once, without asking the
// ConnectAuthorizer, while a request from another source, read by the
// read loop, is still asked about. The requests of the held source come
// from addresses a test cannot bind (10.0.0.1), so they are handed to the
// server as the read loop hands a datagram; their answers go to the
// control endpoint they name, the test's socket.
func TestConnectDecisionShareOfOneSource(t *testing.T) {
	leak.Check(t)
	release := make(chan struct{})
	entered := make(chan netip.AddrPort, 16)
	var asked atomic.Int32
	s, err := New(WithListenAddr("127.0.0.1:0"), WithDiscovery(false),
		WithTunnelAddresses(knx.MustParseIndividualAddress("1.1.10"), knx.MustParseIndividualAddress("1.1.11")),
		WithConnectAuthorizer(func(ctx context.Context, req ConnectRequest) error {
			asked.Add(1)
			entered <- req.Remote
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	const wait = 2 * time.Second
	recv := func(what string) netip.AddrPort {
		t.Helper()
		select {
		case a := <-entered:
			return a
		case <-time.After(wait):
			t.Fatalf("timed out waiting for %s", what)
			return netip.AddrPort{}
		}
	}
	held := fakeknx.Listen(t)
	request := func(p *fakeknx.Peer) *knxnetip.ConnectRequest {
		return &knxnetip.ConnectRequest{Control: p.HPAI(), Data: p.HPAI(), CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)}
	}
	forged := netip.MustParseAddrPort("10.0.0.1:3671")
	share := max(1, MaxConnectDecisions/8)
	for i := range share {
		s.handle(peer{addr: netip.AddrPortFrom(forged.Addr(), forged.Port()+uint16(i))}, request(held))
		if a := recv("a decision"); a.Addr() != forged.Addr() {
			t.Fatalf("asked about %s", a)
		}
	}
	begun := time.Now()
	s.handle(peer{addr: netip.AddrPortFrom(forged.Addr(), 4000)}, request(held))
	if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](held, wait); resp.Status != knxnetip.StatusNoMoreConnections {
		t.Fatalf("the source's request past its share: %s, want %s", resp.Status, knxnetip.StatusNoMoreConnections)
	}
	if d := time.Since(begun); d >= wait {
		t.Fatalf("the refusal took %v", d)
	}
	if n := int(asked.Load()); n != share {
		t.Fatalf("the ConnectAuthorizer was asked %d times, want %d", n, share)
	}

	// Another source, through the read loop, is still asked about.
	other := fakeknx.Listen(t)
	other.Send(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.Addr().Port()), request(other))
	if a := recv("the other source's decision"); a != other.Addr() {
		t.Fatalf("asked about %s, want %s", a, other.Addr())
	}
	close(release)
	if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](other, wait); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("the other source's connect: %s", resp.Status)
	}
}

// C5: with every connect decision over UDP taken, by 8 sources, the next
// CONNECT_REQUEST, from a ninth, is refused with E_NO_MORE_CONNECTIONS at
// once, without asking the ConnectAuthorizer; the read loop serves
// meanwhile, and once the decisions return the next request is asked
// again. The sources are forged as in TestConnectDecisionShareOfOneSource.
func TestConnectDecisionBudget(t *testing.T) {
	leak.Check(t)
	release := make(chan struct{})
	entered := make(chan netip.AddrPort, 16)
	var asked atomic.Int32
	var hold atomic.Bool
	hold.Store(true)
	s, err := New(WithListenAddr("127.0.0.1:0"), WithDiscovery(false),
		WithTunnelAddresses(knx.MustParseIndividualAddress("1.1.10"), knx.MustParseIndividualAddress("1.1.11")),
		WithConnectAuthorizer(func(ctx context.Context, req ConnectRequest) error {
			asked.Add(1)
			if !hold.Load() {
				return nil
			}
			entered <- req.Remote
			select {
			case <-release:
			case <-ctx.Done():
			}
			return nil
		}))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { s.Close() })
	t.Cleanup(func() {
		select {
		case <-release:
		default:
			close(release)
		}
	})
	const wait = 2 * time.Second
	// Each request names a socket of its own for the answer: requests
	// from the same endpoints would replace each other's connection.
	peers := make([]*fakeknx.Peer, MaxConnectDecisions+1)
	for i := range peers {
		peers[i] = fakeknx.Listen(t)
	}
	request := func(i int) *knxnetip.ConnectRequest {
		return &knxnetip.ConnectRequest{Control: peers[i].HPAI(), Data: peers[i].HPAI(), CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)}
	}
	from := func(i int) peer {
		return peer{addr: netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(i + 1)}), 3671)}
	}
	for i := range MaxConnectDecisions {
		s.handle(from(i), request(i))
		select {
		case <-entered:
		case <-time.After(wait):
			t.Fatal("timed out waiting for a decision")
		}
	}
	begun := time.Now()
	s.handle(from(MaxConnectDecisions), request(MaxConnectDecisions))
	if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](peers[MaxConnectDecisions], wait); resp.Status != knxnetip.StatusNoMoreConnections {
		t.Fatalf("connect with every decision taken: %s, want %s", resp.Status, knxnetip.StatusNoMoreConnections)
	}
	if d := time.Since(begun); d >= wait {
		t.Fatalf("the refusal took %v", d)
	}
	if n := asked.Load(); n != MaxConnectDecisions {
		t.Fatalf("the ConnectAuthorizer was asked %d times, want %d", n, MaxConnectDecisions)
	}
	// The read loop answers a description meanwhile.
	describer := fakeknx.Listen(t)
	describer.Send(netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), s.Addr().Port()), &knxnetip.DescriptionRequest{Control: describer.HPAI()})
	fakeknx.Expect[*knxnetip.DescriptionResponse](describer, wait)

	// The decisions return: two get the server's two tunnelling addresses,
	// the others E_NO_MORE_CONNECTIONS; the budget is free again.
	close(release)
	granted := 0
	for _, p := range peers[:MaxConnectDecisions] {
		if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](p, wait); resp.Status == knxnetip.StatusNoError {
			granted++
		}
	}
	if granted != 2 {
		t.Fatalf("%d connections granted, want 2", granted)
	}
	hold.Store(false)
	before := asked.Load()
	s.handle(from(MaxConnectDecisions), request(MaxConnectDecisions))
	if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](peers[MaxConnectDecisions], wait); resp.Status != knxnetip.StatusNoMoreConnections || asked.Load() != before+1 {
		t.Fatalf("connect after the decisions: %s, asked %d times more", resp.Status, asked.Load()-before)
	}
}

// TestSourceOf: IPv4 addresses count each, IPv4 in IPv6 as IPv4, IPv6 by
// its /64.
func TestSourceOf(t *testing.T) {
	for in, want := range map[string]string{
		"10.0.0.1:3671":               "10.0.0.1/32",
		"[::ffff:10.0.0.1]:3671":      "10.0.0.1/32",
		"[2001:db8:1:2:3:4:5:6]:3671": "2001:db8:1:2::/64",
		"[fe80::1%eth0]:3671":         "fe80::/64",
		"[2001:db8:1:2:ffff::1]:1":    "2001:db8:1:2::/64",
		"[2001:db8:1:3::1]:1":         "2001:db8:1:3::/64",
	} {
		if got := sourceOf(netip.MustParseAddrPort(in)); got.String() != want {
			t.Errorf("sourceOf(%s) = %s, want %s", in, got, want)
		}
	}
	if got := sourceOf(netip.AddrPort{}); got.IsValid() {
		t.Errorf("sourceOf of no address = %s", got)
	}
}
