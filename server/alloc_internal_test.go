// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/knxnetip"
)

// discardConn is a net.Conn that takes every write.
type discardConn struct{ net.Conn }

func (discardConn) Write(b []byte) (int, error)      { return len(b), nil }
func (discardConn) SetWriteDeadline(time.Time) error { return nil }
func (discardConn) Close() error                     { return nil }

// requestAllocs returns the allocations of one TUNNELLING_REQUEST with a
// group write over TCP (no acknowledgement to send), from the server
// taking it to the L_Data.con queued: the sequence check, the decision
// points, the distribution to a second connection and the confirmation.
// No sender runs, so nothing else allocates meanwhile.
func requestAllocs(t *testing.T, opts ...Option) float64 {
	t.Helper()
	s, err := New(append([]Option{WithQueueSize(1 << 16), WithTunnelAddresses(knx.MustParseIndividualAddress("1.1.10"), knx.MustParseIndividualAddress("1.1.11"))}, opts...)...)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	peerOf := func(port uint16) peer {
		cctx, cancel := context.WithCancel(s.ctx)
		t.Cleanup(cancel)
		ap := netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), port)
		return peer{addr: ap, tcp: &tcpConn{s: s, c: discardConn{}, remote: ap, ctx: cctx, cancel: cancel}}
	}
	p, q := peerOf(40001), peerOf(40002)
	s.mu.Lock()
	c := s.newConn(KindTunnel, 1, knx.MustParseIndividualAddress("1.1.10"), p.addr, p.addr, p)
	other := s.newConn(KindTunnel, 2, knx.MustParseIndividualAddress("1.1.11"), q.addr, q.addr, q)
	s.conns[1], s.conns[2] = c, other
	s.mu.Unlock()
	tpdu, err := apdu.GroupValueWrite(apdu.GroupValue{Small: true, Data: []byte{1}})
	if err != nil {
		t.Fatal(err)
	}
	b, err := cemi.Marshal(cemi.NewGroupFrame(cemi.LDataReq, 0, knx.MustParseGroupAddress("1/2/3"), knx.PriorityLow, tpdu))
	if err != nil {
		t.Fatal(err)
	}
	var seq uint8
	allocs := testing.AllocsPerRun(200, func() {
		s.handle(p, &knxnetip.TunnellingRequest{Channel: 1, Seq: seq, CEMI: b})
		seq++
	})
	// Every request was taken: one L_Data.con queued for c, one
	// indication for other, per run (and the warm-up).
	if len(c.queue) != 201 || len(other.queue) != 201 {
		t.Fatalf("queued %d and %d, want 201 each", len(c.queue), len(other.queue))
	}
	return allocs
}

// TestRequestAllocationBudgetUnset pins the allocations of a tunnelled
// telegram with nothing configured (no metrics, decision points, events
// or taps): 8 on go1.27.4 darwin/arm64, among them the decoded frame, the
// copy for the confirmation, the encoded indication and confirmation, and
// the TUNNELLING_REQUEST the test builds. v0.16.0 took 9 on the same
// path, 2 of them for the address of a metrics call that was never made.
// A metric, an observation or a decision point that is not set must not
// add to it.
func TestRequestAllocationBudgetUnset(t *testing.T) {
	const budget = 8
	if got := requestAllocs(t); got > budget {
		t.Fatalf("%v allocations per tunnelled telegram with nothing configured, budget %d", got, budget)
	} else {
		t.Logf("%v allocations per tunnelled telegram with nothing configured", got)
	}
}

// TestRequestAllocationsConfigured reports what metrics and a telegram
// decision point add, as a check that the measurement sees them.
func TestRequestAllocationsConfigured(t *testing.T) {
	unset := requestAllocs(t)
	decided := requestAllocs(t, WithTelegramAuthorizer(func(context.Context, TelegramRequest) error { return nil }))
	if decided <= unset {
		t.Fatalf("a telegram decision point adds no allocation (%v, unset %v): the measurement does not see it", decided, unset)
	}
	t.Logf("unset %v, with a TelegramAuthorizer %v", unset, decided)
}
