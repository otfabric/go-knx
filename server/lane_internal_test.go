// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync"
	"testing"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/internal/leak"
)

// The budget of the routing lanes: with the 16 running, a lane of a
// source that has its share is refused, one of a source with less waits
// (pending) on its own places and is refused past them, and past 16
// pending lanes a further one is refused; released, every telegram that
// was taken is decided.
func TestLaneBudget(t *testing.T) {
	leak.Check(t)
	release := make(chan struct{})
	decided := make(chan netip.AddrPort, 256)
	s, err := New(WithTelegramAuthorizer(func(ctx context.Context, req TelegramRequest) error {
		<-release
		decided <- req.Remote
		return nil
	}))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	tpdu, _ := apdu.GroupValueWrite(apdu.GroupValue{Small: true, Data: []byte{1}})
	ld := cemi.NewGroupFrame(cemi.LDataInd, knx.MustParseIndividualAddress("2.2.2"), knx.MustParseGroupAddress("1/2/3"), knx.PriorityLow, tpdu)
	offer := func(a, b, port byte) error {
		from := netip.AddrPortFrom(netip.AddrFrom4([4]byte{10, 0, a, b}), uint16(port))
		s.lmu.Lock()
		l := s.routes[from]
		s.lmu.Unlock()
		if l == nil {
			l = &lane{src: sourceOf(from), routing: true, from: from}
		}
		queued, err := s.offLoop(l, laneJob{p: peer{addr: from}, ld: ld.Clone()})
		if err == nil && !queued {
			t.Fatal("a telegram with a decision was not put on a lane")
		}
		return err
	}
	taken := 0
	// 8 sources with their share of 2 lanes each: the 16 run.
	for b := range byte(8) {
		for port := range byte(2) {
			if err := offer(0, b, port); err != nil {
				t.Fatalf("lane %d of source %d: %v", port, b, err)
			}
			taken++
		}
	}
	if err := offer(0, 0, 9); !errors.Is(err, errTelegramLanesBusy) {
		t.Fatalf("a third lane of a source with its share, the 16 running: %v", err)
	}
	// A source with less than its share waits on its own places.
	for range laneWaiting + 1 {
		if err := offer(1, 0, 0); err != nil {
			t.Fatalf("a pending lane: %v", err)
		}
		taken++
	}
	if err := offer(1, 0, 0); !errors.Is(err, errLaneFull) {
		t.Fatalf("past a pending lane's places: %v", err)
	}
	// 15 more pending lanes, then none.
	for b := range byte(15) {
		if err := offer(2, b, 0); err != nil {
			t.Fatalf("pending lane %d: %v", b, err)
		}
		taken++
	}
	if err := offer(3, 0, 0); !errors.Is(err, errTelegramLanesBusy) {
		t.Fatalf("past 16 pending lanes: %v", err)
	}
	close(release)
	for range taken {
		<-decided
	}
	s.Close() // waits for the lanes
	s.lmu.Lock()
	defer s.lmu.Unlock()
	if b := s.routingLanes; len(b.pending) != 0 || len(b.by) != 0 {
		t.Fatalf("after the decisions: %d pending, sources %v", len(b.pending), b.by)
	}
}

// dropRecorder counts OnDropped by reason.
type dropRecorder struct {
	knx.NopMetrics
	mu      sync.Mutex
	dropped map[string]int
}

func (m *dropRecorder) OnDropped(_ net.Addr, reason string) {
	m.mu.Lock()
	m.dropped[reason]++
	m.mu.Unlock()
}

// The repetitions of the server's device's answers are distributed on the
// server's own lane, which takes laneWaiting behind the one running; a
// further one is dropped and counted (repetitions).
func TestRepetitionsOnTheOwnLane(t *testing.T) {
	m := &dropRecorder{dropped: map[string]int{}}
	s, err := New(WithMetrics(m))
	if err != nil {
		t.Fatal(err)
	}
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	s.Subscribe(func(Telegram) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
	})
	defer s.Close()
	defer close(release)
	tpdu := apdu.TPDU{TPCI: apdu.TPCI{Kind: apdu.TDataConnected}, APCI: apdu.DeviceDescriptorReadService}.Bytes()
	f := cemi.NewIndividualFrame(cemi.LDataInd, knx.MustParseIndividualAddress("15.15.0"), knx.MustParseIndividualAddress("1.1.10"), knx.PrioritySystem, tpdu)
	s.repeated(f.Clone())
	<-entered
	for range laneWaiting + 1 {
		s.repeated(f.Clone())
	}
	m.mu.Lock()
	n := m.dropped["repetitions"]
	m.mu.Unlock()
	if n != 1 {
		t.Fatalf("%d repetitions dropped, want 1", n)
	}
}
