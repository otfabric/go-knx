// SPDX-License-Identifier: MIT

package routing_test

import (
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/internal/report"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/routing"
)

type decodeMetrics struct {
	knx.NopMetrics
	armed   atomic.Bool
	goexit  bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

// unblock releases the blocked method, once.
func (m *decodeMetrics) unblock() { m.once.Do(func() { close(m.release) }) }

func (m *decodeMetrics) OnDecodeError(net.Addr, error) {
	if !m.armed.Load() {
		return
	}
	select {
	case m.entered <- struct{}{}:
	default:
	}
	if m.goexit {
		m.armed.Store(false)
		runtime.Goexit()
	}
	<-m.release
}

func routingReader(t *testing.T, goexit bool) (*routing.Conn, *decodeMetrics) {
	m := &decodeMetrics{goexit: goexit, entered: make(chan struct{}, 1), release: make(chan struct{})}
	c, _, _, local := listen(t, routing.WithMetrics(m))
	t.Cleanup(m.unblock)
	m.armed.Store(true)
	// An undecodable datagram.
	fakeknx.Listen(t).SendRaw(local, []byte{1, 2, 3})
	select {
	case <-m.entered:
	case <-time.After(wait):
		t.Fatal("metrics not called")
	}
	fakeknx.Listen(t).Send(local, &knxnetip.RoutingIndication{CEMI: encoded(t, frame(1))})
	return c, m
}

// C1: the reader runs no application code: while a metrics method
// blocks, routing indications are received.
func TestReaderRunsNoMetrics(t *testing.T) {
	c, _ := routingReader(t, false)
	receive(t, c)
}

// C6: a metrics method that calls runtime.Goexit does not end the reader.
func TestReaderSurvivesGoexit(t *testing.T) {
	c, _ := routingReader(t, true)
	receive(t, c)
}

// C11: Close does not wait for a metrics method that does not return: it
// is abandoned and counted.
func TestCloseAbandonsMetrics(t *testing.T) {
	c, m := routingReader(t, false)
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return while a metrics method blocks")
	}
	if n := c.Stats().Abandoned; n != 1 {
		t.Errorf("Stats().Abandoned = %d, want 1", n)
	}
	// The gauge falls once the method returned; the total stays.
	m.unblock()
	eventually(t, "the abandoned method to return", func() bool { return c.Stats().Abandoned == 0 })
	if n := c.Stats().AbandonedTotal; n != 1 {
		t.Errorf("Stats().AbandonedTotal = %d after the method returned, want 1 still", n)
	}
}

// sentMetrics blocks in OnFrameSent while armed, until released, and
// records the addresses of OnDropped "reports".
type sentMetrics struct {
	knx.NopMetrics
	armed   atomic.Bool
	release chan struct{}
	mu      sync.Mutex
	at      []net.Addr
}

func (m *sentMetrics) OnFrameSent(net.Addr, uint16, int) {
	if m.armed.Load() {
		<-m.release
	}
}

func (m *sentMetrics) OnDropped(a net.Addr, reason string) {
	if reason != "reports" {
		return
	}
	m.mu.Lock()
	m.at = append(m.at, a)
	m.mu.Unlock()
}

// The reports the reporter drops are announced through OnDropped
// "reports" for the multicast group.
func TestReportsDroppedForGroup(t *testing.T) {
	m := &sentMetrics{release: make(chan struct{})}
	c, _, g, _ := listen(t, routing.WithMetrics(m), routing.WithRate(0))
	m.armed.Store(true)
	for i := 0; c.Stats().ReportsDropped == 0; i++ {
		if i == 4*report.Queue {
			t.Fatalf("no report dropped after %d sends", i)
		}
		if err := c.Send(ctx(t), frame(byte(i))); err != nil {
			t.Fatal(err)
		}
	}
	m.armed.Store(false)
	close(m.release)
	c.Close()
	m.mu.Lock()
	defer m.mu.Unlock()
	want := net.UDPAddrFromAddrPort(g)
	if len(m.at) != 1 || m.at[0].String() != want.String() {
		t.Fatalf("OnDropped reports for %v, want [%v]", m.at, want)
	}
}
