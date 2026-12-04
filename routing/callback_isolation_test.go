// SPDX-License-Identifier: MIT

package routing_test

import (
	"net"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/routing"
)

type decodeMetrics struct {
	knx.NopMetrics
	armed   atomic.Bool
	goexit  bool
	entered chan struct{}
	release chan struct{}
}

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
	t.Cleanup(func() { close(m.release) })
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
	c, _ := routingReader(t, false)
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
}
