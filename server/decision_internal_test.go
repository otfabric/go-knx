// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"errors"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/knxnetip"
)

// recorder counts the events of a server.
func recorder(kinds map[EventKind]int) Option {
	return WithEvents(func(e Event) { kinds[e.Kind]++ })
}

// TestEndSessionOnce: a UDP session ended twice (the janitor and Close,
// or a SESSION_STATUS close) is reported once.
func TestEndSessionOnce(t *testing.T) {
	kinds := map[EventKind]int{}
	s, err := New(recorder(kinds))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	us := &udpSession{id: 7, ctrl: netip.MustParseAddrPort("127.0.0.1:40001")}
	s.mu.Lock()
	s.usessions[us.id] = us
	s.mu.Unlock()
	s.endSession(us, nil)
	s.endSession(us, nil)
	if kinds[EventSessionEnded] != 1 {
		t.Fatalf("%d session ends reported, want 1", kinds[EventSessionEnded])
	}
}

// TestDisconnectOnce: a connection ended twice (CloseConnection racing
// the heartbeat timeout) is removed and reported once.
func TestDisconnectOnce(t *testing.T) {
	kinds := map[EventKind]int{}
	s, err := New(recorder(kinds), WithTunnelAddresses(knx.MustParseIndividualAddress("1.1.10")))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	ap := netip.MustParseAddrPort("127.0.0.1:40001")
	s.mu.Lock()
	c := s.newConn(KindTunnel, 1, knx.MustParseIndividualAddress("1.1.10"), ap, ap, peer{addr: ap})
	s.conns[1] = c
	s.mu.Unlock()
	if !s.disconnect(c, false, ReasonHeartbeat, nil) {
		t.Fatal("the first disconnect did not remove the connection")
	}
	if s.disconnect(c, false, ReasonCloseConnection, nil) {
		t.Fatal("the second disconnect removed the connection again")
	}
	if kinds[EventDisconnected] != 1 {
		t.Fatalf("%d disconnects reported, want 1", kinds[EventDisconnected])
	}
}

// TestAcceptAfterClose: a TCP connection accepted while the server closes
// is closed, and the accept loop ends.
func TestAcceptAfterClose(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	ln, err := net.ListenTCP("tcp4", &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp4", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	accepted := false
	s.wg.Add(1)
	go s.runAcceptLoop(func() (*net.TCPConn, error) {
		if accepted {
			return nil, net.ErrClosed
		}
		accepted = true
		return ln.AcceptTCP()
	})
	s.wg.Wait()
	_ = client.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := client.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("read from the accepted connection: %v, want EOF", err)
	}
}

var errWriteFailed = errors.New("write failed")

// failConn is a net.Conn whose writes fail.
type failConn struct{ discardConn }

func (failConn) Write([]byte) (int, error) { return 0, errWriteFailed }

// TestTCPWriteErrorIsCause: a TCP connection whose write fails is closed,
// and the failure is why it ended.
func TestTCPWriteErrorIsCause(t *testing.T) {
	s, err := New()
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	cctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	tc := &tcpConn{s: s, c: failConn{}, ctx: cctx, cancel: cancel}
	tc.write(&knxnetip.ConnectionStateResponse{Channel: 1})
	if cctx.Err() == nil {
		t.Fatal("the connection was not closed")
	}
	if err := tc.endCause(io.EOF); !errors.Is(err, errWriteFailed) {
		t.Fatalf("cause %v, want the write's error", err)
	}
}
