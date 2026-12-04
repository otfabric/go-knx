// SPDX-License-Identifier: MIT

package server_test

// The ConnectAuthorizer over UDP runs off the read loop, within a budget
// and a deadline: rows C1, C5 and C7 of TESTING.md. Every wait is for an
// event, under a bound (wait) that only a defect reaches.

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/internal/leak"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/server"
)

// heldDecisions is a ConnectAuthorizer that allows at once until hold is
// set, and then waits for release (or its context) after reporting each
// request on entered.
type heldDecisions struct {
	hold    atomic.Bool
	asked   atomic.Int32
	entered chan server.ConnectRequest
	release chan struct{}
}

func newHeldDecisions() *heldDecisions {
	return &heldDecisions{entered: make(chan server.ConnectRequest, 64), release: make(chan struct{})}
}

func (h *heldDecisions) decide(ctx context.Context, req server.ConnectRequest) error {
	h.asked.Add(1)
	if !h.hold.Load() {
		return nil
	}
	h.entered <- req
	select {
	case <-h.release:
	case <-ctx.Done():
	}
	return nil
}

// releaseAtEnd releases the held decisions before the server's Close
// (cleanups run last registered first).
func (h *heldDecisions) releaseAtEnd(t *testing.T) {
	t.Cleanup(func() {
		select {
		case <-h.release:
		default:
			close(h.release)
		}
	})
}

// C1: while a connect decision over UDP waits, an established tunnel's
// telegrams are acknowledged and confirmed, its heartbeat is answered,
// and so is a description request; the connect is answered when the
// decision returns.
func TestConnectDecisionKeepsTunnelsServed(t *testing.T) {
	leak.Check(t)
	h := newHeldDecisions()
	s, _ := start(t, server.WithConnectAuthorizer(h.decide))
	h.releaseAtEnd(t)
	a := dialRaw(t, s)

	h.hold.Store(true)
	b := newRaw(t, s)
	b.p.Send(b.srv, &knxnetip.ConnectRequest{Control: b.p.HPAI(), Data: b.p.HPAI(), CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)})
	recv(t, h.entered, "the decision")

	for seq := range uint8(3) {
		a.request(seq, write(ga, seq))
		if _, d := fakeknx.Expect[*knxnetip.TunnellingAck](a.p, wait); d.Msg.(*knxnetip.TunnellingAck).Seq != seq {
			t.Fatalf("ack %+v, want sequence %d", d.Msg, seq)
		}
		if !a.confirmed(nil) {
			t.Fatalf("telegram %d refused while a connect is decided", seq)
		}
	}
	a.p.Send(a.srv, &knxnetip.ConnectionStateRequest{Channel: a.ch, Control: a.p.HPAI()})
	if resp, _ := fakeknx.Expect[*knxnetip.ConnectionStateResponse](a.p, wait); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("heartbeat: %s", resp.Status)
	}
	if friendlyName(t, s) == "" {
		t.Fatal("no description while a connect is decided")
	}

	close(h.release)
	if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](b.p, wait); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("connect after the decision: %s", resp.Status)
	}
	if n := len(s.Connections()); n != 2 {
		t.Fatalf("%d connections, want 2", n)
	}
}

// C5: with every connect decision over UDP taken, the next CONNECT_REQUEST
// is refused with E_NO_MORE_CONNECTIONS at once, without asking the
// ConnectAuthorizer; the read loop serves meanwhile, and once the
// decisions return the next request is asked again.
func TestConnectDecisionBudget(t *testing.T) {
	leak.Check(t)
	h := newHeldDecisions()
	ev := newEvents()
	s, _ := start(t, server.WithConnectAuthorizer(h.decide), server.WithEvents(ev.hook))
	h.releaseAtEnd(t)
	h.hold.Store(true)

	held := make([]*raw, server.MaxConnectDecisions)
	for i := range held {
		held[i] = newRaw(t, s)
		held[i].p.Send(held[i].srv, &knxnetip.ConnectRequest{Control: held[i].p.HPAI(), Data: held[i].p.HPAI(), CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)})
		recv(t, h.entered, "a decision")
	}

	next := newRaw(t, s)
	begun := time.Now()
	if resp := next.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoMoreConnections {
		t.Fatalf("connect with every decision taken: %s, want %s", resp.Status, knxnetip.StatusNoMoreConnections)
	}
	if d := time.Since(begun); d >= wait {
		t.Fatalf("the refusal took %v", d)
	}
	if n := h.asked.Load(); n != server.MaxConnectDecisions {
		t.Fatalf("the ConnectAuthorizer was asked %d times, want %d", n, server.MaxConnectDecisions)
	}
	if e := ev.wait(t, server.EventConnectRefused); e.Status != knxnetip.StatusNoMoreConnections || e.Err == nil || e.Remote != next.p.Addr() {
		t.Fatalf("event %+v", e)
	}
	if friendlyName(t, s) == "" {
		t.Fatal("no description with every decision taken")
	}

	// The decisions return: two get the server's two tunnelling addresses,
	// the others E_NO_MORE_CONNECTIONS; the budget is free again.
	close(h.release)
	granted := 0
	for _, r := range held {
		if resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](r.p, wait); resp.Status == knxnetip.StatusNoError {
			granted++
		}
	}
	if granted != 2 {
		t.Fatalf("%d connections granted, want 2", granted)
	}
	h.hold.Store(false)
	before := h.asked.Load()
	if resp := next.connect(knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)); resp.Status != knxnetip.StatusNoMoreConnections || h.asked.Load() != before+1 {
		t.Fatalf("connect after the decisions: %s, asked %d times more", resp.Status, h.asked.Load()-before)
	}
}

// C7: a connect decision's context ends at CONNECT_REQUEST_TIMEOUT; an
// allow returned after it is not answered and opens no connection, and the
// client's next request is decided and answered on its own.
func TestConnectDecisionDeadline(t *testing.T) {
	for _, overTCP := range []bool{false, true} {
		name := "udp"
		if overTCP {
			name = "tcp"
		}
		t.Run(name, func(t *testing.T) {
			leak.Check(t)
			const timeout = 100 * time.Millisecond
			server.SetConnectDecisionTimeout(t, timeout)
			type seen struct {
				deadline, started time.Time
				ok                bool
			}
			got := make(chan seen, 1)
			var late atomic.Bool
			late.Store(true)
			ev := newEvents()
			s, _ := start(t, server.WithEvents(ev.hook), server.WithConnectAuthorizer(func(ctx context.Context, _ server.ConnectRequest) error {
				if !late.Load() {
					return nil
				}
				d, ok := ctx.Deadline()
				got <- seen{deadline: d, ok: ok, started: time.Now()}
				<-ctx.Done()
				return nil // an allow after the deadline
			}))
			req := func(control, data knxnetip.HPAI) *knxnetip.ConnectRequest {
				return &knxnetip.ConnectRequest{Control: control, Data: data, CRI: knxnetip.TunnelCRI(knxnetip.TunnelLinkLayer)}
			}
			var send func()
			var answer func() *knxnetip.ConnectResponse
			if overTCP {
				c := dialTCPPlain(t, s)
				send = func() { c.write(req(knxnetip.TCPHPAI(), knxnetip.TCPHPAI())) }
				answer = func() *knxnetip.ConnectResponse {
					for {
						if m, ok := c.mustRead().(*knxnetip.ConnectResponse); ok {
							return m
						}
					}
				}
			} else {
				r := newRaw(t, s)
				send = func() { r.p.Send(r.srv, req(r.p.HPAI(), r.p.HPAI())) }
				answer = func() *knxnetip.ConnectResponse {
					resp, _ := fakeknx.Expect[*knxnetip.ConnectResponse](r.p, wait)
					return resp
				}
			}

			send()
			sn := recv(t, got, "the decision")
			if !sn.ok || sn.deadline.Sub(sn.started) > timeout {
				t.Fatalf("the decision's context has deadline %v (set %v), want at most %v after it started", sn.deadline, sn.ok, timeout)
			}
			e := ev.wait(t, server.EventConnectRefused)
			if !errors.Is(e.Err, context.DeadlineExceeded) || e.Status != 0 {
				t.Fatalf("event %+v, want a refusal past the deadline without an answer", e)
			}
			if n := len(s.Connections()); n != 0 {
				t.Fatalf("%d connections after a late allow", n)
			}
			// Had the late allow been answered, its CONNECT_RESPONSE would
			// come first.
			late.Store(false)
			send()
			if resp := answer(); resp.Status != knxnetip.StatusNoError {
				t.Fatalf("the next connect: %s", resp.Status)
			}
			if n := len(s.Connections()); n != 1 {
				t.Fatalf("%d connections, want 1", n)
			}
		})
	}
}
