// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/otfabric/go-knx/internal/fakeknx"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/server"
)

// TestBusmonitorRequestIgnored: a busmonitor connection is receive only. A
// TUNNELLING_REQUEST it sends is acknowledged, as its sequence requires,
// and goes no further: the telegram authorizer is not asked and no
// telegram reaches the bus.
func TestBusmonitorRequestIgnored(t *testing.T) {
	var asked atomic.Int32
	s, _ := start(t, server.WithConcurrentBusmonitor(true), server.WithTelegramAuthorizer(func(context.Context, server.TelegramRequest) error {
		asked.Add(1)
		return nil
	}))
	r := newRaw(t, s)
	if resp := r.connect(knxnetip.TunnelCRI(knxnetip.TunnelBusmonitor)); resp.Status != knxnetip.StatusNoError {
		t.Fatalf("connect: %s", resp.Status)
	}
	r.request(0, write(ga, 1))
	ack, _ := fakeknx.Expect[*knxnetip.TunnellingAck](r.p, wait)
	if ack.Channel != r.ch || ack.Seq != 0 || ack.Status != knxnetip.StatusNoError {
		t.Fatalf("ack %+v", ack)
	}
	time.Sleep(200 * time.Millisecond)
	if n := asked.Load(); n != 0 {
		t.Fatalf("the telegram authorizer was asked %d times about a busmonitor's request", n)
	}
	for _, c := range s.Connections() {
		if c.Channel == r.ch && c.Kind != server.KindBusmonitor {
			t.Fatalf("connection %+v, want a busmonitor", c)
		}
	}
}
