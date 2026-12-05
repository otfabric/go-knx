// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/client"
)

// blockOnG2 installs an OnTelegram callback that blocks on a telegram to
// g2 until release is closed, and pushes such a telegram.
func blockOnG2(t *testing.T, c *client.Client, l *link) (release chan struct{}) {
	release = make(chan struct{})
	entered := make(chan struct{}, 1)
	c.OnTelegram(func(tg client.Telegram) {
		if tg.Group == g2 {
			select {
			case entered <- struct{}{}:
			default:
			}
			<-release
		}
	})
	l.in <- wr(t, g2, apdu.GroupValue{Data: []byte{1}, Small: true})
	select {
	case <-entered:
	case <-time.After(wait):
		t.Fatal("callback not called")
	}
	return release
}

// C1: the reader runs no application code: while an OnTelegram callback
// blocks on one telegram, a GroupRead is answered.
func TestOnTelegramOffTheReader(t *testing.T) {
	c, l := newClient(t)
	l.onSend = func(l *link, f *cemi.LData) {
		if svc, _, err := apdu.ParseGroupValue(f.TPDU); err == nil && svc == apdu.GroupValueReadService {
			l.in <- resp(t, g1, src, apdu.GroupValue{Data: []byte{5}, Small: true})
		}
	}
	release := blockOnG2(t, c, l)
	t.Cleanup(func() { close(release) })
	cx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if _, err := c.GroupRead(cx, g1); err != nil {
		t.Fatalf("GroupRead while an OnTelegram callback blocks: %v", err)
	}
}

// C4: Close called from an OnTelegram callback returns.
func TestCloseFromOnTelegram(t *testing.T) {
	l := newLink()
	c := client.New(l)
	closed := make(chan struct{})
	c.OnTelegram(func(client.Telegram) { c.Close(); close(closed) })
	l.in <- wr(t, g1, apdu.GroupValue{Data: []byte{1}, Small: true})
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close from OnTelegram did not return")
	}
}

// C11: Close does not wait for an OnTelegram callback that does not
// return: it is abandoned and counted.
func TestCloseAbandonsOnTelegram(t *testing.T) {
	c, l := newClient(t)
	release := blockOnG2(t, c, l)
	t.Cleanup(func() { close(release) })
	done := make(chan struct{})
	go func() { c.Close(); close(done) }()
	select {
	case <-done:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return while OnTelegram blocks")
	}
	if n := settled(func() int { return c.Stats().Abandoned }); n != 1 {
		t.Errorf("Stats().Abandoned = %d, want 1", n)
	}
}

// settled returns abandoned() once it is 1, or its last value after a
// while. Stats().Abandoned counts the abandoned calls that have not
// returned yet. Right after a Close that waited its whole second, the
// reporter may still be in a call that Close abandoned as well, counted
// until it returns; the call the test blocks stays abandoned.
func settled(abandoned func() int) int {
	deadline := time.Now().Add(2 * time.Second)
	n := abandoned()
	for n != 1 && time.Now().Before(deadline) {
		time.Sleep(time.Millisecond)
		n = abandoned()
	}
	return n
}
