// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/client"
	"github.com/otfabric/go-knx/internal/report"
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

// C4: Close called from an OnTelegram callback does not wait for that
// callback: it returns well within report.StopWait.
func TestCloseFromOnTelegram(t *testing.T) {
	l := newLink()
	c := client.New(l)
	took := make(chan time.Duration, 1)
	c.OnTelegram(func(client.Telegram) {
		start := time.Now()
		_ = c.Close()
		took <- time.Since(start)
	})
	l.in <- wr(t, g1, apdu.GroupValue{Data: []byte{1}, Small: true})
	prompt(t, recv(t, took, "Close from OnTelegram to return"))
	recv(t, c.Done(), "Done")
}

// C4, indirect: Close from a goroutine that an OnTelegram callback started
// and waits for is not recognised as the callback's own call. That miss
// falls back to the bounded wait: Close returns after report.StopWait,
// having abandoned the callback, counted.
func TestCloseFromGoroutineOfOnTelegram(t *testing.T) {
	l := newLink()
	c := client.New(l)
	took := make(chan time.Duration, 1)
	abandoned := make(chan int, 1)
	c.OnTelegram(func(client.Telegram) {
		done := make(chan struct{})
		start := time.Now()
		go func() {
			_ = c.Close()
			abandoned <- settled(func() int { return c.Stats().Abandoned })
			close(done)
		}()
		<-done
		took <- time.Since(start)
	})
	l.in <- wr(t, g1, apdu.GroupValue{Data: []byte{1}, Small: true})
	bounded(t, recv(t, took, "Close to return"))
	if n := <-abandoned; n != 1 {
		t.Errorf("Stats().Abandoned = %d after Close, want 1", n)
	}
}

// prompt fails unless d is well within report.StopWait.
func prompt(t *testing.T, d time.Duration) {
	t.Helper()
	if d >= report.StopWait/2 {
		t.Errorf("Close from the callback took %v, want well under %v", d, report.StopWait)
	}
}

// bounded fails unless d is report.StopWait or a little more: Close
// waited for the blocked callback, and no longer.
func bounded(t *testing.T, d time.Duration) {
	t.Helper()
	if d < report.StopWait-50*time.Millisecond || d > 3*time.Second {
		t.Errorf("Close took %v, want about %v", d, report.StopWait)
	}
}

// C11: Close does not wait for an OnTelegram callback that does not
// return: it is abandoned and counted.
func TestCloseAbandonsOnTelegram(t *testing.T) {
	c, l := newClient(t)
	release := blockOnG2(t, c, l)
	took := make(chan time.Duration, 1)
	go func() {
		start := time.Now()
		_ = c.Close()
		took <- time.Since(start)
	}()
	bounded(t, recv(t, took, "Close to return while OnTelegram blocks"))
	if n := settled(func() int { return c.Stats().Abandoned }); n != 1 {
		t.Errorf("Stats().Abandoned = %d, want 1", n)
	}
	// The gauge falls once the callback returned; the total stays. (It
	// is 2 if Close abandoned the logger's reporter in a call as well.)
	total := c.Stats().AbandonedTotal
	if total < 1 {
		t.Errorf("Stats().AbandonedTotal = %d, want at least 1", total)
	}
	close(release)
	deadline := time.Now().Add(wait)
	for c.Stats().Abandoned != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the abandoned callback is still counted after it returned")
		}
		time.Sleep(time.Millisecond)
	}
	if n := c.Stats().AbandonedTotal; n != total {
		t.Errorf("Stats().AbandonedTotal = %d after the callback returned, want %d still", n, total)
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
