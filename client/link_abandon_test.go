// SPDX-License-Identifier: MIT

package client_test

import (
	"context"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/client"
	"github.com/otfabric/go-knx/datasecure"
	"github.com/otfabric/go-knx/internal/leak"
)

// stuckLink is a link whose Receive and Send ignore their context and
// Close: they return when release is closed.
type stuckLink struct {
	*link
	receiving, sending chan struct{}
	release            chan struct{}
	stuckReceive       bool
}

func (s *stuckLink) Receive(ctx context.Context) (cemi.Frame, error) {
	if !s.stuckReceive {
		return s.link.Receive(ctx)
	}
	s.receiving <- struct{}{}
	<-s.release
	// A frame after Close: not delivered.
	return ind(g1, src, []byte{0x00, 0x81}), nil // A_GroupValue_Write 1
}

func (s *stuckLink) Send(context.Context, cemi.Frame) error {
	s.sending <- struct{}{}
	<-s.release
	return nil
}

func newStuckLink(receive bool) *stuckLink {
	return &stuckLink{link: newLink(), receiving: make(chan struct{}, 1), sending: make(chan struct{}, 1), release: make(chan struct{}), stuckReceive: receive}
}

// closeAbandons closes c, which waits for a link call that does not
// return: Close returns within its bound, ends the subscriptions and
// Done, and counts the call until it returns.
func closeAbandons(t *testing.T, c *client.Client, l *stuckLink) {
	t.Helper()
	sub := c.Subscribe(1)
	closed := make(chan error, 1)
	go func() { closed <- c.Close() }()
	select {
	case <-closed:
	case <-time.After(3 * time.Second):
		t.Fatal("Close did not return while a call of the link does not")
	}
	recv(t, c.Done(), "Done")
	if _, open := <-sub.C(); open {
		t.Error("a subscription is open after Close")
	}
	if n := settled(func() int { return c.Stats().Abandoned }); n != 1 {
		t.Errorf("Stats().Abandoned = %d, want 1", n)
	}
	total := c.Stats().AbandonedTotal
	if total < 1 {
		t.Errorf("Stats().AbandonedTotal = %d, want at least 1", total)
	}
	close(l.release)
	deadline := time.Now().Add(wait)
	for c.Stats().Abandoned != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the abandoned call is still counted after it returned")
		}
		time.Sleep(time.Millisecond)
	}
	if n := c.Stats().AbandonedTotal; n != total {
		t.Errorf("Stats().AbandonedTotal = %d after the call returned, want %d still", n, total)
	}
}

// C11: a Receive of the link that ignores its context and Close does not
// hold Close past its bound.
func TestCloseAbandonsLinkReceive(t *testing.T) {
	leak.Check(t) // the reader ends once Receive returned
	l := newStuckLink(true)
	c := client.New(l)
	recv(t, l.receiving, "Receive")
	closeAbandons(t, c, l)
}

// C11: a Send of the link that ignores its context (an answer of the
// client's Data Secure transport) does not hold Close past its bound.
func TestCloseAbandonsLinkSend(t *testing.T) {
	leak.Check(t)
	tool, own := knx.MustParseIndividualAddress("15.15.240"), knx.MustParseIndividualAddress("15.15.255")
	toolKey := datasecure.Key{7}
	tab, err := datasecure.NewTable(nil, nil, 50)
	if err != nil {
		t.Fatal(err)
	}
	tab.SetToolKey(own, toolKey)
	l := newStuckLink(false)
	c := client.New(l, client.WithSource(own), client.WithDataSecure(tab))
	request, err := datasecure.SyncRequest(toolKey, cemi.LDataInd, tool, own, 0, 1, [6]byte{}, [6]byte{1})
	if err != nil {
		t.Fatal(err)
	}
	l.in <- request
	recv(t, l.sending, "the answer to reach the link")
	closeAbandons(t, c, l)
}
