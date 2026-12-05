// SPDX-License-Identifier: MIT

package client

import "testing"

// TestLinkAbandonedCount: each call of the link that Close abandoned is
// counted once, in progress at the abandonment or started after it (the
// answer sender can pick an answer after Close cancelled it). The gauge
// falls as the calls return; the total stays.
func TestLinkAbandonedCount(t *testing.T) {
	var c Client
	c.enterLink() // in progress when Close abandons the link
	c.abandonLink()
	c.abandonLink() // a second abandonment counts nothing again
	c.enterLink()   // started after it
	if n := c.inLink.Load(); n != 2 {
		t.Fatalf("%d calls in progress, want 2", n)
	}
	if c.linkAbandoned != 2 {
		t.Fatalf("%d calls counted abandoned, want 2", c.linkAbandoned)
	}
	c.leaveLink()
	c.leaveLink()
	if n, total := c.inLink.Load(), c.linkAbandoned; n != 0 || total != 2 {
		t.Fatalf("%d in progress, %d abandoned in all after they returned; want 0, 2", n, total)
	}
}
