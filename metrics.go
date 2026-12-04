// SPDX-License-Identifier: MIT

package knx

import "net"

// Metrics is an optional callback interface for observing connections and
// traffic of a tunnel, a routing link, a client or a server. A nil Metrics
// disables collection.
//
// A tunnel, a routing link and a server call the methods on a reporter: a
// goroutine of their own that makes the calls one after another, in the
// order they were made, so that none of their readers, timers or senders
// waits for them. The calls wait in a queue of 1024; one that finds it
// full is dropped and counted, logged at warning level and reported as
// OnDropped with the reason "reports" once the reporter has caught up.
// Before the reporter starts and after Close has stopped it, the caller
// makes the call. Implementations must be safe for concurrent use. A
// method that panics is recovered and logged at error level, and the
// library goes on as if it had returned; a method that calls
// runtime.Goexit ends the reporter's goroutine only, and the reporter
// goes on on another. Close waits for the calls made before it at most
// one second, then abandons them, counted in the Stats of the type.
//
// With no Metrics configured (nil or NopMetrics), the library does not
// build the arguments of the per-frame methods.
//
// Embed [NopMetrics] to implement only the callbacks you need and to stay
// compatible when methods are added.
type Metrics interface {
	// OnConnect is called when a tunnelling connection was established
	// (client) or accepted (server) on channel. A server calls it for
	// busmonitor and device management connections too, after its
	// CONNECT_RESPONSE was handed to the transport.
	OnConnect(remote net.Addr, channel uint8)

	// OnDisconnect is called when a connection ended. A client gives a
	// nil err when the application closed it. A server gives a nil err
	// when the client disconnected (DISCONNECT_REQUEST) or the server's
	// application ended it (Close, CloseConnection): it does not tell the
	// two apart, which the server's Event.Reason does.
	OnDisconnect(remote net.Addr, channel uint8, err error)

	// OnFrameSent is called after a KNXnet/IP frame was written. service is
	// its service type identifier, size its length on the wire.
	OnFrameSent(remote net.Addr, service uint16, size int)

	// OnFrameReceived is called for every KNXnet/IP frame read.
	OnFrameReceived(remote net.Addr, service uint16, size int)

	// OnDecodeError is called when a frame could not be decoded and was
	// dropped.
	OnDecodeError(remote net.Addr, err error)

	// OnRetransmit is called when a tunnelling request is repeated because
	// its acknowledgement did not arrive in time.
	OnRetransmit(remote net.Addr, channel uint8)

	// OnDropped is called when a frame or telegram is dropped: inbound (a
	// duplicate, a sequence number out of order, a frame that fails
	// authentication), and on a server also outbound (a full send queue
	// of a connection, a full routing queue) and a secure session or TCP
	// connection replaced before it authenticated. reason is a short
	// constant string; OBSERVABILITY.md lists them.
	OnDropped(remote net.Addr, reason string)
}

// NopMetrics is a [Metrics] that does nothing. Embed it in your own type.
type NopMetrics struct{}

// OnConnect does nothing.
func (NopMetrics) OnConnect(net.Addr, uint8) {}

// OnDisconnect does nothing.
func (NopMetrics) OnDisconnect(net.Addr, uint8, error) {}

// OnFrameSent does nothing.
func (NopMetrics) OnFrameSent(net.Addr, uint16, int) {}

// OnFrameReceived does nothing.
func (NopMetrics) OnFrameReceived(net.Addr, uint16, int) {}

// OnDecodeError does nothing.
func (NopMetrics) OnDecodeError(net.Addr, error) {}

// OnRetransmit does nothing.
func (NopMetrics) OnRetransmit(net.Addr, uint8) {}

// OnDropped does nothing.
func (NopMetrics) OnDropped(net.Addr, string) {}
