// SPDX-License-Identifier: MIT

package server

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/knxnetip"
)

type ack struct {
	seq    uint8
	status knxnetip.Status
}

// peer is the sender of a frame: a UDP endpoint, or a TCP connection.
type peer struct {
	addr netip.AddrPort
	tcp  *tcpConn
	us   *udpSession // a secure session over UDP
}

// session returns the identifier of the peer's secure session, 0 for
// none.
func (p peer) session() uint16 {
	switch {
	case p.tcp != nil:
		return p.tcp.ss.id()
	case p.us != nil:
		return p.us.id
	}
	return 0
}

// out is an item of a connection's send queue: a cEMI frame, or a
// tunnelling feature frame.
type out struct {
	cemi    []byte
	feature *knxnetip.TunnellingFeature
}

// tconn is a KNXnet/IP connection: tunnelling (link layer or
// busmonitor) or device management, over UDP or TCP.
type tconn struct {
	s       *Server
	kind    ConnectionKind
	id      uint64 // unique for the life of the server (Connection.ID)
	channel uint8
	addr    knx.IndividualAddress
	ctrl    netip.AddrPort
	data    netip.AddrPort
	remote  netip.AddrPort // where the CONNECT_REQUEST came from
	tcp     *tcpConn       // nil over UDP
	us      *udpSession    // the secure session over UDP, if any
	secure  bool           // opened in an authenticated secure session
	user    uint8          // its user

	// ctx is cancelled when the connection ends (end): the context of
	// the decisions about its telegrams.
	ctx    context.Context
	cancel context.CancelFunc

	mu       sync.Mutex
	rxSeq    uint8
	txSeq    uint8
	lastSeen time.Time
	infoOn   bool // tunnelling v2 interface feature info service

	queue     chan out
	ackCh     chan ack
	done      chan struct{}
	closeOnce sync.Once
}

// end marks the connection as ended: its sender stops and the decisions
// about its telegrams see it ended.
func (c *tconn) end() {
	c.closeOnce.Do(func() {
		close(c.done)
		c.cancel()
	})
}

// from accepts frames from the client: its TCP connection, or over UDP
// exactly its control or data endpoint (address and port). With route
// back (NAT) those are the endpoints the CONNECT_REQUEST came from. Some
// clients send CONNECTIONSTATE_REQUEST from the data socket and
// tunnelling frames from the control socket, so either endpoint counts;
// another socket on the client's host does not.
func (c *tconn) from(p peer) bool {
	if c.tcp != nil || p.tcp != nil {
		return c.tcp == p.tcp
	}
	if c.us != p.us {
		// A secure connection takes frames of its session only.
		return false
	}
	return p.addr == c.ctrl || p.addr == c.data
}

// send writes a frame to the client's data endpoint.
func (c *tconn) send(m knxnetip.Message) {
	if c.tcp != nil {
		c.tcp.write(m)
		return
	}
	if c.us != nil {
		c.s.writeSession(c.us, c.data, m)
		return
	}
	c.s.write(c.data, m)
}

func offerSeq(ch chan ack, v ack) {
	select {
	case ch <- v:
	default:
		select {
		case <-ch:
		default:
		}
		select {
		case ch <- v:
		default:
		}
	}
}

func (c *tconn) enqueue(o out) {
	select {
	case <-c.done:
	case c.queue <- o:
	default:
		c.s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(c.data), "queue_full")
	}
}

// accept implements the receiver side of the sequence counter for a
// request of the client and acknowledges it (over UDP). It reports
// whether the request is new.
func (c *tconn) accept(p peer, seq uint8, ackType knxnetip.ServiceType) bool {
	c.mu.Lock()
	expected := c.rxSeq
	deliver, ackIt := false, false
	switch {
	case c.tcp != nil:
		// TCP delivers in order, without repetitions and without ACKs.
		c.rxSeq = seq + 1
		deliver = true
	case seq == expected:
		c.rxSeq++
		deliver, ackIt = true, true
	case seq == expected-1:
		ackIt = true
	}
	c.lastSeen = time.Now()
	c.mu.Unlock()
	if !deliver && !ackIt {
		c.s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(p.addr), "sequence")
		return false
	}
	if ackIt {
		if ackType == knxnetip.DeviceConfigurationAckType {
			c.send(&knxnetip.DeviceConfigurationAck{Channel: c.channel, Seq: seq, Status: knxnetip.StatusNoError})
		} else {
			c.send(&knxnetip.TunnellingAck{Channel: c.channel, Seq: seq, Status: knxnetip.StatusNoError})
		}
	}
	if !deliver {
		c.s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(p.addr), "duplicate")
	}
	return deliver
}

// onRequest handles a TUNNELLING_REQUEST from the client.
func (c *tconn) onRequest(p peer, m *knxnetip.TunnellingRequest) {
	if !c.accept(p, m.Seq, knxnetip.TunnellingAckType) {
		return
	}
	if c.kind != KindTunnel {
		// A busmonitor connection is receive only.
		c.s.o.logger.Debugf("server: channel %d (%s): ignore a tunnelling request", c.channel, c.kind)
		return
	}
	f, err := cemi.Parse(m.CEMI)
	if err != nil {
		c.s.o.metrics.OnDecodeError(net.UDPAddrFromAddrPort(p.addr), err)
		return
	}
	ld, ok := f.(*cemi.LData)
	if !ok || ld.MsgCode != cemi.LDataReq {
		c.s.o.logger.Debugf("server: channel %d: ignore %s", c.channel, f.Code())
		return
	}
	if ld.Source == 0 {
		ld.Source = c.addr
	} else if c.s.o.secure != nil && ld.Source != c.addr {
		// A secure tunnel sends with its own (bound) address only.
		c.s.o.metrics.OnDropped(net.UDPAddrFromAddrPort(p.addr), "source_address")
		c.s.o.logger.Debugf("server: channel %d: drop a telegram with source %s (tunnel address %s)", c.channel, ld.Source, c.addr)
		e := c.s.connEvent(EventTelegramRefused, c)
		e.Remote, e.Origin, e.Frame, e.Err = p.addr, FromTunnel, ld.Clone(), ErrForeignSource
		c.s.emit(e)
		c.confirm(ld, false)
		return
	}
	if err := c.s.authorizeTelegram(c, p, FromTunnel, ld); err != nil {
		c.s.o.logger.Debugf("server: channel %d: telegram to %04X refused: %v", c.channel, ld.Destination, err)
		c.confirm(ld, false)
		return
	}
	// Deliver first, then confirm: an L_Data.con says the telegram is on
	// the network, so the devices have it when the client learns it was
	// sent.
	con := ld.Clone()
	c.s.distribute(Telegram{Origin: FromTunnel, Channel: c.channel, Frame: ld}, c)
	c.confirm(con, true)
}

// confirm turns con, the client's telegram, into its L_Data.con and
// queues it: positive when the telegram is on the network, negative when
// it was refused. con is changed: pass a frame nothing else holds.
func (c *tconn) confirm(con *cemi.LData, ok bool) {
	con.MsgCode = cemi.LDataCon
	if ok {
		con.Ctrl1 &^= cemi.Ctrl1ConfirmError
	} else {
		con.Ctrl1 |= cemi.Ctrl1ConfirmError
	}
	if b, err := cemi.Marshal(con); err == nil {
		c.enqueue(out{cemi: b})
	}
}

// onDeviceConfiguration handles a DEVICE_CONFIGURATION_REQUEST: a local
// device management request (M_PropRead.req...) to the server.
func (c *tconn) onDeviceConfiguration(p peer, m *knxnetip.DeviceConfigurationRequest) {
	if !c.accept(p, m.Seq, knxnetip.DeviceConfigurationAckType) {
		return
	}
	f, err := cemi.Parse(m.CEMI)
	if err != nil {
		c.s.o.metrics.OnDecodeError(net.UDPAddrFromAddrPort(p.addr), err)
		return
	}
	if resp := c.s.props.handle(f); resp != nil {
		if b, err := cemi.Marshal(resp); err == nil {
			c.enqueue(out{cemi: b})
		}
	}
}

// onFeature handles TUNNELLING_FEATURE_GET and _SET (tunnelling v2).
func (c *tconn) onFeature(p peer, m *knxnetip.TunnellingFeature) {
	if m.Type != knxnetip.TunnellingFeatureGetType && m.Type != knxnetip.TunnellingFeatureSetType {
		return
	}
	if !c.accept(p, m.Seq, knxnetip.TunnellingAckType) {
		return
	}
	value, code := c.feature(m.Type == knxnetip.TunnellingFeatureSetType, m.Feature, m.Value)
	c.enqueue(out{feature: &knxnetip.TunnellingFeature{Type: knxnetip.TunnellingFeatureResponseType, Channel: c.channel,
		Feature: m.Feature, ReturnCode: code, Value: value}})
}

// Return codes of TUNNELLING_FEATURE_RESPONSE.
const (
	featureOK          = 0x00
	featureUnsupported = 0x01 // the feature is not supported
	featureReadOnly    = 0x02 // the feature cannot be written
	featureBadValue    = 0x03 // the value is not valid for the feature
)

func (c *tconn) feature(set bool, f knxnetip.FeatureID, v []byte) ([]byte, uint8) {
	switch f {
	case knxnetip.FeatureInfoServiceEnable:
		if set {
			if len(v) != 1 || v[0] > 1 {
				return nil, featureBadValue
			}
			c.mu.Lock()
			c.infoOn = v[0] == 1
			c.mu.Unlock()
			return v, featureOK
		}
		c.mu.Lock()
		on := c.infoOn
		c.mu.Unlock()
		if on {
			return []byte{1}, featureOK
		}
		return []byte{0}, featureOK
	case knxnetip.FeatureSupportedEMIType, knxnetip.FeatureDeviceDescriptorType0, knxnetip.FeatureBusConnectionStatus,
		knxnetip.FeatureManufacturerCode, knxnetip.FeatureActiveEMIType, knxnetip.FeatureIndividualAddress,
		knxnetip.FeatureMaxAPDULength:
		if set {
			return nil, featureReadOnly
		}
	}
	switch f {
	case knxnetip.FeatureSupportedEMIType:
		return []byte{0x00, 0x04}, featureOK // cEMI
	case knxnetip.FeatureDeviceDescriptorType0:
		return []byte{byte(DeviceDescriptor >> 8), byte(DeviceDescriptor & 0xFF)}, featureOK
	case knxnetip.FeatureBusConnectionStatus:
		return []byte{0x01}, featureOK // connected
	case knxnetip.FeatureManufacturerCode:
		return []byte{c.s.o.serial[0], c.s.o.serial[1]}, featureOK
	case knxnetip.FeatureActiveEMIType:
		return []byte{0x03}, featureOK // cEMI
	case knxnetip.FeatureIndividualAddress:
		return []byte{byte(c.addr >> 8), byte(c.addr & 0xFF)}, featureOK
	case knxnetip.FeatureMaxAPDULength:
		return []byte{0x00, byte(MaxAPDU)}, featureOK
	default:
		return nil, featureUnsupported
	}
}

// sender sends the queued frames, one at a time. Over UDP each waits for
// its ACK and is repeated once; a second failure ends the connection. It
// runs under Server.worker.
func (c *tconn) sender() {
	for {
		var o out
		select {
		case <-c.done:
			return
		case <-c.s.closing:
			return
		case o = <-c.queue:
		}
		c.mu.Lock()
		seq := c.txSeq
		c.mu.Unlock()
		var req knxnetip.Message
		switch {
		case o.feature != nil:
			o.feature.Seq = seq
			req = o.feature
		case c.kind == KindDeviceManagement:
			req = &knxnetip.DeviceConfigurationRequest{Channel: c.channel, Seq: seq, CEMI: o.cemi}
		default:
			req = &knxnetip.TunnellingRequest{Channel: c.channel, Seq: seq, CEMI: o.cemi}
		}
		acked := c.tcp != nil
		if acked {
			c.send(req)
		}
		for attempt := 0; attempt < 2 && !acked; attempt++ {
			if attempt > 0 {
				c.s.o.metrics.OnRetransmit(net.UDPAddrFromAddrPort(c.data), c.channel)
			}
			c.send(req)
			t := time.NewTimer(c.s.o.reqTimeout)
		wait:
			for {
				select {
				case a := <-c.ackCh:
					if a.seq != seq || a.status != knxnetip.StatusNoError {
						// A late ACK, or one with an error status: the
						// request counts as not acknowledged.
						continue
					}
					acked = true
					break wait
				case <-t.C:
					break wait
				case <-c.done:
					t.Stop()
					return
				}
			}
			t.Stop()
		}
		if !acked {
			c.s.disconnect(c, true, ReasonNoAck, fmt.Errorf("%w: no acknowledgement for sequence %d", knx.ErrConnectionLost, seq))
			return
		}
		c.mu.Lock()
		c.txSeq++
		c.mu.Unlock()
	}
}
