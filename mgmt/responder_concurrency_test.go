// SPDX-License-Identifier: MIT

package mgmt_test

import (
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/apdu"
	"github.com/otfabric/go-knx/cemi"
	"github.com/otfabric/go-knx/internal/leak"
	"github.com/otfabric/go-knx/mgmt"
)

// slowProps holds every ReadProperty until release is closed.
type slowProps struct {
	props
	entered chan struct{}
	release chan struct{}
}

func (p *slowProps) ReadProperty(object, pid uint8, start uint16, count uint8) ([]byte, bool) {
	p.entered <- struct{}{}
	<-p.release
	return p.props.ReadProperty(object, pid, start, count)
}

func handled(r *mgmt.Responder, f *cemi.LData) <-chan []*cemi.LData {
	out := make(chan []*cemi.LData, 1)
	go func() { out <- r.Handle(f) }()
	return out
}

func within[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(2 * time.Second):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// The Properties run with no lock of the responder held: while one peer's
// property read waits in them, another peer is answered and Repeat
// returns; the first peer gets its answer once the read returns.
func TestResponderTwoPeers(t *testing.T) {
	leak.Check(t)
	p := &slowProps{props: props{name: []byte("abcd")}, entered: make(chan struct{}, 1), release: make(chan struct{})}
	r := &mgmt.Responder{Address: dev, Descriptor: 0x091A, Properties: p}
	read := mgmt.Property{Object: 0, PID: 11, Start: 1, Count: 1}
	first := handled(r, cemi.NewIndividualFrame(cemi.LDataInd, tool, dev, knx.PrioritySystem, read.TPDU(data, apdu.PropertyValueReadService)))
	within(t, p.entered, "the first peer's ReadProperty")

	other := knx.MustParseIndividualAddress("1.1.11")
	desc := cemi.NewIndividualFrame(cemi.LDataInd, other, dev, knx.PrioritySystem, apdu.TPDU{TPCI: data, APCI: apdu.DeviceDescriptorReadService}.Bytes())
	if out := within(t, handled(r, desc), "the second peer's answer"); len(out) != 1 || knx.IndividualAddress(out[0].Destination) != other {
		t.Fatalf("second peer: %v", out)
	}
	repeated := make(chan []*cemi.LData, 1)
	go func() { repeated <- r.Repeat(time.Now()) }()
	if out := within(t, repeated, "Repeat"); out != nil {
		t.Fatalf("Repeat: %v", out)
	}

	close(p.release)
	out := within(t, first, "the first peer's answer")
	if len(out) != 1 || parse(t, out[0]).APCI != apdu.PropertyValueResponseService {
		t.Fatalf("first peer: %v", out)
	}
}

// An answer made while its transport connection ended is not sent: the
// request is acknowledged only.
func TestResponderAnswerAfterDisconnect(t *testing.T) {
	leak.Check(t)
	p := &slowProps{props: props{name: []byte("abcd")}, entered: make(chan struct{}, 1), release: make(chan struct{})}
	r := &mgmt.Responder{Address: dev, Properties: p}
	r.Handle(control(apdu.TPCI{Kind: apdu.TConnect}))
	read := mgmt.Property{Object: 0, PID: 11, Start: 1, Count: 1}
	conn := apdu.TPCI{Kind: apdu.TDataConnected}
	first := handled(r, cemi.NewIndividualFrame(cemi.LDataInd, tool, dev, knx.PrioritySystem, read.TPDU(conn, apdu.PropertyValueReadService)))
	within(t, p.entered, "ReadProperty")
	if out := r.Handle(control(apdu.TPCI{Kind: apdu.TDisconnect})); out != nil {
		t.Fatalf("T_Disconnect: %v", out)
	}
	close(p.release)
	out := within(t, first, "the request's frames")
	if len(out) != 1 || parse(t, out[0]).TPCI.Kind != apdu.TAck {
		t.Fatalf("frames %v, want the T_Ack only", out)
	}
	if f := r.Repeat(time.Now().Add(4 * time.Second)); f != nil {
		t.Fatalf("repetition of an answer not sent: %v", f)
	}
}
