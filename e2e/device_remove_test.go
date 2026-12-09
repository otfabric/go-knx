// SPDX-License-Identifier: MIT

package e2e

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/client"
	"github.com/otfabric/go-knx/device"
)

// A device's group objects change while the server runs and a tunnelling
// client stays connected: a removed object answers no read and takes no
// write, the other objects go on, and one added again answers with the
// value it kept.
func TestDeviceRemoveWhileServing(t *testing.T) {
	s, addr := startServer(t)
	dev := device.New("dev", knx.MustParseIndividualAddress("1.1.1"))
	temp, _ := device.NewGroupObject("temperature", "9.001", "CRWT", "1/2/4")
	hum, _ := device.NewGroupObject("humidity", "9.007", "CRT", "1/2/5")
	_ = temp.Set(21.5)
	_ = hum.Set(40.0)
	dev.Add(temp, hum)
	s.AddDevice(dev)

	c := ctx(t)
	a, err := client.DialTunnel(c, addr, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	gTemp, gHum := knx.MustParseGroupAddress("1/2/4"), knx.MustParseGroupAddress("1/2/5")
	read := func(g knx.GroupAddress, dpt string) (any, error) {
		short, cancel := context.WithTimeout(c, 400*time.Millisecond)
		defer cancel()
		r, err := a.GroupRead(short, g, client.WithDPT(dpt))
		if err != nil {
			return nil, err
		}
		return r.Decoded, nil
	}
	if v, err := read(gTemp, "9.001"); err != nil || v != 21.5 {
		t.Fatalf("read before Remove: %v %v", v, err)
	}

	dev.Remove(temp)
	if _, err := read(gTemp, "9.001"); !errors.Is(err, knx.ErrTimeout) {
		t.Fatalf("read of a removed object: %v", err)
	}
	if err := a.GroupWrite(c, gTemp, 5.0, client.WithDPT("9.001")); err != nil {
		t.Fatal(err)
	}
	if v, err := read(gHum, "9.007"); err != nil || v != 40.0 {
		t.Fatalf("read of the kept object: %v %v", v, err)
	}
	if v, _, _ := temp.Value(); v != 21.5 {
		t.Fatalf("a removed object took a write: %v", v)
	}

	dev.Add(temp)
	if v, err := read(gTemp, "9.001"); err != nil || v != 21.5 {
		t.Fatalf("read after Add: %v %v", v, err)
	}
	// The client was never dropped.
	if n := len(s.Connections()); n != 1 {
		t.Fatalf("%d connections", n)
	}
}
