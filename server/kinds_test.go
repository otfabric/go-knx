// SPDX-License-Identifier: MIT

package server_test

import (
	"testing"

	"github.com/otfabric/go-knx/devmgmt"
	"github.com/otfabric/go-knx/knxnetip"
)

// TestDeviceManagementAndFeatureRequests: a device management connection
// gets its DEVICE_CONFIGURATION_REQUESTs answered, a tunnel its
// TUNNELLING_FEATURE_GET.
func TestDeviceManagementAndFeatureRequests(t *testing.T) {
	s, _ := start(t)
	d, err := devmgmt.Dial(ctx(t), addrOf(s).String())
	if err != nil {
		t.Fatal(err)
	}
	defer d.Close()
	// The device object's serial number (PID 11).
	if b, err := d.PropRead(ctx(t), 0, 1, 11, 1, 1); err != nil || len(b) != 6 {
		t.Fatalf("serial number: %x, %v", b, err)
	}
	c := dialTunnel(t, s)
	if b, err := c.FeatureGet(ctx(t), knxnetip.FeatureMaxAPDULength); err != nil || len(b) == 0 {
		t.Fatalf("feature: %x, %v", b, err)
	}
}
