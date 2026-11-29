// SPDX-License-Identifier: MIT

package server_test

import (
	"context"
	"errors"
	"log"

	"github.com/otfabric/go-knx"
	"github.com/otfabric/go-knx/knxnetip"
	"github.com/otfabric/go-knx/server"
)

// A server that admits tunnels from one network only, lets its clients
// write the lighting groups only, and keeps the facts for an audit log.
func ExampleWithTelegramAuthorizer() {
	lights := map[knx.GroupAddress]bool{
		knx.MustParseGroupAddress("1/0/1"): true,
		knx.MustParseGroupAddress("1/0/2"): true,
	}
	errNotAllowed := errors.New("not an allowed group")
	s, err := server.New(
		server.WithConnectAuthorizer(func(_ context.Context, req server.ConnectRequest) error {
			// Remote is a network address: a filter, not an identity.
			if !req.Remote.Addr().IsPrivate() {
				return &knxnetip.StatusError{Service: knxnetip.ConnectResponseType, Status: knxnetip.StatusNoMoreConnections}
			}
			return nil
		}),
		server.WithTelegramAuthorizer(func(_ context.Context, req server.TelegramRequest) error {
			if g, ok := req.Frame.Group(); ok && lights[g] {
				return nil
			}
			return errNotAllowed // a negative L_Data.con
		}),
		server.WithEvents(func(e server.Event) {
			// Return at once: forward to a bounded queue in a real
			// application.
			if e.Kind == server.EventTelegramRefused || e.Kind == server.EventConnectRefused {
				log.Printf("%s conn=%d remote=%s err=%v", e.Kind, e.Conn, e.Remote, e.Err)
			}
		}),
	)
	if err != nil {
		log.Fatal(err)
	}
	defer s.Close()
}
