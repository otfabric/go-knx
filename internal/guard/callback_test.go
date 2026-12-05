// SPDX-License-Identifier: MIT

package guard

import (
	"go/ast"
	"go/parser"
	"go/token"
	"testing"
	"time"
)

func nested(depth int) bool {
	if depth == 0 {
		return OnCallbackGoroutine()
	}
	return nested(depth - 1)
}

// TestOnCallbackGoroutine: true inside a call of RunUntil, at any depth;
// false on the caller's goroutine and on a goroutine the call started.
func TestOnCallbackGoroutine(t *testing.T) {
	if OnCallbackGoroutine() {
		t.Fatal("true on the test's goroutine")
	}
	var direct, deep, spawned bool
	var calls Calls
	RunUntil("x", nil, &calls, func() {
		direct = OnCallbackGoroutine()
		deep = nested(200) // past the first buffer of frames
		done := make(chan bool)
		go func() { done <- OnCallbackGoroutine() }()
		spawned = <-done
	})
	if !direct || !deep {
		t.Errorf("inside the call: %v, deep inside: %v; want true", direct, deep)
	}
	if spawned {
		t.Error("true on a goroutine the call started")
	}
}

// TestCallsRunning: Running counts a call while it runs, abandoned or not;
// Abandoned while it runs abandoned, AbandonedTotal for good.
func TestCallsRunning(t *testing.T) {
	var calls Calls
	stop := make(chan struct{})
	entered, release := make(chan struct{}), make(chan struct{})
	res := make(chan bool, 1)
	go func() {
		_, abandoned := RunUntil("x", stop, &calls, func() { close(entered); <-release })
		res <- abandoned
	}()
	<-entered
	if n := calls.Running(); n != 1 {
		t.Fatalf("Running() = %d while the call runs, want 1", n)
	}
	close(stop)
	<-res
	if n := calls.Running(); n != 1 {
		t.Fatalf("Running() = %d once abandoned, want 1", n)
	}
	if a, n := calls.Abandoned(), calls.AbandonedTotal(); a != 1 || n != 1 {
		t.Fatalf("Abandoned() = %d, AbandonedTotal() = %d once abandoned, want 1, 1", a, n)
	}
	d := NewDelivery[int]("d", 1, func(int, uint64) {}, nil)
	if n := d.Running(); n != 0 {
		t.Fatalf("Delivery.Running() = %d, want 0", n)
	}
	close(release)
	deadline := time.Now().Add(wait)
	for calls.Running() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("Running() not 0 after the call returned")
		}
		time.Sleep(time.Millisecond)
	}
	// The gauge falls with the call; the total keeps it.
	if a, n := calls.Abandoned(), calls.AbandonedTotal(); a != 0 || n != 1 {
		t.Fatalf("Abandoned() = %d, AbandonedTotal() = %d after the call returned, want 0, 1", a, n)
	}
	var none *Calls
	if none.AbandonedTotal() != 0 {
		t.Fatal("AbandonedTotal of nil Calls")
	}
}

// TestCallbackNotInlined pins the //go:noinline directive of callback:
// OnCallbackGoroutine compares frame entries with callback's, which an
// inlined callback would not have.
func TestCallbackNotInlined(t *testing.T) {
	f, err := parser.ParseFile(token.NewFileSet(), "guard.go", nil, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range f.Decls {
		fn, ok := d.(*ast.FuncDecl)
		if !ok || fn.Name.Name != "callback" || fn.Recv != nil {
			continue
		}
		if fn.Doc != nil {
			for _, c := range fn.Doc.List {
				if c.Text == "//go:noinline" {
					return
				}
			}
		}
		t.Fatal("callback has no //go:noinline directive")
	}
	t.Fatal("no func callback in guard.go")
}
