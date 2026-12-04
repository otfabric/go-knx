// SPDX-License-Identifier: MIT

package guard

import (
	"errors"
	"runtime"
	"sync"
	"testing"
	"time"
)

const wait = 2 * time.Second

func within[T any](t *testing.T, c <-chan T, what string) T {
	t.Helper()
	select {
	case v := <-c:
		return v
	case <-time.After(wait):
		t.Fatalf("timed out waiting for %s", what)
		panic("unreachable")
	}
}

// TestRunUntil: a call that returns before stop is waited for; one that
// does not is abandoned at stop and counted until it returns; with stop
// closed already fn is not called.
func TestRunUntil(t *testing.T) {
	var calls Calls
	stop := make(chan struct{})
	if fail, abandoned := RunUntil("x", stop, &calls, func() {}); fail != nil || abandoned {
		t.Fatalf("returning call: %v, %v", fail, abandoned)
	}
	if fail, abandoned := RunUntil("x", stop, &calls, func() { panic("p") }); fail == nil || fail.Value != "p" || abandoned {
		t.Fatalf("panicking call: %v, %v", fail, abandoned)
	}

	release := make(chan struct{})
	entered := make(chan struct{})
	res := make(chan bool, 1)
	go func() {
		_, abandoned := RunUntil("x", stop, &calls, func() { close(entered); <-release })
		res <- abandoned
	}()
	<-entered
	close(stop)
	if !within(t, res, "RunUntil to stop waiting") {
		t.Fatal("not abandoned")
	}
	if n := calls.Abandoned(); n != 1 {
		t.Fatalf("Abandoned() = %d, want 1", n)
	}
	close(release)
	deadline := time.Now().Add(wait)
	for calls.Abandoned() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the abandoned call is still counted after it returned")
		}
		time.Sleep(time.Millisecond)
	}

	called := false
	if fail, abandoned := RunUntil("x", stop, &calls, func() { called = true }); fail != nil || !abandoned || called {
		t.Fatalf("after stop: %v, %v, called %v", fail, abandoned, called)
	}
	if n := (*Calls)(nil).Abandoned(); n != 0 {
		t.Fatalf("nil Calls: %d", n)
	}
	if fail, abandoned := RunUntil("x", nil, nil, func() {}); fail != nil || abandoned {
		t.Fatalf("nil stop and calls: %v, %v", fail, abandoned)
	}
}

// TestRunUntilFinishedAtStop: a call that returned when stop closed keeps
// its result, whichever the select saw first.
func TestRunUntilFinishedAtStop(t *testing.T) {
	for range 200 {
		var calls Calls
		stop := make(chan struct{})
		fail, abandoned := RunUntil("x", stop, &calls, func() { close(stop); panic("p") })
		if abandoned {
			if calls.Abandoned() > 1 {
				t.Fatalf("Abandoned() = %d", calls.Abandoned())
			}
			continue
		}
		if fail == nil || fail.Value != "p" {
			t.Fatalf("result %v", fail)
		}
	}
}

// TestDelivery: values are delivered in order on the Delivery's
// goroutine; a full queue drops and counts, and the next value says how
// many were lost; failures go to the failure function.
func TestDelivery(t *testing.T) {
	type got struct {
		v    int
		lost uint64
	}
	out := make(chan got, 16)
	block := make(chan struct{})
	entered := make(chan struct{}, 1)
	failures := make(chan *Failure, 4)
	d := NewDelivery("d", 2, func(v int, lost uint64) {
		switch v {
		case 0:
			entered <- struct{}{}
			<-block
		case 9:
			runtime.Goexit()
		case 10:
			panic(errors.New("ten"))
		}
		out <- got{v, lost}
	}, func(f *Failure) { failures <- f })
	if d.Send(1) {
		t.Fatal("Send before Start takes the value")
	}
	d.Start()
	d.Send(0)
	within(t, entered, "the first call")
	d.Send(1)
	d.Send(2)
	d.Send(3) // the queue of 2 is full
	d.Send(4)
	close(block)
	for _, want := range []got{{0, 0}, {1, 0}, {2, 0}} {
		if g := within(t, out, "a value"); g != want {
			t.Fatalf("delivered %+v, want %+v", g, want)
		}
	}
	d.Send(5)
	if g := within(t, out, "the value after the losses"); g != (got{5, 2}) {
		t.Fatalf("delivered %+v, want 5 with 2 lost before it", g)
	}
	d.Send(9)
	if f := within(t, failures, "the Goexit"); f.Value != ErrGoexit {
		t.Fatalf("failure %v", f)
	}
	d.Send(10)
	if f := within(t, failures, "the panic"); f.Name != "d" {
		t.Fatalf("failure %v", f)
	}
	d.Send(6)
	if g := within(t, out, "the value after the failures"); g != (got{6, 0}) {
		t.Fatalf("delivered %+v", g)
	}
	d.Stop(time.Now().Add(wait))
	d.Stop(time.Now().Add(wait)) // a second Stop returns
	if d.Send(7) {
		t.Fatal("Send after Stop takes the value")
	}
	if n := d.Dropped(); n != 2 {
		t.Fatalf("Dropped() = %d, want 2", n)
	}
	if n := d.Abandoned(); n != 0 {
		t.Fatalf("Abandoned() = %d", n)
	}
}

// TestDeliveryStopAbandons: Stop waits until its deadline, then abandons
// the call in progress and drops the values queued behind it, without a
// call; the abandoned call is counted until it returns.
func TestDeliveryStopAbandons(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{}, 1)
	var mu sync.Mutex
	var calls []int
	d := NewDelivery("d", 4, func(v int, _ uint64) {
		mu.Lock()
		calls = append(calls, v)
		mu.Unlock()
		if v == 0 {
			entered <- struct{}{}
			<-release
		}
	}, nil)
	d.Start()
	d.Send(0)
	within(t, entered, "the first call")
	d.Send(1)
	d.Send(2)
	start := time.Now()
	d.Stop(start.Add(50 * time.Millisecond))
	if time.Since(start) < 50*time.Millisecond {
		t.Fatal("Stop returned before its deadline")
	}
	if n := d.Abandoned(); n != 1 {
		t.Fatalf("Abandoned() = %d, want 1", n)
	}
	if n := d.Dropped(); n != 2 {
		t.Fatalf("Dropped() = %d, want 2", n)
	}
	close(release)
	deadline := time.Now().Add(wait)
	for d.Abandoned() != 0 {
		if time.Now().After(deadline) {
			t.Fatal("the abandoned call is still counted")
		}
		time.Sleep(time.Millisecond)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(calls) != 1 {
		t.Fatalf("calls %v, want only the abandoned one", calls)
	}
}
