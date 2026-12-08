package slalib

import (
	"context"
	"fmt"
	"testing"
	"time"

	"github.com/subiz/header"
)

func newDueTestEngine() *Engine {
	return buildSLALib(context.Background(), nil, "convo", Adapter{
		ReadObject:       func(context.Context, string, string, string) (*Object, error) { return nil, nil },
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) { return nil, nil },
		OnSLAEvent:       func(context.Context, Event) error { return nil },
	})
}

func dueTestRow(i int) slaRow {
	return slaRow{Account: "acc", Type: "conversation", ID: fmt.Sprintf("c%d", i), Kind: "object"}
}

func TestSLADispatchDueOrderAndStaleEntries(t *testing.T) {
	s := newDueTestEngine()
	s.mu.Lock()
	defer s.mu.Unlock()
	s.setPending(dueTestRow(1), 300)
	s.setPending(dueTestRow(2), 100)
	s.setPending(dueTestRow(3), 200)
	s.setPending(dueTestRow(3), 900) // rescheduled later: the 200 entry is stale
	s.setPending(dueTestRow(4), 50)
	s.setPending(dueTestRow(4), 0) // unscheduled
	s.setPending(dueTestRow(5), 150)
	s.running[dueTestRow(5)] = true // busy: stays pending

	queue := make(chan slaRow, 10)
	s.dispatchDue(queue, 500)
	close(queue)
	var got []slaRow
	for row := range queue {
		got = append(got, row)
	}
	want := []slaRow{dueTestRow(2), dueTestRow(1)}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("dispatched %v, want %v", got, want)
	}
	if _, ok := s.pending[dueTestRow(1)]; ok {
		t.Fatal("dispatched row still pending")
	}
	if s.pending[dueTestRow(3)] != 900 || s.pending[dueTestRow(5)] != 150 {
		t.Fatalf("pending = %v", s.pending)
	}

	// Once no longer running, the busy row is dispatched on the next tick.
	delete(s.running, dueTestRow(5))
	queue = make(chan slaRow, 10)
	s.dispatchDue(queue, 500)
	if len(queue) != 1 || <-queue != dueTestRow(5) {
		t.Fatal("busy row was not retried")
	}
}

func TestSLADispatchDueStopsWhenQueueFull(t *testing.T) {
	s := newDueTestEngine()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 0; i < 5; i++ {
		s.setPending(dueTestRow(i), int64(10+i))
	}
	queue := make(chan slaRow, 2)
	s.dispatchDue(queue, 100)
	if len(queue) != 2 || len(s.pending) != 3 {
		t.Fatalf("queued %d, pending %d", len(queue), len(s.pending))
	}
	<-queue
	<-queue
	s.dispatchDue(queue, 100)
	if len(queue) != 2 || len(s.pending) != 1 {
		t.Fatalf("queued %d, pending %d", len(queue), len(s.pending))
	}
}

func TestSLADueHeapCompaction(t *testing.T) {
	s := newDueTestEngine()
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := 1; i <= 10000; i++ {
		s.setPending(dueTestRow(i%10), int64(i))
	}
	if len(s.pending) != 10 || len(s.dueHeap) > 1024+4*10 {
		t.Fatalf("pending %d, heap %d", len(s.pending), len(s.dueHeap))
	}
	queue := make(chan slaRow, 20)
	s.dispatchDue(queue, 1<<40)
	if len(queue) != 10 || len(s.pending) != 0 {
		t.Fatalf("queued %d, pending %d", len(queue), len(s.pending))
	}
}

// Writes of different objects of one account must not wait for each other,
// while a recovery scan excludes them.
func TestSLAObjectStorageLock(t *testing.T) {
	s := newDueTestEngine()
	unlock1 := s.lockObjectStorage(dueTestRow(1))
	done := make(chan struct{})
	go func() {
		s.lockObjectStorage(dueTestRow(2))()
		close(done)
	}()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("another object of the account was blocked")
	}

	same := make(chan struct{})
	go func() {
		s.lockObjectStorage(dueTestRow(1))()
		close(same)
	}()
	select {
	case <-same:
		t.Fatal("the same object was not serialized")
	case <-time.After(50 * time.Millisecond):
	}
	unlock1()
	<-same

	storage := s.storageLock("acc")
	storage.Lock()
	blocked := make(chan struct{})
	go func() {
		s.lockObjectStorage(dueTestRow(3))()
		close(blocked)
	}()
	select {
	case <-blocked:
		t.Fatal("object write ran during a recovery scan")
	case <-time.After(50 * time.Millisecond):
	}
	storage.Unlock()
	<-blocked
}
