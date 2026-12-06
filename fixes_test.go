package slalib

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/subiz/header"
)

// Wait is a shutdown API: it must not panic while traffic keeps starting
// tasks, and it must wait for the tasks running when it is called.
func TestWaitWithConcurrentTasks(t *testing.T) {
	now := slaTestNow
	engine := newMemEngine(newMemHost(), &now)
	var stop atomic.Bool
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				engine.goTask(func() {})
			}
		}()
	}
	deadline := time.Now().Add(300 * time.Millisecond)
	for time.Now().Before(deadline) {
		engine.Wait()
	}
	stop.Store(true)
	wg.Wait()

	var finished atomic.Bool
	engine.goTask(func() {
		time.Sleep(20 * time.Millisecond)
		finished.Store(true)
	})
	engine.Wait()
	if !finished.Load() {
		t.Fatal("Wait returned before the running task finished")
	}
}

// Domains other than conversation cannot derive AppliedAt from their target
// keys; it must survive the stored event round trip.
func TestRecordEventKeepsAppliedAt(t *testing.T) {
	e := Event{ID: "ev1", AccountID: "ac", ObjectType: "ticket", ObjectID: "tk1", Type: Started, PolicyID: "p", AppliedAt: 1234,
		Ticket: &header.Ticket{AccountId: "ac", Id: "tk1"}, Target: &TargetState{Key: "tk1:resolution", Kind: "resolution", DueAt: 5000}, RecordedAt: 2000}
	stored, err := RecordEvent(e)
	if err != nil {
		t.Fatal(err)
	}
	got, ok, err := ReadRecord(stored)
	if err != nil || !ok {
		t.Fatalf("read: ok=%v err=%v", ok, err)
	}
	if got.AppliedAt != 1234 || got.ObjectType != "ticket" || got.Ticket.GetId() != "tk1" {
		t.Fatalf("round trip lost fields: %+v", got)
	}
}

func TestPolicyTimestampsUseEngineClock(t *testing.T) {
	now := slaTestNow
	engine := newMemEngine(newMemHost(), &now)
	const account = "ac_clock"
	engine.InitAccount(account)
	ctx := policyCtx(account)
	p, err := engine.CreatePolicy(ctx, &header.SLAPolicy{AccountId: account, RecordType: "conversation", Name: "p", ConvoConditions: slaTestChannelFilter("website")})
	if err != nil {
		t.Fatal(err)
	}
	if p.Created != slaTestNow || p.Updated != slaTestNow {
		t.Fatalf("created=%d updated=%d, want engine time %d", p.Created, p.Updated, slaTestNow)
	}
	now = slaTestNow + 1000
	u, err := engine.UpdatePolicy(ctx, &header.SLAPolicy{AccountId: account, RecordType: "conversation", Id: p.Id, Name: "renamed"}, []string{"name"})
	if err != nil {
		t.Fatal(err)
	}
	if u.Created != slaTestNow || u.Updated != slaTestNow+1000 {
		t.Fatalf("after update created=%d updated=%d", u.Created, u.Updated)
	}
}

// A persistently failing object backs off instead of retrying every 5 seconds,
// and stops once its job leaves the 24-hour retry window.
func TestWorkerRetryBackoffAndWindow(t *testing.T) {
	now := slaTestNow
	engine := newMemEngine(newMemHost(), &now)
	const account = "ac_retry"
	engine.InitAccount(account)
	row := slaRow{Account: account, Type: "conversation", ID: "failing", Kind: "object"}
	if err := engine.enqueue(context.Background(), row, now); err != nil {
		t.Fatal(err)
	}
	want := []time.Duration{5 * time.Second, 10 * time.Second, 20 * time.Second, 40 * time.Second, 80 * time.Second, 160 * time.Second, 320 * time.Second, 10 * time.Minute, 10 * time.Minute}
	for i, delay := range want {
		due, ok := engine.retryAfterFailure(row, now)
		if !ok || due != now+delay.Milliseconds() {
			t.Fatalf("retry %d: due=%d ok=%v, want +%s", i, due-now, ok, delay)
		}
	}
	// A job overdue beyond the window is pruned and no longer retried.
	now += slaRetryWindow.Milliseconds() + 1
	if _, ok := engine.retryAfterFailure(row, now); ok {
		t.Fatal("retried a job outside the 24-hour window")
	}
	if err := engine.recoverAccount(context.Background(), account); err != nil {
		t.Fatal(err)
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.jobsOf(row)) != 0 || engine.pending[row] != 0 || engine.failures[row] != 0 {
		t.Fatalf("stale job retained: jobs=%v pending=%d failures=%d", engine.jobsOf(row), engine.pending[row], engine.failures[row])
	}
}

func TestWorkerRetryStopsWithoutJobs(t *testing.T) {
	now := slaTestNow
	engine := newMemEngine(newMemHost(), &now)
	row := slaRow{Account: "ac_nojob", Type: "conversation", ID: "x", Kind: "object"}
	if _, ok := engine.retryAfterFailure(row, now); ok {
		t.Fatal("retried an object without any wakeup")
	}
}
