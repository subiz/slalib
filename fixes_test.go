package slalib

import (
	"context"
	"strings"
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

// An account without a policy of the type costs nothing: no sla_jobs write,
// no account initialization (recovery scans), no history read.
func TestApplyChangeWithoutPolicyDoesNothing(t *testing.T) {
	h := newMemHost()
	now := slaTestNow
	reads := 0
	adapter := h.adapter()
	adapter.ReadObjectEvents = func(context.Context, string, string, string) ([]*header.Event, error) {
		reads++
		return nil, nil
	}
	engine := New(context.Background(), Options{Keyspace: "slalib_mem", Adapter: adapter, Domains: []Domain{ConversationDomain{}, ticketDomain{}}, Now: func() int64 { return now }, NoWorkers: true})
	c := slaTestConversation()
	c.SlaPolicyId, c.SlaDueAt = "deleted", now+60000 // A projection alone does not count.
	o := Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Revision: now, Conversation: c}
	if err := engine.ApplyChange(context.Background(), o, now); err != nil {
		t.Fatal(err)
	}
	if err := engine.MarkChanged(context.Background(), c.AccountId, "conversation", c.Id, now); err != nil {
		t.Fatal(err)
	}
	if err := engine.Apply(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.jobs) != 0 || engine.accounts[c.AccountId] || reads != 0 {
		t.Fatalf("no-policy account did work: jobs=%d initialized=%v reads=%d", len(engine.jobs), engine.accounts[c.AccountId], reads)
	}
	if _, loaded := engine.policies[c.AccountId]; !loaded {
		t.Fatal("policy cache not kept: every write would query sla_policies")
	}
}

func TestPolicySizeLimit(t *testing.T) {
	now := slaTestNow
	engine := newMemEngine(newMemHost(), &now)
	engine.InitAccount("ac_big")
	p := &header.SLAPolicy{AccountId: "ac_big", RecordType: "conversation", Name: "big", Note: strings.Repeat("x", slaPolicyLimit), FirstContactDueSec: 60, ConvoConditions: slaTestChannelFilter("website")}
	if _, err := engine.CreatePolicy(policyCtx("ac_big"), p); err == nil {
		t.Fatal("oversized policy accepted")
	}
	p.Note = "small"
	if _, err := engine.CreatePolicy(policyCtx("ac_big"), p); err != nil {
		t.Fatal(err)
	}
}

// Only the started event of a new application stores the policy snapshot and
// calendar; later cycles keep the fingerprint. Stored events drop content SLA
// never reads, while the delivered event keeps the full snapshot.
func TestStartedEventsPinSnapshotOnce(t *testing.T) {
	h := newMemHost()
	now := slaTestNow - 1
	engine := newMemEngine(h, &now)
	ctx := context.Background()
	c := slaTestConversation()
	c.Fields = []*header.KV{{Key: "note", Value: strings.Repeat("x", 1000)}}
	engine.InitAccount(c.AccountId)
	if _, err := engine.CreatePolicy(policyCtx(c.AccountId), &header.SLAPolicy{AccountId: c.AccountId, RecordType: "conversation", Name: "support", FirstContactDueSec: 60, ContactIntervalSec: 60, ConvoConditions: slaTestChannelFilter("website")}); err != nil {
		t.Fatal(err)
	}
	write := func(at int64, ev *header.Event, mutate func(*header.Conversation)) {
		t.Helper()
		now = at
		h.mu.Lock()
		h.history[c.Id] = append(h.history[c.Id], ev)
		stored := h.conversations[c.Id]
		if stored == nil {
			stored = slaCloneConversation(c)
			h.conversations[c.Id] = stored
		}
		mutate(stored)
		stored.Updated, stored.LastMessageSent = at, ev
		o := Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Revision: at, Conversation: slaCloneConversation(stored)}
		h.mu.Unlock()
		if err := engine.ApplyChange(ctx, o, at); err != nil {
			t.Fatal(err)
		}
		engine.Wait()
		if err := engine.RunDue(ctx, c.AccountId, "conversation", c.Id, at); err != nil {
			t.Fatal(err)
		}
		engine.Wait()
	}
	write(slaTestNow, slaTestMessage("customer", "user", slaTestNow), func(c *header.Conversation) { c.UnrepliedAt = slaTestNow })
	write(slaTestNow+10000, slaTestMessage("reply", "agent", slaTestNow+10000), func(c *header.Conversation) { c.UnrepliedAt = 0 })
	write(slaTestNow+20000, slaTestMessage("customer2", "user", slaTestNow+20000), func(c *header.Conversation) { c.UnrepliedAt = slaTestNow + 20000 })

	h.mu.Lock()
	var started []Event
	for _, ev := range h.history[c.Id] {
		if r, ok, err := ReadRecord(ev); err != nil {
			t.Fatal(err)
		} else if ok && r.Type == Started {
			started = append(started, r)
		}
		if ev.GetData().GetSlaEvent() != nil && len(ev.GetData().GetConversation().GetFields()) != 0 {
			t.Fatalf("stored %s kept conversation fields", ev.Type)
		}
	}
	delivered := len(h.delivered) > 0 && len(h.delivered[0].Conversation.GetFields()) != 0
	h.mu.Unlock()
	if len(started) != 2 || started[0].Target.Kind != "first_response" || started[1].Target.Kind != "next_response" {
		t.Fatalf("started events = %+v", started)
	}
	if started[0].PolicySnapshot == nil || started[1].PolicySnapshot != nil || started[1].Fingerprint == "" {
		t.Fatalf("snapshot pinned on cycle: first=%v next=%v fingerprint=%q", started[0].PolicySnapshot != nil, started[1].PolicySnapshot != nil, started[1].Fingerprint)
	}
	if !delivered {
		t.Fatal("delivered event lost the conversation fields")
	}
	h.mu.Lock()
	o := *h.object("conversation", c.Id)
	h.mu.Unlock()
	state, err := engine.ReadState(ctx, o)
	if err != nil || state == nil || state.PolicySnapshot == nil || state.MatchFingerprint != started[1].Fingerprint {
		t.Fatalf("replay lost the pinned snapshot: %+v, %v", state, err)
	}
}

func TestSnapshotStale(t *testing.T) {
	day := int64(24 * 3600000)
	now := slaTestNow
	pinned := func(age int64) []Event {
		return []Event{{Type: Started, PolicySnapshot: &header.SLAPolicy{Id: "p"}, RecordedAt: now - age}, {Type: Started, RecordedAt: now}}
	}
	if slaSnapshotStale(pinned(59*day), now) || !slaSnapshotStale(pinned(61*day), now) || !slaSnapshotStale(nil, now) {
		t.Fatal("snapshot refresh window")
	}
}

// An updated event has no target, survives the codec and pins the snapshot of
// a new application like a started event.
func TestUpdatedEventCodecAndPin(t *testing.T) {
	policy := &header.SLAPolicy{Id: "p", RecordType: "record"}
	e := Event{ID: "ev1", AccountID: "ac", ObjectType: "record", ObjectID: "r1", Type: Updated, PolicyID: "p", AppliedAt: 1234,
		Record: &header.Record{AccountId: "ac", Id: "r1", SlaPolicyId: "p"}, PolicySnapshot: policy, Fingerprint: "fp", RecordedAt: 2000}
	stored, err := RecordEvent(e)
	if err != nil {
		t.Fatal(err)
	}
	if stored.GetType() != "sla_updated" || stored.GetData().GetSlaEvent().GetRecordId() != "r1" {
		t.Fatalf("stored = %v", stored)
	}
	got, ok, err := ReadRecord(stored)
	if err != nil || !ok {
		t.Fatalf("read: ok=%v err=%v", ok, err)
	}
	if got.Type != Updated || got.Target != nil || got.AppliedAt != 1234 || got.PolicyID != "p" || got.PolicySnapshot.GetId() != "p" || got.Fingerprint != "fp" || got.Record.GetSlaPolicyId() != "p" {
		t.Fatalf("round trip: %+v", got)
	}
	if slaSnapshotStale([]Event{got}, 2000) {
		t.Fatal("updated snapshot not counted as retained")
	}

	h := newMemHost()
	now := slaTestNow
	engine := newMemEngine(h, &now)
	engine.InitAccount("ac")
	row := slaRow{Account: "ac", Type: "record", ID: "r1", Kind: "object"}
	d := State{InputRevision: 7, EvaluatedAt: now, PolicySnapshot: policy, Timezone: "UTC", MatchFingerprint: "fp"}
	if err := engine.commitEvaluation(context.Background(), row, d, []Event{{AccountID: "ac", ObjectType: "record", ObjectID: "r1", Type: Updated, PolicyID: "p", Record: &header.Record{AccountId: "ac", Id: "r1"}, RecordedAt: now}}, true); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.delivered) != 1 || h.delivered[0].PolicySnapshot.GetId() != "p" || h.delivered[0].Timezone != "UTC" || h.delivered[0].Fingerprint != "fp" || h.delivered[0].Revision != 7 {
		t.Fatalf("delivered = %+v", h.delivered)
	}
}

// A target-less sla_updated event in a conversation's history must not crash
// the evaluation, which indexes the history's targets.
func TestConversationHistoryWithUpdatedEvent(t *testing.T) {
	h := newMemHost()
	now := slaTestNow - 1
	engine := newMemEngine(h, &now)
	c := slaTestConversation()
	engine.InitAccount(c.AccountId)
	if _, err := engine.CreatePolicy(policyCtx(c.AccountId), &header.SLAPolicy{AccountId: c.AccountId, RecordType: "conversation", Name: "p", FirstContactDueSec: 60, ConvoConditions: slaTestChannelFilter("website")}); err != nil {
		t.Fatal(err)
	}
	now = slaTestNow
	updated, err := RecordEvent(Event{ID: "u1", AccountID: c.AccountId, ObjectType: "conversation", ObjectID: c.Id, Type: Updated, Conversation: c, RecordedAt: now - 10})
	if err != nil {
		t.Fatal(err)
	}
	h.mu.Lock()
	h.history[c.Id] = []*header.Event{updated, slaTestMessage("customer", "user", now)}
	h.conversations[c.Id] = slaCloneConversation(c)
	h.mu.Unlock()
	if err := engine.Apply(context.Background(), Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Revision: now, Conversation: c}); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	if got := h.types(); len(got) != 1 || got[0] != Started {
		t.Fatalf("events = %v, want [sla_started]", got)
	}
}

// RecordEvent is what hosts publish, so workflows still see custom fields;
// StoredEvent is the compact form persisted and must replay identically.
func TestRecordEventPublishesFullSnapshot(t *testing.T) {
	c := slaTestConversation()
	c.Fields = []*header.KV{{Key: "workflow", Value: "keep"}}
	c.Ratings = []*header.Rating{{Rating: 5}}
	e := Event{ID: "ev1", AccountID: c.AccountId, ObjectType: "conversation", ObjectID: c.Id, Type: Started, PolicyID: "p", Revision: 7,
		Conversation: c, Target: &TargetState{Key: "k", Kind: "first_response", DueAt: 5000}, RecordedAt: 2000}
	published, err := RecordEvent(e)
	if err != nil {
		t.Fatal(err)
	}
	if len(published.GetData().GetConversation().GetFields()) != 1 || len(published.GetData().GetConversation().GetRatings()) != 1 {
		t.Fatalf("published event lost conversation content: %v", published.GetData().GetConversation())
	}
	stored := StoredEvent(published)
	if len(stored.GetData().GetConversation().GetFields()) != 0 || len(stored.GetData().GetConversation().GetRatings()) != 0 {
		t.Fatalf("stored event kept conversation content: %v", stored.GetData().GetConversation())
	}
	if len(published.GetData().GetConversation().GetFields()) != 1 {
		t.Fatal("StoredEvent mutated its input")
	}
	a, okA, errA := ReadRecord(published)
	b, okB, errB := ReadRecord(stored)
	if errA != nil || errB != nil || !okA || !okB || a.Revision != b.Revision || a.Target.Key != b.Target.Key || b.Conversation.GetSlaPolicyId() != c.GetSlaPolicyId() {
		t.Fatalf("stored record differs: %+v vs %+v (%v %v)", a, b, errA, errB)
	}
	msg := slaTestMessage("hi", "user", 1000)
	if StoredEvent(msg) != msg {
		t.Fatal("non-SLA event must be returned unchanged")
	}
}
