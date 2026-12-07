package slalib

import (
	"context"
	"fmt"
	"sync"
	"testing"

	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
	cpb "github.com/subiz/header/common"
)

// ticketDomain is a minimal second domain: one resolution target per ticket,
// due a minute after the first evaluation, breached once when overdue.
type ticketDomain struct{}

func (ticketDomain) Type() string { return "ticket" }

func (ticketDomain) ValidatePolicy(_ string, p *header.SLAPolicy) error {
	if len(p.GetConvoConditions().GetConditions()) != 0 {
		return fmt.Errorf("ticket SLA has no conversation conditions")
	}
	return nil
}

func (ticketDomain) ValidateObject(o Object) error {
	if o.Ticket == nil || o.Conversation != nil || o.Ticket.GetId() != o.ID {
		return fmt.Errorf("invalid ticket")
	}
	return nil
}

func (ticketDomain) HasProjection(Object) bool                 { return false }
func (ticketDomain) ValidateEvent(Object, *header.Event) error { return nil }

func (ticketDomain) Replay(records []Event) State {
	var d State
	for _, r := range records {
		d.InputRevision = max(d.InputRevision, r.Revision)
		d.EvaluatedAt = max(d.EvaluatedAt, r.RecordedAt)
		switch r.Type {
		case Started:
			d.PolicyID, d.DueAt = r.PolicyID, r.Target.DueAt
		case Breached:
			d.BreachCount++
		}
	}
	return d
}

func (ticketDomain) Evaluate(in Evaluation) (State, []Event, bool, error) {
	d, now := in.State, in.Now
	d.InputRevision, d.EvaluatedAt = in.Object.Revision, now
	ev := Event{AccountID: in.Object.AccountID, ObjectType: "ticket", ObjectID: in.Object.ID, Ticket: in.Object.Ticket, RecordedAt: now, At: now}
	switch {
	case d.PolicyID == "" && len(in.Policies) > 0:
		if _, err := in.Calendar(d, true, true); err != nil {
			return State{}, nil, false, err
		}
		p := in.Policies[0]
		ev.Type, ev.PolicyID = Started, p.Id
		ev.Target = &TargetState{Key: in.Object.ID + ":resolution", Kind: "resolution", StartedAt: now, DueAt: now + 60000}
		d.PolicyID, d.DueAt, d.NextCheck = p.Id, ev.Target.DueAt, ev.Target.DueAt
		return d, []Event{ev}, true, nil
	case d.DueAt > 0 && now >= d.DueAt && d.BreachCount == 0:
		ev.Type, ev.PolicyID = Breached, d.PolicyID
		ev.Target = &TargetState{Key: in.Object.ID + ":resolution", Kind: "resolution", DueAt: d.DueAt, BreachedAt: d.DueAt}
		ev.At = d.DueAt
		d.BreachCount, d.NextCheck = 1, 0
		return d, []Event{ev}, false, nil
	case d.BreachCount == 0:
		d.NextCheck = d.DueAt
	}
	return d, nil, false, nil
}

// memHost is an in-memory host service: it persists SLA events in its own
// history and applies conversation projections, like the conversation service.
type memHost struct {
	mu            sync.Mutex
	history       map[string][]*header.Event
	conversations map[string]*header.Conversation
	tickets       map[string]*header.Ticket
	delivered     []Event
}

func newMemHost() *memHost {
	return &memHost{history: map[string][]*header.Event{}, conversations: map[string]*header.Conversation{}, tickets: map[string]*header.Ticket{}}
}

func (h *memHost) object(typ, id string) *Object {
	switch typ {
	case "conversation":
		c := h.conversations[id]
		if c == nil {
			return nil
		}
		return &Object{AccountID: c.AccountId, Type: typ, ID: id, Revision: max(c.Updated, 1), Conversation: slaCloneConversation(c)}
	case "ticket":
		t := h.tickets[id]
		if t == nil {
			return nil
		}
		return &Object{AccountID: t.AccountId, Type: typ, ID: id, Revision: max(t.Updated, 1), Ticket: t}
	}
	return nil
}

func (h *memHost) adapter() Adapter {
	return Adapter{
		ReadObject: func(_ context.Context, _, typ, id string) (*Object, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return h.object(typ, id), nil
		},
		ReadObjectEvents: func(_ context.Context, _, _, id string) ([]*header.Event, error) {
			h.mu.Lock()
			defer h.mu.Unlock()
			return append([]*header.Event(nil), h.history[id]...), nil
		},
		OnSLAEvent: func(_ context.Context, e Event) error {
			record, err := RecordEvent(e)
			if err != nil {
				return err
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			h.history[e.ObjectID] = append(h.history[e.ObjectID], StoredEvent(record))
			h.delivered = append(h.delivered, e)
			if c := h.conversations[e.ObjectID]; c != nil && e.Conversation != nil {
				CopyConversationSLA(c, e.Conversation)
				c.SlaDueAt = ConversationLifecycleDueAt(c, h.history[e.ObjectID])
			}
			return nil
		},
	}
}

func (h *memHost) types() []EventType {
	h.mu.Lock()
	defer h.mu.Unlock()
	var out []EventType
	for _, e := range h.delivered {
		out = append(out, e.Type)
	}
	return out
}

func newMemEngine(h *memHost, now *int64, domains ...Domain) *Engine {
	var ids int64
	return New(context.Background(), Options{
		Keyspace:  "slalib_mem",
		Adapter:   h.adapter(),
		Domains:   domains,
		Now:       func() int64 { return *now },
		Calendar:  func(string, bool) (*apb.Account, error) { return &apb.Account{}, nil },
		NewID:     func(string, string) int64 { ids++; return ids },
		NoWorkers: true,
	})
}

func policyCtx(account string) context.Context {
	return header.ToGrpcCtx(&cpb.Context{AccountId: account, Credential: &cpb.Credential{Issuer: "ag_test", Type: cpb.Type_subiz}})
}

// The conversation lifecycle through the public API only: start, breach at
// the deadline by the scheduler, then a late reply clears the target.
func TestConversationLifecycleThroughPublicAPI(t *testing.T) {
	h := newMemHost()
	now := slaTestNow
	engine := newMemEngine(h, &now)
	ctx := context.Background()
	c := slaTestConversation()
	engine.InitAccount(c.AccountId)
	// Policies apply only to conversations created after them.
	now = slaTestNow - 1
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
		// Transitions leave the wakeup to the worker for the post-delivery pass.
		if err := engine.RunDue(ctx, c.AccountId, "conversation", c.Id, at); err != nil {
			t.Fatal(err)
		}
		engine.Wait()
	}
	write(slaTestNow, slaTestMessage("customer", "user", slaTestNow), func(c *header.Conversation) { c.UnrepliedAt = slaTestNow })
	h.mu.Lock()
	due := h.conversations[c.Id].SlaDueAt
	h.mu.Unlock()
	if due != slaTestNow+60000 {
		t.Fatalf("deadline = %d, want %d (events %v)", due, slaTestNow+60000, h.types())
	}

	now = slaTestNow + 60000
	if err := engine.RunDue(ctx, c.AccountId, "conversation", c.Id, now); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	h.mu.Lock()
	breaches := h.conversations[c.Id].SlaBreachCount
	h.mu.Unlock()
	if breaches != 1 {
		t.Fatalf("breaches = %d, events %v", breaches, h.types())
	}

	write(slaTestNow+90000, slaTestMessage("reply", "agent", slaTestNow+90000), func(c *header.Conversation) { c.UnrepliedAt = 0 })
	h.mu.Lock()
	final := slaCloneConversation(h.conversations[c.Id])
	h.mu.Unlock()
	if final.SlaDueAt != 0 || final.SlaBreachCount != 1 {
		t.Fatalf("late reply: due=%d breaches=%d events=%v", final.SlaDueAt, final.SlaBreachCount, h.types())
	}
	want := []EventType{Started, Breached, Completed}
	if got := h.types(); fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("events = %v, want %v", got, want)
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.jobs) != 0 || len(engine.pending) != 0 {
		t.Fatalf("wakeups left: jobs=%v pending=%v", engine.jobs, engine.pending)
	}
	if p := engine.policies[c.AccountId][0]; p.NumUseds != 1 || p.NumBreaches != 1 {
		t.Fatalf("policy stats used=%d breaches=%d", p.NumUseds, p.NumBreaches)
	}
}

func TestUnregisteredTypeIsRejected(t *testing.T) {
	h := newMemHost()
	now := slaTestNow
	engine := newMemEngine(h, &now)
	ctx := context.Background()
	engine.InitAccount("ac_types")
	ticket := Object{AccountID: "ac_types", Type: "ticket", ID: "tk1", Revision: now, Ticket: &header.Ticket{AccountId: "ac_types", Id: "tk1"}}
	if err := engine.ApplyChange(ctx, ticket, now); err == nil {
		t.Fatal("unregistered type accepted")
	}
	if err := engine.MarkChanged(ctx, "ac_types", "ticket", "tk1", now); err == nil {
		t.Fatal("unregistered type wakeup accepted")
	}
	if _, err := engine.CreatePolicy(policyCtx("ac_types"), &header.SLAPolicy{AccountId: "ac_types", RecordType: "ticket", Name: "t"}); err == nil {
		t.Fatal("policy of an unregistered type accepted")
	}
	if len(engine.jobs) != 0 {
		t.Fatalf("rejected type left jobs: %v", engine.jobs)
	}
}

// A second domain runs on the same engine and account as conversations, and
// the two policy sets never overwrite each other.
func TestCustomDomainSharesEngine(t *testing.T) {
	h := newMemHost()
	now := slaTestNow
	engine := newMemEngine(h, &now, ConversationDomain{}, ticketDomain{})
	ctx := context.Background()
	const account = "ac_multi"
	engine.InitAccount(account)
	pctx := policyCtx(account)
	conv, err := engine.CreatePolicy(pctx, &header.SLAPolicy{AccountId: account, RecordType: "conversation", Name: "support", FirstContactDueSec: 60, ConvoConditions: slaTestChannelFilter("website")})
	if err != nil {
		t.Fatal(err)
	}
	tp, err := engine.CreatePolicy(pctx, &header.SLAPolicy{AccountId: account, RecordType: "ticket", Name: "resolution"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.CreatePolicy(pctx, &header.SLAPolicy{AccountId: account, RecordType: "ticket", Name: "bad", ConvoConditions: slaTestChannelFilter("website")}); err == nil {
		t.Fatal("ticket domain validation was not applied")
	}

	h.mu.Lock()
	h.tickets["tk1"] = &header.Ticket{AccountId: account, Id: "tk1", Updated: now}
	o := *h.object("ticket", "tk1")
	h.mu.Unlock()
	if err := engine.ApplyChange(ctx, o, now); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	now += 60000
	if err := engine.RunDue(ctx, account, "ticket", "tk1", now); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	if got := fmt.Sprint(h.types()); got != fmt.Sprint([]EventType{Started, Breached}) {
		t.Fatalf("ticket events = %s", got)
	}
	h.mu.Lock()
	for _, e := range h.delivered {
		if e.ObjectType != "ticket" || e.Ticket.GetId() != "tk1" || e.Conversation != nil {
			t.Fatalf("ticket event carried the wrong payload: %+v", e)
		}
	}
	// The stored history decodes back to ticket records for replay.
	for _, ev := range h.history["tk1"] {
		r, ok, err := ReadRecord(ev)
		if err != nil || !ok || r.ObjectType != "ticket" || r.Ticket.GetId() != "tk1" {
			t.Fatalf("history record = %+v ok=%v err=%v", r, ok, err)
		}
	}
	h.mu.Unlock()

	// Statistics of one type must not drop the other type's policies.
	tickets, err := engine.ListPolicies(ctx, account, "ticket")
	if err != nil || len(tickets) != 1 || tickets[0].NumUseds != 1 || tickets[0].NumBreaches != 1 {
		t.Fatalf("ticket policies = %v, %v", tickets, err)
	}
	convs, err := engine.ListPolicies(ctx, account, "conversation")
	if err != nil || len(convs) != 1 || convs[0].Id != conv.Id {
		t.Fatalf("conversation policies after ticket stats = %v, %v", convs, err)
	}
	// Edits and deletes of one type leave the other intact.
	if _, err := engine.UpdatePolicy(pctx, &header.SLAPolicy{AccountId: account, RecordType: "conversation", Id: conv.Id, Name: "renamed"}, []string{"name"}); err != nil {
		t.Fatal(err)
	}
	if err := engine.DeletePolicy(pctx, account, "conversation", conv.Id); err != nil {
		t.Fatal(err)
	}
	tickets, err = engine.ListPolicies(ctx, account, "ticket")
	if err != nil || len(tickets) != 1 || tickets[0].Id != tp.Id {
		t.Fatalf("ticket policies after conversation delete = %v, %v", tickets, err)
	}
}

func TestApplyChangeConsumesWakeupWithoutTransition(t *testing.T) {
	h := newMemHost()
	now := slaTestNow
	engine := newMemEngine(h, &now)
	c := slaTestConversation()
	row := slaObjectRow(Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id})
	engine.InitAccount(c.AccountId)
	// A policy that does not match: evaluation emits nothing.
	if _, err := engine.CreatePolicy(policyCtx(c.AccountId), &header.SLAPolicy{AccountId: c.AccountId, RecordType: "conversation", Name: "email", FirstContactDueSec: 60, ConvoConditions: slaTestChannelFilter("email")}); err != nil {
		t.Fatal(err)
	}
	if err := engine.ApplyChange(context.Background(), Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Revision: now, Conversation: c}, now); err != nil {
		t.Fatal(err)
	}
	engine.Wait()
	if w := engine.Wakeups(c.AccountId); len(w) != 0 {
		t.Fatalf("wakeup not consumed: %v", w)
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.rowJobs) != 0 || len(engine.accountRows) != 0 || len(engine.processingJobs) != 0 {
		t.Fatalf("indexes not cleaned: %v %v %v", engine.rowJobs, engine.accountRows, engine.processingJobs)
	}
	if _, ok := engine.pending[row]; ok {
		t.Fatal("worker was scheduled to recompute an evaluated change")
	}
}

func TestApplyChangeFailureLeavesWakeupToWorker(t *testing.T) {
	h := newMemHost()
	now := slaTestNow
	engine := newMemEngine(h, &now)
	c := slaTestConversation()
	row := slaObjectRow(Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id})
	engine.InitAccount(c.AccountId)
	if _, err := engine.CreatePolicy(policyCtx(c.AccountId), &header.SLAPolicy{AccountId: c.AccountId, RecordType: "conversation", Name: "p", FirstContactDueSec: 60, ConvoConditions: slaTestChannelFilter("website")}); err != nil {
		t.Fatal(err)
	}
	// Revision 0 is rejected by Apply after the wakeup is durable.
	if err := engine.ApplyChange(context.Background(), Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Conversation: c}, now); err == nil {
		t.Fatal("invalid object accepted")
	}
	engine.Wait()
	if w := engine.Wakeups(c.AccountId); len(w) != 1 || w[0].ObjectID != c.Id {
		t.Fatalf("failed evaluation lost its wakeup: %v", w)
	}
	engine.mu.Lock()
	defer engine.mu.Unlock()
	if len(engine.processingJobs) != 0 || engine.pending[row] == 0 {
		t.Fatalf("wakeup not handed to the worker: pending=%d", engine.pending[row])
	}
}

func TestCanSkipRefresh(t *testing.T) {
	for _, tc := range []struct {
		name  string
		setup func(*Engine, *header.Conversation)
		skip  bool
	}{
		{name: "no policy or application", skip: true},
		{name: "policy", setup: func(e *Engine, c *header.Conversation) {
			if _, err := e.CreatePolicy(policyCtx(c.AccountId), &header.SLAPolicy{AccountId: c.AccountId, RecordType: "conversation", Name: "p", ConvoConditions: slaTestChannelFilter("website")}); err != nil {
				panic(err)
			}
		}},
		{name: "other type policy", skip: true, setup: func(e *Engine, c *header.Conversation) {
			if _, err := e.CreatePolicy(policyCtx(c.AccountId), &header.SLAPolicy{AccountId: c.AccountId, RecordType: "ticket", Name: "t"}); err != nil {
				panic(err)
			}
		}},
		// Without a policy, a projection left by a deleted policy is not evaluated.
		{name: "deleted policy projection", skip: true, setup: func(_ *Engine, c *header.Conversation) { c.SlaPolicyId = "deleted" }},
		{name: "deadline", skip: true, setup: func(_ *Engine, c *header.Conversation) { c.SlaDueAt = 1 }},
		{name: "breach count", skip: true, setup: func(_ *Engine, c *header.Conversation) { c.SlaBreachCount = 1 }},
		{name: "pending event delivery", setup: func(e *Engine, c *header.Conversation) {
			e.deliveries[slaObjectRow(Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id})] = &slaPendingDelivery{}
		}},
		{name: "account not initialized", skip: true, setup: func(e *Engine, c *header.Conversation) { delete(e.accounts, c.AccountId) }},
		{name: "policies not loaded", setup: func(e *Engine, c *header.Conversation) { delete(e.policies, c.AccountId) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now := slaTestNow
			engine := newMemEngine(newMemHost(), &now, ConversationDomain{}, ticketDomain{})
			c := slaTestConversation()
			engine.InitAccount(c.AccountId)
			if tc.setup != nil {
				tc.setup(engine, c)
			}
			o := Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Conversation: c}
			if got := engine.CanSkipRefresh(o); got != tc.skip {
				t.Fatalf("CanSkipRefresh = %v, want %v", got, tc.skip)
			}
		})
	}
}
