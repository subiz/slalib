package slalib

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"

	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
	"github.com/subiz/log"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

func TestSLAWorkerSkipsHistoryWithoutPolicyOrApplication(t *testing.T) {
	for _, mode := range []string{"no SLA", "policy", "previous application"} {
		t.Run(mode, func(t *testing.T) {
			c := &header.Conversation{AccountId: "acc1", Id: "convo1"}
			if mode == "previous application" {
				c.SlaPolicyId = "deleted_policy"
			}
			o := Object{AccountID: c.AccountId, ID: c.Id, Type: "conversation", Revision: 1, Conversation: c}
			readErr := errors.New("history read")
			engine := buildSLALib(context.Background(), nil, "convo", Adapter{
				ReadObject:       func(context.Context, string, string, string) (*Object, error) { return &o, nil },
				ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) { return nil, readErr },
				OnSLAEvent:       func(context.Context, Event) error { t.Error("unexpected SLA event"); return nil },
			})
			engine.now = func() int64 { return slaIntegrationStart }
			engine.InitAccount(c.AccountId)
			if mode == "policy" {
				engine.policies[c.AccountId] = []*header.SLAPolicy{{Id: "policy", RecordType: "conversation"}}
			}
			row := slaObjectRow(o)
			if err := engine.enqueue(context.Background(), row, slaIntegrationStart); err != nil {
				t.Fatal(err)
			}
			err := engine.process(context.Background(), row, slaIntegrationStart)
			if mode == "no SLA" {
				if err != nil || len(engine.jobs) != 0 {
					t.Fatalf("unused SLA job must finish without reading history: err=%v jobs=%d", err, len(engine.jobs))
				}
			} else if !errors.Is(err, readErr) {
				t.Fatalf("expected history read, got %v", err)
			}
		})
	}
}

func TestSLANormalizeHistorySkipsUnidentifiedEvents(t *testing.T) {
	valid := &header.Event{Id: "ev1", AccountId: "acc1", Type: "message_sent", Created: 1700000000000}
	for _, events := range [][]*header.Event{
		{nil, {}, {Type: "message_sent"}},
		{nil, valid, {Type: "message_sent"}, proto.Clone(valid).(*header.Event)},
	} {
		history, err := slaNormalizeHistory(ConversationDomain{}, Object{AccountID: "acc1", ID: "convo1"}, events)
		if err != nil {
			t.Fatal(err)
		}
		want := 0
		if len(events) == 4 {
			want = 1
		}
		if len(history) != want || want == 1 && !proto.Equal(history[0], valid) {
			t.Fatalf("unexpected normalized history: %v", history)
		}
	}
}

// Chatty objects rewrite fixed slots instead of adding one row (and later one
// tombstone) per write to the hour partition that recovery scans.
func TestSLAJobSlotsBoundRowsPerObject(t *testing.T) {
	engine := buildSLALib(context.Background(), nil, "convo", Adapter{
		ReadObject:       func(context.Context, string, string, string) (*Object, error) { return nil, nil },
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) { return nil, nil },
		OnSLAEvent:       func(context.Context, Event) error { return nil },
	})
	now := slaIntegrationStart
	engine.now = func() int64 { return now }
	engine.InitAccount("ac_slots")
	row := slaObjectRow(Object{AccountID: "ac_slots", Type: "conversation", ID: "chatty"})
	ctx := context.Background()
	ids := map[string]bool{}
	for i := 0; i < 50; i++ {
		now += 1000
		for _, due := range []int64{now, now + 120000 - int64(i)} {
			if err := engine.enqueue(ctx, row, due); err != nil {
				t.Fatal(err)
			}
		}
		for _, j := range engine.jobs {
			ids[j.ID] = true
		}
		if err := engine.process(ctx, row, now); err != nil {
			t.Fatal(err)
		}
	}
	if len(ids) != 2 || !ids[slaJobID(row, true)] || !ids[slaJobID(row, false)] {
		t.Fatalf("job ids = %v, want one immediate and one scheduled slot", ids)
	}
	if len(engine.jobs) != 1 || len(engine.rowJobs[row]) != 1 || len(engine.accountRows[row.Account]) != 1 {
		t.Fatalf("got %d jobs, want only the scheduled check", len(engine.jobs))
	}
	// The scheduled slot keeps the earliest check.
	for _, j := range engine.jobs {
		if j.Due != slaIntegrationStart+1000+120000 {
			t.Fatalf("scheduled slot due = %d", j.Due)
		}
	}
}

func TestSLAEventMetadataCompatibility(t *testing.T) {
	event := Event{
		ID: "event", AccountID: "account", ObjectID: "conversation", ObjectType: "conversation",
		Type: Started, RecordedAt: 123,
		Target: &TargetState{Key: "target", Kind: "first_response", DurationSec: 600, RemindSec: 60},
	}
	stored := slaHeaderEvent(event)
	// This is the metadata format written before metadata was merged into Event.
	legacy := `{"PolicySnapshot":{"id":"policy"},"Revision":42,"Timezone":"Asia/Ho_Chi_Minh","BusinessHours":{},"DurationSec":600,"RemindSec":60,"Fingerprint":"fingerprint"}`
	stored.Payload = &structpb.Struct{Fields: map[string]*structpb.Value{slaMetadataKey: structpb.NewStringValue(legacy)}}
	decoded, ok, err := ReadRecord(stored)
	if err != nil || !ok {
		t.Fatalf("read legacy event: ok=%v err=%v", ok, err)
	}
	if decoded.ID != event.ID || decoded.Revision != 42 || decoded.Fingerprint != "fingerprint" || decoded.Timezone != "Asia/Ho_Chi_Minh" || !proto.Equal(decoded.PolicySnapshot, &header.SLAPolicy{Id: "policy"}) || !proto.Equal(decoded.BusinessHours, &apb.BusinessHours{}) {
		t.Fatalf("lost event or metadata: %+v", decoded)
	}
	if decoded.Target.DurationSec != 600 || decoded.Target.RemindSec != 60 {
		t.Fatalf("lost target durations: %+v", decoded.Target)
	}
	rewritten, err := RecordEvent(decoded)
	if err != nil {
		t.Fatal(err)
	}
	var want, got map[string]any
	if err := json.Unmarshal([]byte(legacy), &want); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal([]byte(rewritten.Payload.Fields[slaMetadataKey].GetStringValue()), &got); err != nil {
		t.Fatal(err)
	}
	wantJSON, _ := json.Marshal(want)
	gotJSON, _ := json.Marshal(got)
	if string(wantJSON) != string(gotJSON) {
		t.Fatalf("metadata format changed: got %s want %s", gotJSON, wantJSON)
	}
	stored.Payload.Fields[slaMetadataKey] = structpb.NewStringValue(`{"Revision":"invalid"}`)
	if _, _, err := ReadRecord(stored); err == nil {
		t.Fatal("invalid revision accepted")
	}
}

func TestSLAEvaluationResponses(t *testing.T) {
	for _, kind := range []string{"first_response", "next_response"} {
		for _, sender := range []string{"agent", "bot"} {
			for _, offset := range []int64{-1, 0, 1} {
				t.Run(fmt.Sprintf("%s/%s/deadline%+dms", kind, sender, offset), func(t *testing.T) {
					old := slaTestConversation()
					policy := &header.SLAPolicy{Id: "policy", FirstContactDueSec: 60, ContactIntervalSec: 60}
					old.SlaPolicyId, old.SlaAppliedAt = policy.Id, old.Created
					var history []*header.Event
					if kind == "next_response" {
						history = append(history, slaTestMessage("first-reply", sender, old.Created+10000))
						old.UnrepliedAt += 20000
					}
					old.Updated = old.UnrepliedAt
					old.SlaDueAt = old.UnrepliedAt + 60000
					history = append(history, slaTestMessage("customer", "user", old.UnrepliedAt))
					replyAt := old.SlaDueAt + offset
					reply := slaTestMessage("reply", sender, replyAt)
					history = append(history, reply)
					current := slaCloneConversation(old)
					current.Updated, current.LastMessageSent = replyAt, reply
					if sender == "agent" {
						current.UnrepliedAt = 0
					}
					object := Object{AccountID: current.AccountId, Type: "conversation", ID: current.Id, Revision: replyAt, Conversation: current}
					previous := State{Conversation: old}
					calendar := &apb.Account{}
					before, err := json.Marshal([]any{object, history, previous, policy, calendar})
					if err != nil {
						t.Fatal(err)
					}
					state, events, err := previous.evaluateConversation(object, history, policy, calendar, false, replyAt)
					if err != nil {
						t.Fatal(err)
					}
					after, err := json.Marshal([]any{object, history, previous, policy, calendar})
					if err != nil || string(before) != string(after) {
						t.Fatalf("calculator mutated its input: %v", err)
					}
					completed, breached := 0, 0
					for _, event := range events {
						if event.ID != "" || event.Target.Kind != kind || event.Target.DueAt != old.SlaDueAt {
							t.Fatalf("unexpected transition: %+v", event)
						}
						switch event.Type {
						case Completed:
							completed++
							if event.Target.CompletedAt != replyAt {
								t.Fatal("completion lost the reply timestamp")
							}
						case Breached:
							breached++
						default:
							t.Fatalf("unexpected event type %s", event.Type)
						}
					}
					wantBreaches := 0
					if offset >= 0 {
						wantBreaches = 1
					}
					if completed != 1 || breached != wantBreaches || state.NextCheck != 0 || state.Conversation.SlaDueAt != 0 {
						t.Fatalf("completed=%d breached=%d next=%d due=%d", completed, breached, state.NextCheck, state.Conversation.SlaDueAt)
					}
					if state.Conversation.UnrepliedAt != current.UnrepliedAt {
						t.Fatal("SLA changed the host's human waiting clock")
					}
					again, repeated, err := previous.evaluateConversation(object, history, policy, calendar, false, replyAt)
					if err != nil {
						t.Fatal(err)
					}
					firstJSON, _ := json.Marshal([]any{state, events})
					secondJSON, _ := json.Marshal([]any{again, repeated})
					if string(firstJSON) != string(secondJSON) {
						t.Fatal("same facts produced different decisions")
					}
				})
			}
		}
	}
}

func TestSLAEvaluationOutsideHours(t *testing.T) {
	now := time.Date(2027, 2, 1, 18, 0, 0, 0, time.UTC).UnixMilli()
	calendar := &apb.Account{Timezone: new("UTC"), BusinessHours: &apb.BusinessHours{
		WorkingDays: []*apb.BusinessHours_WorkingDay{{Weekday: new("Everyday"), StartTime: new("09:00"), EndTime: new("17:00")}},
	}}
	for _, stopped := range []string{"", "ended", "spam"} {
		t.Run(stopped, func(t *testing.T) {
			old := slaTestConversation()
			old.Created, old.Updated, old.UnrepliedAt = now-1000, now-1000, now-1000
			old.SlaPolicyId, old.SlaAppliedAt = "policy", now-1000
			old.SlaDueAt = now + 60000
			current := slaCloneConversation(old)
			policy := &header.SLAPolicy{Id: "policy", FirstContactDueSec: 60}
			switch stopped {
			case "ended":
				current.State, current.Ended = "ended", now
				policy = nil
			case "spam":
				current.MarkedAsSpam = now
				policy = nil
			}
			previous := State{Conversation: old}
			state, events, err := previous.evaluateConversation(Object{Conversation: current, Revision: now}, nil, policy, calendar, false, now)
			if err != nil {
				t.Fatal(err)
			}
			if stopped == "" {
				opening := time.Date(2027, 2, 2, 9, 0, 0, 0, time.UTC).UnixMilli()
				if len(events) != 0 || state.NextCheck != opening || state.Conversation.SlaDueAt != old.SlaDueAt {
					t.Fatalf("outside-hours evaluation changed the target: %+v", state)
				}
			} else if len(events) != 1 || events[0].Type != Cancelled || state.NextCheck != 0 || state.Conversation.SlaDueAt != 0 {
				t.Fatalf("stopped target was postponed instead of cancelled: %+v", state)
			}
		})
	}
}

func TestSLAEvaluationEventRetry(t *testing.T) {
	c := slaTestConversation()
	o := Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Revision: c.Created, Conversation: c}
	var history []*header.Event
	var mu sync.Mutex
	calls := 0
	callbackErr := errors.New("event save failed")
	results := make(chan error, 2)
	engine := buildSLALib(context.Background(), nil, "convo", Adapter{
		ReadObject: func(context.Context, string, string, string) (*Object, error) { return &o, nil },
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]*header.Event(nil), history...), nil
		},
		OnSLAEvent: func(_ context.Context, event Event) error {
			mu.Lock()
			defer mu.Unlock()
			calls++
			if calls == 1 {
				results <- callbackErr
				return callbackErr
			}
			record, err := RecordEvent(event)
			if err == nil {
				history = append(history, record)
				CopyConversationSLA(c, event.Conversation)
			}
			results <- err
			return err
		},
	})
	engine.now = func() int64 { return o.Revision }
	engine.account = func(string, bool) (*apb.Account, error) { return &apb.Account{}, nil }
	engine.InitAccount(c.AccountId)
	engine.policies[c.AccountId] = []*header.SLAPolicy{{Id: "policy", AccountId: c.AccountId, RecordType: "conversation", Created: c.Created - 1, FirstContactDueSec: 60}}
	if err := engine.Apply(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := <-results; !errors.Is(err, callbackErr) {
		t.Fatalf("first callback error=%v", err)
	}
	engine.eventTasks.Wait()
	if len(history) != 0 || len(engine.jobs) == 0 || c.SlaDueAt != 0 {
		t.Fatal("failed callback lost its retry or changed the object")
	}
	if err := engine.Apply(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	time.Sleep(100 * time.Millisecond)
	if err := <-results; err != nil {
		t.Fatal(err)
	}
	engine.eventTasks.Wait()
	if len(history) != 1 || calls != 2 || c.SlaDueAt != c.Created+60000 {
		t.Fatalf("retry failed: events=%d calls=%d due=%d", len(history), calls, c.SlaDueAt)
	}
}

func TestSLAWorkerRetriesFailedBreachDelivery(t *testing.T) {
	c := slaTestConversation()
	o := Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Revision: c.Created, Conversation: c}
	var history []*header.Event
	failure := errors.New("injected event persistence failure")
	fail := false
	engine := buildSLALib(context.Background(), nil, "convo", Adapter{
		ReadObject:       func(context.Context, string, string, string) (*Object, error) { return &o, nil },
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) { return history, nil },
		OnSLAEvent: func(_ context.Context, e Event) error {
			if fail {
				return failure
			}
			ev, err := RecordEvent(e)
			if err != nil {
				return err
			}
			history = append(history, ev)
			CopyConversationSLA(c, e.Conversation)
			return nil
		},
	})
	now := c.Created
	engine.now = func() int64 { return now }
	engine.account = func(string, bool) (*apb.Account, error) { return &apb.Account{}, nil }
	engine.InitAccount(c.AccountId)
	engine.policies[c.AccountId] = []*header.SLAPolicy{{Id: "policy", AccountId: c.AccountId, RecordType: "conversation", Created: c.Created - 1, FirstContactDueSec: 30}}
	if err := engine.Apply(context.Background(), o); err != nil {
		t.Fatal(err)
	}
	engine.eventTasks.Wait()
	fail = true
	now += 30000
	row := slaObjectRow(o)
	if err := engine.process(context.Background(), row, now); !errors.Is(err, failure) {
		t.Fatalf("worker error = %v, want callback failure", err)
	}
	engine.eventTasks.Wait()
	if len(engine.jobs) == 0 || c.SlaBreachCount != 0 {
		t.Fatal("failed delivery lost retry jobs or committed breach")
	}
	fail = false
	if err := engine.process(context.Background(), row, now); err != nil {
		t.Fatal(err)
	}
	engine.eventTasks.Wait()
	if c.SlaBreachCount != 1 || len(engine.jobs) != 0 {
		t.Fatalf("retry: breaches=%d jobs=%d", c.SlaBreachCount, len(engine.jobs))
	}
	if err := engine.process(context.Background(), row, now); err != nil {
		t.Fatal(err)
	}
	engine.eventTasks.Wait()
	if c.SlaBreachCount != 1 || len(history) != 2 {
		t.Fatalf("duplicate breach: count=%d events=%d", c.SlaBreachCount, len(history))
	}
}

func TestSLAInitializationLogsFailureAndCanRetry(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	engine := buildSLALib(ctx, nil, "convo", Adapter{
		ReadObject:       func(context.Context, string, string, string) (*Object, error) { return nil, nil },
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) { return nil, nil },
		OnSLAEvent:       func(context.Context, Event) error { return nil },
	})
	engine.InitAccount("ac_test") // Must log instead of panicking.
	if engine.requireAccount("ac_test") == nil {
		t.Fatal("failed initialization marked ready")
	}
	engine.ctx = context.Background()
	engine.InitAccount("ac_test")
	if err := engine.requireAccount("ac_test"); err != nil {
		t.Fatal(err)
	}
}

func TestSLAClosedOutsideHoursDoesNotBreach(t *testing.T) {
	at := time.Date(2027, 2, 1, 16, 58, 0, 0, time.UTC).UnixMilli()
	now := at + 62*60000
	cal := &apb.Account{Timezone: new("UTC"), BusinessHours: &apb.BusinessHours{WorkingDays: []*apb.BusinessHours_WorkingDay{{Weekday: new("Everyday"), StartTime: new("09:00"), EndTime: new("17:00")}}}}
	for _, breached := range []bool{false, true} {
		old := slaTestConversation()
		old.Created, old.Updated, old.UnrepliedAt = at, at, at
		old.SlaPolicyId, old.SlaAppliedAt, old.SlaDueAt = "policy", at, at+60000
		if breached {
			old.SlaBreachCount, old.FirstResponseSlaBreached = 1, at+60000
		}
		current := slaCloneConversation(old)
		current.State, current.Ended, current.Updated = "ended", now, now
		state, events, err := (State{Conversation: old, BreachCount: old.SlaBreachCount}).evaluateConversation(Object{Conversation: current, Revision: now}, nil, nil, cal, false, now)
		if err != nil {
			t.Fatal(err)
		}
		if len(events) != 1 || events[0].Type != Cancelled || state.NextCheck != 0 || state.Conversation.SlaDueAt != 0 {
			t.Fatalf("close outside hours: %+v events=%v", state, events)
		}
		if state.Conversation.SlaBreachCount != old.SlaBreachCount || state.Conversation.FirstResponseSlaBreached != old.FirstResponseSlaBreached {
			t.Fatal("closing changed existing breach counters")
		}
	}
}

func TestSLAWorkerMissingObjectFinishesJob(t *testing.T) {
	for _, missing := range []bool{false, true} {
		readErr := error(errors.New("temporary database failure"))
		if missing {
			readErr = &log.AError{Code: "missing_resource"}
		}
		engine := buildSLALib(context.Background(), nil, "convo", Adapter{
			ReadObject: func(context.Context, string, string, string) (*Object, error) { return nil, readErr },
			ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) {
				t.Fatal("missing object read history")
				return nil, nil
			},
			OnSLAEvent: func(context.Context, Event) error { t.Fatal("missing object emitted event"); return nil },
		})
		now := slaIntegrationStart
		engine.now = func() int64 { return now }
		engine.InitAccount("ac_missing")
		row := slaObjectRow(Object{AccountID: "ac_missing", Type: "conversation", ID: "missing"})
		if err := engine.enqueue(context.Background(), row, now); err != nil {
			t.Fatal(err)
		}
		err := engine.process(context.Background(), row, now)
		if missing {
			if err != nil || len(engine.jobs) != 0 || len(engine.pending) != 0 {
				t.Fatalf("missing object retained jobs: %v", err)
			}
		} else if err == nil || len(engine.jobs) == 0 {
			t.Fatal("temporary failure lost retry")
		}
	}
}

func TestSLAJobCacheExpiry(t *testing.T) {
	engine := buildSLALib(context.Background(), nil, "convo", Adapter{
		ReadObject:       func(context.Context, string, string, string) (*Object, error) { return nil, nil },
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) { return nil, nil },
		OnSLAEvent:       func(context.Context, Event) error { return nil },
	})
	now := slaIntegrationStart
	engine.now = func() int64 { return now }
	engine.InitAccount("ac_expiry")
	row := slaObjectRow(Object{AccountID: "ac_expiry", Type: "conversation", ID: "expired"})
	if err := engine.enqueue(context.Background(), row, now); err != nil {
		t.Fatal(err)
	}
	now += 7776000000
	if err := engine.recoverAccount(context.Background(), row.Account); err != nil {
		t.Fatal(err)
	}
	if len(engine.jobs) != 0 || len(engine.pending) != 0 {
		t.Fatal("expired jobs or wakeups retained")
	}
	if !engine.accounts[row.Account] {
		t.Fatal("account was evicted")
	}
	if len(engine.loadedHours[row.Account]) != 26 {
		t.Fatal("hour cache is not bounded")
	}
	// Expiry of one job must not remove a newer wakeup for the same object.
	if err := engine.enqueue(context.Background(), row, now); err != nil {
		t.Fatal(err)
	}
	old := slaJob{AccountID: row.Account, ObjectType: row.Type, ObjectID: row.ID, ID: "old", Due: now - 1000, Hour: now / 3600000, ExpiresAt: now}
	engine.putJob(old)
	if err := engine.recoverAccount(context.Background(), row.Account); err != nil {
		t.Fatal(err)
	}
	if len(engine.jobs) != 1 || engine.pending[row] == 0 {
		t.Fatal("expiry removed the live retry")
	}
	// A worker owns its snapshot until completion; pruning must not race it.
	engine.putJob(old)
	engine.processingJobs[old.key()] = old.WriteTS
	if err := engine.recoverAccount(context.Background(), row.Account); err != nil {
		t.Fatal(err)
	}
	if _, ok := engine.jobs[old.key()]; !ok {
		t.Fatal("pruned a job currently being processed")
	}
}

func TestSLAPendingStartDoesNotDuplicateAndReplyClearsDeadline(t *testing.T) {
	t.Run("reply_before_deadline", func(t *testing.T) { testSLAPendingStartReply(t, 1000) })
	t.Run("reply_after_deadline", func(t *testing.T) { testSLAPendingStartReply(t, 121000) })
}

func TestSLALifecycleDueAtIgnoresSupersededApplication(t *testing.T) {
	const first = int64(1793069494059)
	const current = first + 2
	c := &header.Conversation{Id: "convo", AccountId: "acc", SlaPolicyId: "sla5", SlaAppliedAt: current, UnrepliedAt: 1793070016947}
	event := func(id, typ, kind string, applied, started, created, due int64) *header.Event {
		return &header.Event{
			Id: id, Type: typ, Created: created,
			SourceEventId: fmt.Sprintf("%s:sla:acc:convo:sla5:%d:%s:%d", typ, applied, kind, started),
			Data: &header.Data{
				Conversation: &header.Conversation{SlaPolicyId: "sla5", SlaAppliedAt: applied},
				SlaEvent:     &header.SLAEvent{SlaPolicyId: "sla5", SlaType: kind, StartedAt: started, DueAt: due},
			},
		}
	}
	history := []*header.Event{
		event("old-start", "sla_started", "first_response", first, first, first, 1793069614059),
		event("start", "sla_started", "first_response", current, current, current, 1793069614061),
		event("clear", "sla_cleared", "first_response", current, current, 1793069816021, 1793069614061),
		event("next", "sla_started", "next_response", current, 1793070016947, 1793070026266, 1793070316947),
		event("next-duplicate", "sla_started", "next_response", current, 1793070016947, 1793070047067, 1793070316947),
	}
	if due := ConversationLifecycleDueAt(c, history); due != 1793070316947 {
		t.Fatalf("active next response deadline = %d", due)
	}
	history = append(history, event("next-clear", "sla_cleared", "next_response", current, 1793070016947, 1793070425685, 1793070316947))
	if due := ConversationLifecycleDueAt(c, history); due != 0 {
		t.Fatalf("cleared conversation resurrected deadline %d", due)
	}
	// A late completion of the previous turn must not clear a newer turn.
	c.UnrepliedAt = 1793070500000
	history = append(history,
		event("new-turn", "sla_started", "next_response", current, 1793070500000, 1793070500001, 1793070800000),
		event("late-clear", "sla_cleared", "next_response", current, 1793070016947, 1793070500002, 1793070316947),
	)
	if due := ConversationLifecycleDueAt(c, history); due != 1793070800000 {
		t.Fatalf("new customer turn lost deadline: %d", due)
	}
}

func TestSLALifecycleDueAtDoesNotReviveEarlierTurn(t *testing.T) {
	const applied = int64(1793088140763)
	const oldDue = int64(1793089312196)
	const turn = int64(1793093817534)
	c := &header.Conversation{Id: "convo", AccountId: "acc", State: "active", Created: applied, Updated: turn + 100,
		SlaPolicyId: "sla5", SlaAppliedAt: applied, UnrepliedAt: turn}
	event := func(id, typ, kind string, start, created, due int64) *header.Event {
		return &header.Event{Id: id, Type: typ, Created: created,
			SourceEventId: fmt.Sprintf("%s:sla:acc:convo:sla5:%d:%s:%d", typ, applied, kind, start),
			Data: &header.Data{Conversation: &header.Conversation{SlaPolicyId: "sla5", SlaAppliedAt: applied},
				SlaEvent: &header.SLAEvent{SlaPolicyId: "sla5", SlaType: kind, StartedAt: start, DueAt: due}}}
	}
	history := []*header.Event{
		event("orphan-next", "sla_started", "next_response", oldDue-300000, oldDue-300000, oldDue),
		slaTestMessage("agent-reply", "agent", 1793093805079),
		slaTestMessage("customer", "user", turn),
		event("current", "sla_started", "next_response", turn, turn+41, turn+300000),
	}
	c.LastMessageSent = history[2]
	if got := ConversationLifecycleDueAt(c, history); got != turn+300000 {
		t.Fatalf("new turn inherited old deadline: got %d want %d", got, turn+300000)
	}
	history = append(history, event("orphan-first", "sla_started", "first_response", applied, applied, applied+120000))
	if got := ConversationLifecycleDueAt(c, history); got != turn+300000 {
		t.Fatalf("answered first response revived its deadline: %d", got)
	}
	history = append(history, event("cancel", "sla_cancelled", "next_response", turn, turn+12741, turn+300000))
	c.UnrepliedAt, c.Updated = 0, turn+12741
	if got := ConversationLifecycleDueAt(c, history); got != 0 {
		t.Fatalf("cancelled turn resurrected old deadline: %d", got)
	}
}

func testSLAPendingStartReply(t *testing.T, replyDelay int64) {
	t.Helper()
	ctx := context.Background()
	c := slaTestConversation()
	c.Updated = c.Created
	var mu sync.Mutex
	history := []*header.Event{slaTestMessage("user", "user", c.Created)}
	release := make(chan struct{})
	entered := make(chan struct{}, 8)
	var once sync.Once
	unblock := func() { once.Do(func() { close(release) }) }
	defer unblock()
	object := func() Object {
		mu.Lock()
		defer mu.Unlock()
		return Object{AccountID: c.AccountId, Type: "conversation", ID: c.Id, Revision: c.Updated, Conversation: slaCloneConversation(c)}
	}
	engine := buildSLALib(ctx, nil, "convo", Adapter{
		ReadObject: func(context.Context, string, string, string) (*Object, error) {
			o := object()
			return &o, nil
		},
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) {
			mu.Lock()
			defer mu.Unlock()
			return append([]*header.Event(nil), history...), nil
		},
		OnSLAEvent: func(_ context.Context, e Event) error {
			if e.Type == Started {
				entered <- struct{}{}
				<-release
			}
			ev, err := RecordEvent(e)
			if err != nil {
				return err
			}
			mu.Lock()
			defer mu.Unlock()
			history = append(history, ev)
			CopyConversationSLA(c, e.Conversation)
			c.SlaDueAt = ConversationLifecycleDueAt(c, history)
			return nil
		},
	})
	engine.account = func(string, bool) (*apb.Account, error) { return &apb.Account{}, nil }
	engine.InitAccount(c.AccountId)
	engine.policies[c.AccountId] = []*header.SLAPolicy{{Id: "policy", AccountId: c.AccountId, RecordType: "conversation", Created: c.Created - 1, FirstContactDueSec: 120, ContactIntervalSec: 300}}
	o := object()
	if err := engine.applyAt(ctx, o, slaTestNow); err != nil {
		t.Fatal(err)
	}
	<-entered // The start exists only in the blocked callback, not history.
	if err := engine.applyAt(ctx, o, slaTestNow+2); err != nil {
		t.Fatal(err)
	}
	// A reply arrives while the start is still being delivered. Apply must
	// return without waiting for the callback's host lock, retaining a wakeup.
	mu.Lock()
	reply := slaTestMessage("reply", "agent", slaTestNow+replyDelay)
	history = append(history, reply)
	c.LastMessageSent, c.UnrepliedAt, c.Updated = reply, 0, slaTestNow+replyDelay
	mu.Unlock()
	if err := engine.applyAt(ctx, object(), slaTestNow+replyDelay); err != nil {
		t.Fatal(err)
	}
	unblock()
	engine.eventTasks.Wait()
	mu.Lock()
	starts := 0
	for _, ev := range history {
		if ev.Type == "sla_started" {
			starts++
		}
	}
	mu.Unlock()
	if starts != 1 {
		t.Fatalf("pending delivery produced %d SLA starts, want 1", starts)
	}
	if err := engine.process(ctx, slaObjectRow(o), slaTestNow+replyDelay); err != nil {
		t.Fatal(err)
	}
	engine.eventTasks.Wait()
	mu.Lock()
	defer mu.Unlock()
	completed := 0
	starts, breaches := 0, 0
	for _, ev := range history {
		if ev.Type == "sla_started" {
			starts++
		}
		if ev.Type == "sla_breached" {
			breaches++
		}
		if ev.Type == "sla_completed" || ev.Type == "sla_cleared" {
			completed++
		}
	}
	if starts != 1 || completed != 1 || c.SlaDueAt != 0 {
		t.Fatalf("reply did not clear SLA: starts=%d completed=%d due=%d", starts, completed, c.SlaDueAt)
	}
	if replyDelay > 120000 && (breaches != 1 || c.SlaBreachCount != 1) {
		t.Fatalf("late reply lost breach history: events=%d count=%d", breaches, c.SlaBreachCount)
	}
}
