package slalib

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/subiz/goutils/clock"
	"github.com/subiz/header"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/structpb"
)

// MetadataKey is the payload field where RecordEvent keeps the metadata used to
// reconstruct the SLA evaluation. Hosts strip it from copies sent to clients
// and must keep it in storage.
const MetadataKey = "_sla_metadata"

const slaMetadataKey = MetadataKey

// RecordEvent converts a transition into the header.Event the host persists
// in its event store. Metadata needed to replay the evaluation (revision,
// policy snapshot, pinned calendar, durations, application time) is kept in
// the payload under a private key, hidden from clients. The policy snapshot
// and calendar are kept only on started events that pin them (application
// start, or a refresh before the previous copy expires). The event keeps the
// full object snapshot so hosts can publish it (workflows read custom fields);
// pass it through StoredEvent before writing it to the event store.
func RecordEvent(record Event) (*header.Event, error) {
	event := slaHeaderEvent(record)
	if record.Target != nil {
		record.DurationSec, record.RemindSec = record.Target.DurationSec, record.Target.RemindSec
	}
	metadata := map[string]any{
		"Revision":    record.Revision,
		"DurationSec": record.DurationSec,
		"RemindSec":   record.RemindSec,
		"Fingerprint": record.Fingerprint,
	}
	if record.PolicySnapshot != nil {
		metadata["PolicySnapshot"] = record.PolicySnapshot
	}
	if record.Timezone != "" {
		metadata["Timezone"] = record.Timezone
	}
	if record.BusinessHours != nil {
		metadata["BusinessHours"] = record.BusinessHours
	}
	if record.AppliedAt != 0 {
		// Conversation keys also encode it; other domains rely on this field.
		metadata["AppliedAt"] = record.AppliedAt
	}
	raw, err := json.Marshal(metadata)
	if err != nil {
		return nil, err
	}
	event.Payload = &structpb.Struct{Fields: map[string]*structpb.Value{slaMetadataKey: structpb.NewStringValue(string(raw))}}
	return event, nil
}

// ReadRecord decodes an SLA event saved by RecordEvent. It reports false for
// events that are not SLA transitions.
func ReadRecord(event *header.Event) (Event, bool, error) {
	if !strings.HasPrefix(event.GetType(), "sla_") || event.GetData().GetSlaEvent() == nil {
		return Event{}, false, nil
	}
	r := slaLibraryEvent(event, event.Created)
	if raw := event.GetPayload().GetFields()[slaMetadataKey].GetStringValue(); raw != "" {
		var metadata Event
		if err := json.Unmarshal([]byte(raw), &metadata); err != nil {
			return r, false, fmt.Errorf("slalib: invalid event metadata %s: %w", event.Id, err)
		}
		r.PolicySnapshot = metadata.PolicySnapshot
		r.Revision = metadata.Revision
		r.Timezone = metadata.Timezone
		r.BusinessHours = metadata.BusinessHours
		r.DurationSec, r.RemindSec = metadata.DurationSec, metadata.RemindSec
		r.Fingerprint = metadata.Fingerprint
		if metadata.AppliedAt != 0 {
			r.AppliedAt = metadata.AppliedAt
		}
	}
	if r.Target != nil {
		r.Target.DurationSec, r.Target.RemindSec = r.DurationSec, r.RemindSec
	}
	return r, true, nil
}

func slaRecords(events []*header.Event) ([]Event, error) {
	var records []Event
	for _, event := range events {
		r, ok, err := ReadRecord(event)
		if err != nil {
			return nil, err
		}
		if ok {
			records = append(records, r)
		}
	}
	sort.Slice(records, func(i, j int) bool {
		if records[i].Revision != records[j].Revision {
			return records[i].Revision < records[j].Revision
		}
		if records[i].RecordedAt != records[j].RecordedAt {
			return records[i].RecordedAt < records[j].RecordedAt
		}
		return records[i].ID < records[j].ID
	})
	return records, nil
}

// slaNormalizeHistory deduplicates and sorts the history, rejecting events of
// another account or (per the domain) another object.
func slaNormalizeHistory(dom Domain, o Object, events []*header.Event) ([]*header.Event, error) {
	byID := make(map[string]*header.Event, len(events))
	history := make([]*header.Event, 0, len(events))
	for _, ev := range events {
		if ev == nil || ev.Id == "" {
			// An unidentified event cannot be deduplicated reliably. Ignore it
			// rather than blocking every recomputation of this object.
			continue
		}
		if ev.AccountId != "" && ev.AccountId != o.AccountID {
			return nil, fmt.Errorf("slalib: event belongs to another account")
		}
		if err := dom.ValidateEvent(o, ev); err != nil {
			return nil, err
		}
		if prior := byID[ev.Id]; prior != nil {
			if !proto.Equal(prior, ev) {
				return nil, fmt.Errorf("slalib: conflicting event ID %s", ev.Id)
			}
			continue
		}
		byID[ev.Id] = ev
		history = append(history, ev)
	}
	sort.SliceStable(history, func(i, j int) bool {
		a, b := slaEventTime(history[i]), slaEventTime(history[j])
		if a == b {
			return history[i].Id < history[j].Id
		}
		return a < b
	})
	return history, nil
}

func slaLibraryEvent(ev *header.Event, now int64) Event {
	t := ev.GetData().GetSlaEvent()
	kind := EventType(ev.Type)
	if ev.Type == "sla_cleared" || ev.Type == "sla_completed" {
		kind = Completed
	}
	key := ev.SourceEventId
	for _, prefix := range []string{"sla_started:", "sla_cleared:", "sla_completed:", "sla_cancelled:", "sla_due_soon:"} {
		key = strings.TrimPrefix(key, prefix)
	}
	target := &TargetState{Key: key, Kind: t.SlaType, StartedAt: t.StartedAt, CompletedAt: t.CompletedAt, DueAt: t.DueAt, BreachedAt: t.BreachedAt}
	if kind == Updated {
		target = nil
	}
	at := now
	if kind == Breached {
		at = t.BreachedAt
	}
	if kind == Completed {
		at = t.CompletedAt
	}
	if kind == Cancelled && target != nil {
		target.CancelledAt = now
	}
	if kind == DueSoon && target != nil {
		target.RemindedAt = now
	}
	appliedAt := ev.GetData().GetConversation().GetSlaAppliedAt()
	objectType := t.RecordType
	if objectType == "" {
		objectType = "conversation" // Events recorded before record_type was set.
	}
	if parts := strings.Split(key, ":"); len(parts) == 7 {
		if at, err := strconv.ParseInt(parts[4], 10, 64); err == nil {
			appliedAt = at
		}
	}
	return Event{ID: ev.Id, AccountID: ev.AccountId, ObjectType: objectType, ObjectID: t.RecordId, Type: kind, Conversation: slaCompactConversation(ev.GetData().GetConversation()), Ticket: ev.GetData().GetTicket(), Record: ev.GetData().GetRecord(), PolicyID: t.SlaPolicyId, AppliedAt: appliedAt, Target: target, At: at, RecordedAt: now}
}

// Conversation's event adapter uses the same wire representation as its legacy
// SLA timeline. The library itself delivers Event, not service broadcasts.
// StoredEvent returns the form of ev to persist in the host event store. For
// an SLA event the conversation snapshot drops content SLA never reads (custom
// fields, ratings, analysis, media, routing), so long-lived conversations do
// not grow their event partition with copies; the event published to clients
// and workflows keeps the full snapshot. Other events are returned unchanged.
// ev is not modified.
func StoredEvent(ev *header.Event) *header.Event {
	if ev == nil || ev.GetData().GetSlaEvent() == nil || !strings.HasPrefix(ev.GetType(), "sla_") || ev.GetData().GetConversation() == nil {
		return ev
	}
	out := proto.Clone(ev).(*header.Event)
	out.Data.Conversation = slaStoredConversation(out.Data.Conversation)
	return out
}

func slaHeaderEvent(e Event) *header.Event {
	typ := string(e.Type)
	if e.Type == Completed {
		typ = "sla_completed"
		if e.Target != nil && e.Target.BreachedAt > 0 {
			typ = "sla_cleared"
		}
	}
	if e.Policy != nil {
		objectType := e.ObjectType
		if objectType == "" {
			objectType = "conversation"
		}
		typ = objectType + "_sla_policy_" + string(e.Type)[len("sla_policy_"):]
	}
	ev := &header.Event{Id: e.ID, AccountId: e.AccountID, Type: typ, Created: e.RecordedAt, Data: &header.Data{Conversation: e.Conversation, Ticket: e.Ticket, Record: e.Record, ConversationSlaPolicy: e.Policy}}
	if e.Target != nil {
		t := e.Target
		status := "active"
		switch e.Type {
		case Breached:
			status = "breached"
		case Completed:
			status = "met"
		case Cancelled:
			status = "cancelled"
		}
		ev.Data.SlaEvent = &header.SLAEvent{Id: e.ID, AccountId: e.AccountID, RecordId: e.ObjectID, RecordType: e.ObjectType, SlaPolicyId: e.PolicyID, SlaType: t.Kind, StartedAt: t.StartedAt, DueAt: t.DueAt, BreachedAt: t.BreachedAt, CompletedAt: t.CompletedAt, Status: status}
		ev.SourceEventId = t.Key
		if e.Type != Breached {
			ev.SourceEventId = typ + ":" + t.Key
		}
	} else if e.Type == Updated {
		// No target: the SLA event only identifies the object and application.
		ev.Data.SlaEvent = &header.SLAEvent{Id: e.ID, AccountId: e.AccountID, RecordId: e.ObjectID, RecordType: e.ObjectType, SlaPolicyId: e.PolicyID, Status: "updated"}
	}
	return ev
}

func slaTimeMs(at int64) int64 {
	if at == 0 {
		return 0
	}
	return clock.UnixMili(at)
}

func slaEventTime(e *header.Event) int64 {
	if e.GetEventTime() > 0 {
		return slaTimeMs(e.GetEventTime())
	}
	return slaTimeMs(e.GetCreated())
}
