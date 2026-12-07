package slalib

import (
	"context"

	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
)

// Object carries both the object's identity and its service data. Loaded
// objects must have exactly one payload matching Type, AccountID and ID.
// Durable jobs use the identity fields to look up fresh data through ReadObject.
type Object struct {
	AccountID string
	Type      string // Domain type: conversation, ticket, record. Must be registered.
	ID        string
	// Revision is a positive, durable, monotonically increasing business version
	// per object, covering its business payload. New/backfilled events also enqueue
	// recomputation, even when they do not change this object revision.
	// SLA event projection does not increment it. The host persists this revision.
	Revision     int64
	Conversation *header.Conversation
	Ticket       *header.Ticket `json:",omitempty"`
	Record       *header.Record
}

// Adapter supplies service persistence and asynchronous event handling.
// Callbacks must honor ctx and must not recursively call Apply.
type Adapter struct {
	// ReadObject returns the latest fully loaded object; nil, nil means deleted.
	ReadObject func(ctx context.Context, AccountID string, Type string, ID string) (*Object, error)
	// ReadObjectEvents returns all persisted events, including SLA events and metadata.
	// The host does not classify SLA actions or filter out events based on SLA
	// rules. The service event store is the only authoritative history.
	ReadObjectEvents func(ctx context.Context, accountID, objectType, objectID string) ([]*header.Event, error)

	// OnSLAEvent persists the event and performs service notifications in a goroutine.
	// Preserve event metadata through RecordEvent. Errors are logged asynchronously
	// and do not propagate to the evaluation or policy caller.
	OnSLAEvent func(ctx context.Context, event Event) error
}

// Event carries a transition to the asynchronous service callback.
// Target events carry ObjectID, the payload matching ObjectType and
// Target. Policy events carry Policy, with no object payload or Target and zero
// AppliedAt. Policy contains saved data, or the last data before deletion.
type Event struct {
	ID         string // Identity persisted in service history.
	AccountID  string
	ObjectType string // Domain type of the object.
	Type       EventType

	ObjectID     string
	Conversation *header.Conversation
	Ticket       *header.Ticket `json:",omitempty"`
	Record       *header.Record

	PolicyID   string
	Policy     *header.SLAPolicy
	AppliedAt  int64
	Target     *TargetState
	At         int64 // Effective business timestamp.
	RecordedAt int64 // Time the engine observed the event.

	// Metadata retained in history to reconstruct SLA evaluation.
	PolicySnapshot         *header.SLAPolicy `json:",omitempty"`
	Revision               int64
	Timezone               string             `json:",omitempty"`
	BusinessHours          *apb.BusinessHours `json:",omitempty"`
	DurationSec, RemindSec int64
	Fingerprint            string
}

// State is an in-memory view reconstructed from SLA history for evaluation.
// It is not stored in a state table or in jobs, and is not supplied by callers.
type State struct {
	// InputRevision is the latest accepted business snapshot version. It is
	// recorded on transition history to reject older Apply inputs.
	InputRevision int64
	// ApplicationKey combines the policy ID and application timestamp. It identifies
	// the application derived from business data and previously persisted state;
	// callers never provide it to Apply. Ordinary updates, retries and policy
	// edits do not start a new application.
	ApplicationKey string
	// PolicySnapshot is a durable copy selected at application start. It survives
	// edits, disablement and deletion of the policy. Nil records no matching set
	// policy. The snapshot is obtained from retained start history.
	PolicySnapshot *header.SLAPolicy
	// Timezone and BusinessHours are pinned at application start.
	Timezone      string
	BusinessHours *apb.BusinessHours

	// MatchFingerprint captures only business fields relevant to selection,
	// excluding policy revisions, SLA projection fields and unrelated updates.
	MatchFingerprint string
	PolicyID         string
	AppliedAt        int64
	Targets          []TargetState
	DueAt            int64 // Earliest active deadline, including already breached targets.
	BreachCount      int64

	// Evaluation snapshot and scheduling information. These fields are rebuilt
	// from history or calculated in memory; State is never persisted as a row.
	// The domain keeps its own object snapshot in the field of its type.
	Conversation *header.Conversation
	Ticket       *header.Ticket `json:",omitempty"`
	Record       *header.Record `json:",omitempty"`
	Eligible     bool
	EvaluatedAt  int64
	NextCheck    int64
	Dirty        bool
}

// TargetState describes one obligation and its lifecycle.
// Key identifies the policy application and cycle, not its deadline or assignee.
// CompletedAt and CancelledAt are mutually exclusive.
type TargetState struct {
	Key         string
	Kind        string // first_response, next_response, first_contact, next_contact, stage
	StartedAt   int64
	DurationSec int64
	RemindSec   int64 // Working seconds before deadline; zero disables reminders.
	CompletedAt int64
	CancelledAt int64
	DueAt       int64
	RemindedAt  int64
	BreachedAt  int64
}

type EventType string

const (
	Started   EventType = "sla_started"
	DueSoon   EventType = "sla_due_soon"
	Breached  EventType = "sla_breached"
	Completed EventType = "sla_completed"
	Cancelled EventType = "sla_cancelled"
	// Updated carries no target. A domain emits it when its evaluation changes
	// the application or the object's SLA projection without any target
	// transition (an application with no open target yet, or a cleared
	// application that had none open), so the change is stored in history.
	// Like Started, it pins the policy snapshot of a new application.
	Updated       EventType = "sla_updated"
	PolicyCreated EventType = "sla_policy_created"
	PolicyUpdated EventType = "sla_policy_updated"
	PolicyDeleted EventType = "sla_policy_deleted"
)
