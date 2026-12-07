package slalib

import (
	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
)

// Domain supplies the business rules of one object type (conversation, ticket,
// record). The engine owns scheduling, job storage, policy storage, statistics
// and event delivery; a domain owns eligibility, policy matching, deadline
// calculation and the SLA projection carried on its objects.
//
// Implementations must be deterministic and free of storage access. They must
// not mutate their inputs: the engine may evaluate the same facts again.
type Domain interface {
	// Type is the object type handled by the domain. It is also the
	// header.SLAPolicy.RecordType of the domain's policies.
	Type() string

	// ValidatePolicy checks the domain-specific part of a normalized policy:
	// conditions and supported targets. Common fields (name, action, durations,
	// start trigger) are validated by the engine afterwards.
	ValidatePolicy(account string, policy *header.SLAPolicy) error

	// ValidateObject checks that the object carries exactly this domain's
	// payload and that the payload identity matches AccountID and ID.
	ValidateObject(o Object) error

	// HasProjection reports whether the object still carries SLA fields from a
	// previous application. The engine does not evaluate objects of accounts
	// without a policy of this type, even with a projection; hosts may use it
	// to hide or clear a stale projection.
	HasProjection(o Object) bool

	// ValidateEvent rejects a history event that belongs to another object.
	ValidateEvent(o Object, event *header.Event) error

	// Replay rebuilds the evaluation state from the object's SLA records,
	// sorted by revision, record time and ID.
	Replay(records []Event) State

	// Evaluate selects the policy application for the object and computes the
	// next state and transitions. NewApplication reports whether a policy
	// application started in this evaluation (it drives usage statistics).
	// A change of application or projection without any target transition is
	// returned as an Updated event; State itself is never persisted.
	Evaluate(in Evaluation) (next State, events []Event, newApplication bool, err error)
}

// Evaluation is the input of Domain.Evaluate.
type Evaluation struct {
	Object Object
	// State is replayed from history. Evaluate receives its own copy.
	State State
	// History is the object's complete, deduplicated history sorted by time.
	History []*header.Event
	// Policies are this type's policies of the account, ordered by rank.
	Policies []*header.SLAPolicy
	Now      int64
	// Calendar returns the business calendar to evaluate with. A running
	// application keeps the calendar pinned in its history; a new application
	// (or needed=true without a pinned calendar) reads the account's current
	// calendar. With needed=false and nothing pinned it returns an unrestricted
	// calendar without any lookup.
	Calendar func(state State, newApplication, needed bool) (*apb.Account, error)
}
