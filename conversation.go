package slalib

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
	"github.com/subiz/log"
	"google.golang.org/protobuf/proto"
)

func slaFingerprint(c *header.Conversation) string {
	tags := make([]string, 0, len(c.Tags))
	for _, t := range c.Tags {
		tags = append(tags, t.GetId())
	}
	sort.Strings(tags)
	raw, _ := json.Marshal([]any{tags, c.GetTouchpoint(), c.GetState(), c.GetCreated(), c.GetMarkedAsSpam() > 0, c.GetCall().GetIsMissed(), c.GetCall().GetDirection(), c.GetEnded() > 0, c.GetIsTesting()})
	digest := sha256.Sum256(raw)
	return hex.EncodeToString(digest[:])
}

func slaCloneConversation(c *header.Conversation) *header.Conversation {
	if c == nil {
		return nil
	}
	return proto.Clone(c).(*header.Conversation)
}

func slaCompactConversation(c *header.Conversation) *header.Conversation {
	if c == nil {
		return nil
	}
	return compactConversationSLAEvent(&header.Event{Data: &header.Data{Conversation: c}}).GetData().GetConversation()
}

func hasConversationSLAProjection(c *header.Conversation) bool {
	return c.GetSlaPolicyId() != "" || c.GetSlaAppliedAt() != 0 || c.GetSlaDueAt() != 0 || c.GetSlaBreachCount() != 0 || c.GetFirstResponseSlaBreached() != 0 || c.GetNextResponseSlaBreached() != 0
}

// selectSLAApplication preserves a running policy snapshot until a business
// selection boundary chooses a different application. Legacy projections seed
// the previous state when no SLA history is retained.
func selectSLAApplication(o Object, history []*header.Event, policies []*header.SLAPolicy, d *State, now int64) (*header.SLAPolicy, bool, error) {
	c := o.Conversation
	old := d.Conversation
	if old == nil {
		old = c
	}
	if d.Conversation == nil && c.SlaPolicyId != "" {
		d.PolicyID, d.AppliedAt = c.SlaPolicyId, c.SlaAppliedAt
		d.ApplicationKey = c.SlaPolicyId + ":" + strconv.FormatInt(c.SlaAppliedAt, 10)
		for _, p := range policies {
			if p.Id == c.SlaPolicyId {
				d.PolicySnapshot = cloneSLAPolicy(p)
				break
			}
		}
		d.Eligible = conversationSLAEligible(c) && c.State != "ended" && c.Ended == 0
	}
	eligible := conversationSLAEligible(c) && c.GetState() != "ended" && c.GetEnded() == 0
	fingerprint := slaFingerprint(c)
	waiting := conversationSLACycleStart(c, history, now) > 0
	selectionBoundary := d.InputRevision == 0 || d.ApplicationKey == "" && waiting || fingerprint != d.MatchFingerprint || eligible && !d.Eligible
	selected := d.PolicySnapshot
	newApplication := false
	if eligible && waiting && selectionBoundary {
		candidate, e := selectConversationSLAPolicy(c, policies)
		if e != nil {
			return nil, false, e
		}
		if old.SlaPolicyId == "" || !d.Eligible || candidate.GetId() != d.PolicyID {
			selected = cloneSLAPolicy(candidate)
			newApplication = true
		}
	}
	if !eligible {
		selected = nil
	}
	return selected, newApplication, nil
}

// evaluateConversation returns the next state and transitions without storage
// access. The value receiver, caller-owned conversations and history are unchanged.
func (d State) evaluateConversation(o Object, history []*header.Event, selected *header.SLAPolicy, acc *apb.Account, newApplication bool, now int64) (State, []Event, error) {
	c := slaCloneConversation(o.Conversation)
	old := slaCloneConversation(d.Conversation)
	if old == nil {
		old = slaCloneConversation(c)
	}
	eligible := conversationSLAEligible(c) && c.GetState() != "ended" && c.GetEnded() == 0
	waiting := conversationSLACycleStart(c, history, now) > 0
	fingerprint := slaFingerprint(c)
	knownTargets := map[string]bool{}
	for _, ev := range history {
		if strings.HasPrefix(ev.GetType(), "sla_") && ev.GetData().GetSlaEvent() != nil {
			record := slaLibraryEvent(ev, ev.Created)
			if record.Target == nil {
				continue // sla_updated carries no target.
			}
			knownTargets[string(record.Type)+":"+record.Target.Key] = true
			// A cancelled/completed target may start again after a new customer turn.
			if record.Type == Cancelled || record.Type == Completed {
				delete(knownTargets, string(Started)+":"+record.Target.Key)
			} else if record.Type == Started {
				delete(knownTargets, string(Cancelled)+":"+record.Target.Key)
				delete(knownTargets, string(Completed)+":"+record.Target.Key)
			}
		}
	}
	var err error
	opening := now
	if eligible && (selected != nil || old.SlaPolicyId != "") {
		opening, err = NextBusinessTime(now, acc)
		if err != nil {
			return State{}, nil, err
		}
	}
	if opening > now {
		// Keep business times in the host snapshot; the worker reloads them at opening.
		d.InputRevision = o.Revision
		d.EvaluatedAt = now
		d.NextCheck = opening
		if d.Conversation == nil {
			d.Conversation = slaCompactConversation(c)
			d.BreachCount = c.SlaBreachCount
		}
		return d, nil, nil
	}
	if !eligible && (c.GetState() == "ended" || c.GetEnded() > 0) && old.GetSlaDueAt() > 0 {
		opening, err = NextBusinessTime(now, acc)
		if err != nil {
			return State{}, nil, err
		}
		if opening > now {
			// Closing outside working hours cancels targets without discovering
			// new breaches. Existing breach markers and counters stay intact.
			before := slaCloneConversation(old)
			before.UnrepliedAt = conversationSLACycleStart(old, history, now)
			deadlines := conversationSLADeadlines(before, history, selected, now)
			CopyConversationSLA(c, old)
			c.SlaDueAt, c.NextResponseSlaBreached = 0, 0
			var output []Event
			for _, kind := range []string{"first_response", "next_response"} {
				if deadlines[kind] == 0 {
					continue
				}
				ev := newConversationSLALifecycleEvent(before, kind, "sla_cancelled", 0, now, deadlines)
				ev.Data.Conversation = slaCloneConversation(c)
				output = append(output, slaLibraryEvent(ev, now))
			}
			d.Conversation, d.InputRevision, d.EvaluatedAt = slaCompactConversation(c), o.Revision, now
			d.DueAt, d.NextCheck, d.Eligible, d.Targets = 0, 0, false, nil
			return d, output, nil
		}
	}
	if newApplication && selected != nil && selected.Id == old.SlaPolicyId {
		old.SlaPolicyId = ""
		old.SlaAppliedAt = 0
	}
	emitted, next, err := computeConversationSLA(c, old, history, selected, acc, now)
	if err != nil {
		return State{}, nil, err
	}
	reminders, remindAt, err := conversationSLAReminders(c, slaHistoryWithReminders(history, d.Targets), selected, acc, now)
	if err != nil {
		return State{}, nil, err
	}
	emitted = append(emitted, reminders...)
	if remindAt > 0 && (next == 0 || remindAt < next) {
		next = remindAt
	}
	if !eligible {
		next = 0
	}
	if newApplication {
		d.ApplicationKey = c.SlaPolicyId + ":" + strconv.FormatInt(c.SlaAppliedAt, 10)
		d.PolicySnapshot = cloneSLAPolicy(selected)
		d.PolicyID = selected.GetId()
		d.AppliedAt = c.SlaAppliedAt
		d.Timezone, d.BusinessHours = acc.GetTimezone(), acc.GetBusinessHours()

	}
	if d.ApplicationKey == "" && c.SlaPolicyId != "" {
		d.ApplicationKey = c.SlaPolicyId + ":" + strconv.FormatInt(c.SlaAppliedAt, 10)
		d.PolicyID = c.SlaPolicyId
		d.AppliedAt = c.SlaAppliedAt
		d.Timezone, d.BusinessHours = acc.GetTimezone(), acc.GetBusinessHours()
	}
	var output []Event
	for _, ev := range emitted {
		e := slaLibraryEvent(ev, now)
		if e.Target != nil && knownTargets[string(e.Type)+":"+e.Target.Key] {
			continue
		}
		if e.Target != nil {
			if e.PolicyID == selected.GetId() {
				e.Target.DurationSec = selected.GetFirstContactDueSec()
				if e.Target.Kind == "next_response" {
					e.Target.DurationSec = selected.GetContactIntervalSec()
				}
			}
			for _, oldTarget := range d.Targets {
				if oldTarget.Key == e.Target.Key {
					e.Target.DurationSec = oldTarget.DurationSec
					e.Target.RemindSec = oldTarget.RemindSec
					break
				}
			}
			if e.Target.DurationSec >= 60 && e.Target.RemindSec == 0 {
				e.Target.RemindSec = min(e.Target.DurationSec/5, 120)
			}
		}
		output = append(output, e)

	}
	d.InputRevision = o.Revision
	if waiting || !eligible {
		d.MatchFingerprint = fingerprint
	}
	d.BreachCount = c.SlaBreachCount
	d.DueAt = c.SlaDueAt
	d.Targets = slaActiveTargets(c, d.Targets, output, selected, history, now)
	d.Eligible = eligible
	d.EvaluatedAt = now
	d.NextCheck = next
	d.Dirty = d.Dirty || !slaProjectionEqual(o.Conversation, c)
	d.Conversation = slaCompactConversation(c)
	return d, output, nil
}

func slaProjectionEqual(a, b *header.Conversation) bool {
	x, y := &header.Conversation{}, &header.Conversation{}
	CopyConversationSLA(x, a)
	CopyConversationSLA(y, b)
	return proto.Equal(x, y)
}

func slaHistoryWithReminders(history []*header.Event, targets []TargetState) []*header.Event {
	out := append([]*header.Event(nil), history...)
	for _, t := range targets {
		if t.RemindedAt > 0 {
			out = append(out, &header.Event{Type: "sla_due_soon", SourceEventId: "sla_due_soon:" + t.Key})
		}
	}
	return out
}

// ConversationLifecycleDueAt returns the earliest live deadline of the
// conversation's current application from its history; zero when none.
//
// Only targets still waiting for a reply can contribute a live deadline.
// Old applications or turns may have a start without a terminal event.
func ConversationLifecycleDueAt(c *header.Conversation, history []*header.Event) int64 {
	if c.GetUnrepliedAt() == 0 || IsConversationReply(c.GetLastMessageSent()) {
		return 0
	}
	cutoff := max(c.GetCreated(), c.GetUpdated(), c.GetUnrepliedAt(), slaEventTime(c.GetLastMessageSent()))
	cycle := conversationSLACycleStart(c, history, cutoff)
	replies := conversationSLAReplyTimes(c, history, cutoff)
	targets := map[string]*header.Event{}
	for _, candidate := range history {
		switch candidate.GetType() {
		case "sla_started", "sla_completed", "sla_cleared", "sla_cancelled":
		default:
			continue
		}
		if candidate.GetData().GetSlaEvent() == nil {
			continue
		}
		record := slaLibraryEvent(candidate, candidate.GetCreated())
		if record.PolicyID != c.GetSlaPolicyId() || record.AppliedAt != c.GetSlaAppliedAt() {
			continue
		}
		key := record.Target.Key
		if key == "" {
			key = fmt.Sprintf("%s:%s:%d", record.PolicyID, record.Target.Kind, record.Target.StartedAt)
		}
		previous := targets[key]
		if previous == nil || candidate.GetCreated() > previous.GetCreated() || candidate.GetCreated() == previous.GetCreated() && candidate.GetId() > previous.GetId() {
			targets[key] = candidate
		}
	}
	var due int64
	for _, target := range targets {
		if target.GetType() == "sla_started" {
			t := target.GetData().GetSlaEvent()
			if t.GetSlaType() == "next_response" && t.GetStartedAt() != cycle {
				continue
			}
			if conversationSLAFirstReply(replies, t.GetStartedAt()) > 0 {
				continue
			}
			at := t.GetDueAt()
			if at > 0 && (due == 0 || at < due) {
				due = at
			}
		}
	}
	return due
}

func slaActiveTargets(c *header.Conversation, old []TargetState, events []Event, p *header.SLAPolicy, history []*header.Event, now int64) []TargetState {
	var out []TargetState
	snapshot := slaCloneConversation(c)
	snapshot.UnrepliedAt = conversationSLACycleStart(c, history, now)
	deadlines := conversationSLADeadlines(snapshot, history, p, now)
	for _, kind := range []string{"first_response", "next_response"} {
		target := conversationSLATarget(snapshot, kind, deadlines)
		if target.DueAt == 0 {
			continue
		}
		seconds := p.GetFirstContactDueSec()
		if kind == "next_response" {
			seconds = p.GetContactIntervalSec()
		}
		t := TargetState{Key: conversationSLABreachKey(snapshot, kind), Kind: kind, StartedAt: target.StartedAt, DurationSec: seconds, DueAt: target.DueAt, BreachedAt: target.BreachedAt}
		if seconds >= 60 {
			t.RemindSec = min(seconds/5, 120)
		}
		for _, prev := range old {
			if prev.Key == t.Key {
				t.RemindedAt = prev.RemindedAt
			}
		}
		for _, e := range events {
			if e.Type == DueSoon && e.Target != nil && e.Target.Key == t.Key {
				t.RemindedAt = e.At
			}
		}
		out = append(out, t)
	}
	return out
}

// CopyConversationSLA copies the server-owned SLA projection fields.
func CopyConversationSLA(dst, src *header.Conversation) {
	dst.SlaPolicyId = src.GetSlaPolicyId()
	dst.SlaAppliedAt = src.GetSlaAppliedAt()
	dst.SlaDueAt = src.GetSlaDueAt()
	dst.SlaBreachCount = src.GetSlaBreachCount()
	dst.NextResponseSlaBreached = src.GetNextResponseSlaBreached()
	dst.FirstResponseSlaBreached = src.GetFirstResponseSlaBreached()
}

type slaConvoFilter map[string][]*apb.ConvoFilterCondition

func normalizeSLAConvoFilter(f *apb.ConvoFilter) (slaConvoFilter, error) {
	if f.GetAgentId() != "" {
		return nil, fmt.Errorf("SLA conditions cannot depend on the viewing agent")
	}
	groups := slaConvoFilter{}
	for _, original := range f.GetConditions() {
		if original == nil || original.GetKey() == "" {
			return nil, fmt.Errorf("SLA condition requires a key")
		}
		c := proto.Clone(original).(*apb.ConvoFilterCondition)
		switch c.GetKey() {
		case "tags":
			switch c.GetOp() {
			case "", "contain_one", "contain_all", "not_contain_one", "contain_none", "not_contain_all":
			default:
				return nil, fmt.Errorf("unsupported SLA tag operator %q", c.GetOp())
			}
		case "touchpoint":
			channel := strings.TrimSpace(c.GetTouchpointChannel())
			if channel == "" {
				return nil, fmt.Errorf("SLA touchpoint requires a channel")
			}
			if channel == "subiz" {
				channel = "website"
			}
			c.TouchpointChannel = new(channel)
		case "state", "created", "is_spam":
		case "is_missed":
			if c.IsMissed == nil {
				return nil, fmt.Errorf("is_missed requires a value")
			}
		case "direction":
			direction := strings.ToLower(strings.TrimSpace(c.GetDirection()))
			if direction != "inbound" && direction != "outbound" {
				return nil, fmt.Errorf("unsupported call direction %q", direction)
			}
			c.Direction = new(direction)
		default:
			return nil, fmt.Errorf("unsupported SLA condition %q", c.GetKey())
		}
		groups[c.GetKey()] = append(groups[c.GetKey()], c)
	}
	if len(groups["is_spam"]) == 0 {
		groups["is_spam"] = []*apb.ConvoFilterCondition{{Key: new("is_spam"), IsSpam: new(false)}}
	}
	return groups, nil
}

// Conditions with the same key are ORed; different keys are ANDed. These rules
// deliberately do not depend on conversation's search/index implementation.
func slaConvoMatches(c *header.Conversation, groups slaConvoFilter) bool {
	tags := map[string]bool{}
	for _, tag := range c.GetTags() {
		tags[tag.GetId()] = true
	}
	matches := func(cond *apb.ConvoFilterCondition) bool {
		switch cond.GetKey() {
		case "touchpoint":
			channel := c.GetTouchpoint().GetChannel()
			if channel == "subiz" {
				channel = "website"
			}
			expected := cond.GetTouchpointChannel()
			if expected != channel && !(channel == "zalo_personal" && expected == "zalo_personal_direct" && !strings.HasSuffix(c.GetTouchpoint().GetId(), "_group")) {
				return false
			}
			if len(cond.GetTouchpointSources()) == 0 {
				return true
			}
			for _, source := range cond.GetTouchpointSources() {
				if source == c.GetTouchpoint().GetSource() {
					return true
				}
			}
			return false
		case "tags":
			if len(cond.GetTags()) == 0 {
				return true
			}
			count := 0
			for _, tag := range cond.GetTags() {
				if tags[tag] {
					count++
				}
			}
			switch cond.GetOp() {
			case "contain_all":
				return count == len(cond.GetTags())
			case "not_contain_one", "contain_none", "not_contain_all":
				return count == 0
			default:
				return count > 0
			}
		case "state":
			return cond.GetState() == "" || c.GetState() == cond.GetState()
		case "created":
			return (cond.GetCreatedFromMs() == 0 || c.GetCreated() >= cond.GetCreatedFromMs()) && (cond.GetCreatedToMs() == 0 || c.GetCreated() <= cond.GetCreatedToMs())
		case "is_spam":
			return (c.GetMarkedAsSpam() > 0) == cond.GetIsSpam()
		case "is_missed":
			return c.GetCall() != nil && c.GetCall().GetIsMissed() == cond.GetIsMissed()
		case "direction":
			return c.GetCall() != nil && c.GetCall().GetDirection() == cond.GetDirection()
		}
		return false
	}
	for _, conditions := range groups {
		matched := false
		for _, condition := range conditions {
			if matches(condition) {
				matched = true
				break
			}
		}
		if !matched {
			return false
		}
	}
	return true
}

func conversationSLAChannelEligible(channel string) bool {
	switch channel {
	case "website", "subiz", "email", "facebook", "instagram", "viber", "tiktok", "zalo", "zalo_personal", "zalo_personal_direct", "whatsapp":
		return true
	default:
		return false
	}
}

// SLA covers direct customer messaging, including email. This gate also applies
// to overdue snapshots, so excluded conversations cannot create new breaches.
func conversationSLAEligible(c *header.Conversation) bool {
	if c == nil || c.GetMarkedAsSpam() > 0 || c.GetIsTesting() || c.GetCall() != nil {
		return false
	}
	tp := c.GetTouchpoint()
	if !conversationSLAChannelEligible(tp.GetChannel()) {
		return false
	}
	switch tp.GetChannel() {
	case "zalo", "zalo_personal", "zalo_personal_direct", "whatsapp":
		return !strings.HasSuffix(tp.GetId(), "_group")
	default:
		return true
	}
}

func selectConversationSLAPolicy(c *header.Conversation, policies []*header.SLAPolicy) (*header.SLAPolicy, error) {
	if !conversationSLAEligible(c) || c.GetState() == "ended" || c.GetEnded() > 0 {
		return nil, nil
	}
	for _, p := range policies {
		if p.GetDisabled() != 0 || p.GetRecordType() != "conversation" || p.GetCreated() >= c.GetCreated() {
			continue
		}
		nf, err := normalizeSLAConvoFilter(p.GetConvoConditions())
		if err != nil {
			return nil, err
		}
		if slaConvoMatches(c, nf) {
			if p.GetAction() == "clear" {
				return nil, nil
			}
			return p, nil
		}
	}
	return nil, nil
}

// IsConversationReply reports whether the event is a reply that can satisfy
// a conversation response target.
func IsConversationReply(e *header.Event) bool {
	if e == nil || e.GetType() != "message_sent" || e.GetData().GetMessage() == nil || e.GetData().GetMessage().GetIsInternal() {
		return false
	}
	return slaReplySender(e.GetBy().GetId(), e.GetBy().GetType())
}

func slaReplySender(id, typ string) bool {
	return strings.HasPrefix(id, "ag") || typ == "bot" || typ == "workflow" || typ == "dummy" ||
		strings.HasPrefix(id, "bb") || strings.HasPrefix(id, "at") || strings.HasPrefix(id, "wf")
}

// Public reply times come from conversation history. Member clocks cover older
// conversations whose full message history is no longer available.
func conversationSLAReplyTimes(c *header.Conversation, history []*header.Event, now int64) []int64 {
	times := []int64{}
	for _, ev := range history {
		if IsConversationReply(ev) {
			if at := slaEventTime(ev); at > 0 && at <= now {
				times = append(times, at)
			}
		}
	}
	for _, m := range c.GetMembers() {
		if !slaReplySender(m.GetId(), m.GetType()) {
			continue
		}
		for _, at := range []int64{slaTimeMs(m.GetFirstMessageAt()), slaMemberSentAt(m), slaTimeMs(m.GetLastUserReacted())} {
			if at > 0 && at <= now {
				times = append(times, at)
			}
		}
	}
	return times
}

func conversationSLAFirstReply(times []int64, start int64) int64 {
	first := int64(0)
	for _, at := range times {
		if at >= start && (first == 0 || at < first) {
			first = at
		}
	}
	return first
}

func conversationSLAStart(c *header.Conversation, p *header.SLAPolicy, replies []int64, history []*header.Event) int64 {
	start := c.GetSlaAppliedAt()
	switch p.GetStartTrigger() {
	case "created":
		// A conversation can exist long before its first customer message.
		// Never charge that empty period to the first-response SLA.
		first := c.GetUnrepliedAt()
		add := func(at int64) {
			if at > 0 && (first == 0 || at < first) {
				first = at
			}
		}
		for _, ev := range append(append([]*header.Event(nil), history...), c.GetLastMessageSent()) {
			if ev.GetType() == "message_sent" && ev.GetData().GetMessage() != nil && !ev.GetData().GetMessage().GetIsInternal() &&
				(ev.GetBy().GetType() == "user" || strings.HasPrefix(ev.GetBy().GetId(), "us")) {
				add(slaEventTime(ev))
			}
		}
		for _, member := range c.GetMembers() {
			if member.GetType() == "user" {
				add(slaTimeMs(member.GetFirstMessageAt()))
			}
		}
		return max(c.GetCreated(), first)
	case "last_contact":
		last := int64(0)
		for _, at := range replies {
			if at <= c.GetSlaAppliedAt() && at > last {
				last = at
			}
		}
		if last > 0 {
			start = last
		}
	}
	return start
}

// A breach belongs to a policy application and a response cycle. Changing a
// duration does not make the same cycle a second violation.
func conversationSLABreachKey(c *header.Conversation, kind string) string {
	cycle := c.GetSlaAppliedAt()
	if kind == "next_response" {
		cycle = c.GetUnrepliedAt()
	}
	return fmt.Sprintf("sla:%s:%s:%s:%d:%s:%d", c.GetAccountId(), c.GetId(), c.GetSlaPolicyId(), c.GetSlaAppliedAt(), kind, cycle)
}

// IsConversationBreach reports whether the event records an SLA breach.
func IsConversationBreach(ev *header.Event) bool {
	return ev != nil && ev.GetType() == "sla_breached" && ev.GetData().GetSlaEvent() != nil
}

// ConversationEventTTL returns the storage TTL in seconds for an SLA event:
// zero (kept) for breaches, otherwise 90 days from when it was recorded.
func ConversationEventTTL(ev *header.Event) int {
	// Retention is a property of the event type, not of optional metadata.
	// Corrupt or legacy metadata must not turn diagnostic rows into permanent rows.
	switch ev.GetType() {
	case "sla_started", "sla_completed", "sla_due_soon", "sla_cleared", "sla_cancelled":
		return 7776000
	default:
		return 0
	}
}

// PruneExpiredConversationEvents drops SLA events whose storage TTL elapsed.
// Expired debug events must also disappear from a continuously cached history.
// Breach events remain available for durable counters.
func PruneExpiredConversationEvents(events []*header.Event, now int64) []*header.Event {
	var out []*header.Event
	for i, ev := range events {
		ttl := ConversationEventTTL(ev)
		if ttl > 0 && ev.GetCreated() > 0 && now >= ev.GetCreated()+int64(ttl)*1000 {
			if out == nil {
				out = append(make([]*header.Event, 0, len(events)), events[:i]...)
			}
			continue
		}
		if out != nil {
			out = append(out, ev)
		}
	}
	if out == nil {
		return events
	}
	return out
}

// Deadlines belong to targets. Conversation retains only the active SLA deadline.
func conversationSLADeadlines(c *header.Conversation, history []*header.Event, policy *header.SLAPolicy, now int64) map[string]int64 {
	deadlines := map[string]int64{}
	if c.GetSlaDueAt() == 0 {
		return deadlines
	}
	kind := ""
	latest := int64(0)
	for _, ev := range history {
		target := ev.GetData().GetSlaEvent()
		if target == nil || target.GetDueAt() != c.GetSlaDueAt() || target.GetSlaPolicyId() != c.GetSlaPolicyId() || target.GetRecordId() != c.GetId() {
			continue
		}
		if ev.GetCreated() >= latest {
			kind, latest = target.GetSlaType(), ev.GetCreated()
		}
	}
	if kind == "" {
		// Bootstrap old snapshots without retained target events.
		cutoff := min(now, max(c.GetCreated(), c.GetUpdated(), c.GetUnrepliedAt(), slaEventTime(c.GetLastMessageSent())))
		replies := conversationSLAReplyTimes(c, history, cutoff)
		kind = "first_response"
		if policy != nil && (policy.GetFirstContactDueSec() == 0 || conversationSLAFirstReply(replies, conversationSLAStart(c, policy, replies, history)) > 0) {
			kind = "next_response"
		}
	}
	deadlines[kind] = c.GetSlaDueAt()
	return deadlines
}

func conversationSLATarget(c *header.Conversation, kind string, deadlines map[string]int64) *header.SLAEvent {
	target := &header.SLAEvent{
		AccountId: c.GetAccountId(), RecordId: c.GetId(), RecordType: "conversation", SlaPolicyId: c.GetSlaPolicyId(), SlaType: kind,
		StartedAt: c.GetSlaAppliedAt(), DueAt: deadlines[kind], BreachedAt: c.GetFirstResponseSlaBreached(),
	}
	if kind == "next_response" {
		target.StartedAt, target.DueAt, target.BreachedAt = c.GetUnrepliedAt(), deadlines[kind], c.GetNextResponseSlaBreached()
	}
	return target
}

func newConversationSLALifecycleEvent(c *header.Conversation, kind, typ string, completed, now int64, deadlines map[string]int64) *header.Event {
	target := conversationSLATarget(c, kind, deadlines)
	target.CompletedAt = completed
	switch typ {
	case "sla_started":
		target.Status = "active"
	case "sla_cleared", "sla_completed":
		target.Status = "met"
	case "sla_cancelled":
		target.Status = "cancelled"
	}
	return &header.Event{AccountId: c.GetAccountId(), Created: now, Type: typ,
		SourceEventId: typ + ":" + conversationSLABreachKey(c, kind), Data: &header.Data{SlaEvent: target}}
}

// Compare persisted deadlines with the final snapshot. Every stopped target
// is classified here; completed breaches retain the legacy sla_cleared event.
func conversationSLALifecycleEvents(previous, current *header.Conversation, history []*header.Event, now int64, beforeDeadlines, afterDeadlines map[string]int64) []*header.Event {
	var stopped, started []*header.Event
	replies := conversationSLAReplyTimes(current, history, now)
	for _, kind := range []string{"first_response", "next_response"} {
		before, after := conversationSLATarget(previous, kind, beforeDeadlines), conversationSLATarget(current, kind, afterDeadlines)
		sameCycle := conversationSLABreachKey(previous, kind) == conversationSLABreachKey(current, kind)
		if before.GetDueAt() > 0 && (after.GetDueAt() == 0 || !sameCycle) {
			reply := conversationSLAFirstReply(replies, before.GetStartedAt())
			// A reply after closure cannot complete a target cancelled at closure.
			if current.GetEnded() > 0 && reply > current.GetEnded() {
				reply = 0
			}
			if reply > 0 && conversationSLAEligible(current) {
				if before.GetBreachedAt() > 0 {
					stopped = append(stopped, newConversationSLALifecycleEvent(previous, kind, "sla_cleared", reply, now, beforeDeadlines))
				} else if reply < before.GetDueAt() && current.GetState() != "ended" && current.GetEnded() == 0 {
					stopped = append(stopped, newConversationSLALifecycleEvent(previous, kind, "sla_completed", reply, now, beforeDeadlines))
				}
			} else {
				stopped = append(stopped, newConversationSLALifecycleEvent(previous, kind, "sla_cancelled", 0, now, beforeDeadlines))
			}
		}
		if after.GetDueAt() > 0 && (before.GetDueAt() == 0 || !sameCycle) {
			started = append(started, newConversationSLALifecycleEvent(current, kind, "sla_started", 0, now, afterDeadlines))
		}
	}
	return append(stopped, started...)
}

func conversationSLABreachMatches(c *header.Conversation, kind string, ev *header.Event) bool {
	if !IsConversationBreach(ev) {
		return false
	}
	sla := ev.GetData().GetSlaEvent()
	if sla.GetSlaPolicyId() != c.GetSlaPolicyId() || sla.GetSlaType() != kind || sla.GetRecordId() != c.GetId() || ev.GetAccountId() != c.GetAccountId() {
		return false
	}
	if ev.GetSourceEventId() != "" {
		return ev.GetSourceEventId() == conversationSLABreachKey(c, kind)
	}
	// Compatibility with events emitted before the response-cycle key existed.
	snapshot := ev.GetData().GetConversation()
	if snapshot.GetSlaAppliedAt() != c.GetSlaAppliedAt() {
		return false
	}
	return kind == "first_response" || snapshot.GetUnrepliedAt() == c.GetUnrepliedAt()
}

// Check existing deadlines before completing or replacing them. History is the
// durable deduplication source; public breach markers also protect legacy rows.
func checkConversationSLABreaches(now int64, c *header.Conversation, history []*header.Event, deadlines map[string]int64) []*header.Event {
	events := []*header.Event{}
	seen := map[string]bool{}
	for _, ev := range history {
		if !IsConversationBreach(ev) || ev.GetAccountId() != c.GetAccountId() || ev.GetData().GetSlaEvent().GetRecordId() != c.GetId() {
			continue
		}
		key := ev.GetSourceEventId()
		if key == "" {
			key = ev.GetId()
		}
		seen[key] = true
	}
	c.SlaBreachCount = max(c.GetSlaBreachCount(), int64(len(seen)))
	if c.GetUnrepliedAt() == 0 || c.GetSlaPolicyId() == "" || !conversationSLAEligible(c) {
		return events
	}
	replies := conversationSLAReplyTimes(c, history, now)
	for _, kind := range []string{"first_response", "next_response"} {
		due, started, marked := deadlines[kind], c.GetSlaAppliedAt(), c.GetFirstResponseSlaBreached()
		if kind == "next_response" {
			due, started, marked = deadlines[kind], c.GetUnrepliedAt(), c.GetNextResponseSlaBreached()
		}
		for _, ev := range history {
			if conversationSLABreachMatches(c, kind, ev) {
				marked = max(marked, ev.GetData().GetSlaEvent().GetBreachedAt())
			}
		}
		if marked == 0 && due > 0 {
			checkAt := now
			if reply := conversationSLAFirstReply(replies, started); reply > 0 {
				checkAt = min(checkAt, reply)
			}
			if c.GetEnded() > 0 {
				checkAt = min(checkAt, c.GetEnded())
			}
			if checkAt >= due {
				marked = checkAt
				ev := &header.Event{AccountId: c.GetAccountId(), Created: now, Type: "sla_breached", SourceEventId: conversationSLABreachKey(c, kind), Data: &header.Data{SlaEvent: &header.SLAEvent{
					AccountId: c.GetAccountId(), RecordId: c.GetId(), RecordType: "conversation", SlaPolicyId: c.GetSlaPolicyId(),
					SlaType: kind, StartedAt: started, DueAt: due, BreachedAt: checkAt, Status: "breached",
				}}}
				if reply := conversationSLAFirstReply(replies, started); reply > 0 {
					ev.Data.SlaEvent.CompletedAt = reply
				}
				events = append(events, ev)
				c.SlaBreachCount++
			}
		}
		if kind == "first_response" {
			c.FirstResponseSlaBreached = marked
		} else {
			c.NextResponseSlaBreached = marked
		}
	}
	for _, ev := range events {
		ev.Data.Conversation = proto.Clone(c).(*header.Conversation)
	}
	return events
}

// Only active deadlines without a recorded breach need a timer.
func conversationSLATimerDue(c *header.Conversation, deadlines map[string]int64) int64 {
	next := int64(0)
	for _, target := range []struct{ due, breached int64 }{
		{deadlines["first_response"], c.GetFirstResponseSlaBreached()},
		{deadlines["next_response"], c.GetNextResponseSlaBreached()},
	} {
		if target.due > 0 && target.breached == 0 && (next == 0 || target.due < next) {
			next = target.due
		}
	}
	return next
}

// UnrepliedAt tracks human handling and intentionally ignores bot replies.
// SLA instead starts a new cycle at the first customer message after a reply
// from either an agent or a bot. Bound history to this snapshot so an incoming
// message cannot change the identity of the previous persisted target.
func conversationSLACycleStart(c *header.Conversation, history []*header.Event, now int64) int64 {
	if c.GetUnrepliedAt() == 0 {
		return 0
	}
	cutoff := min(now, max(c.GetCreated(), c.GetUpdated(), c.GetUnrepliedAt(), slaEventTime(c.GetLastMessageSent())))
	users := []int64{c.GetUnrepliedAt()}
	addUser := func(ev *header.Event) {
		if ev.GetType() != "message_sent" || ev.GetData().GetMessage() == nil || ev.GetData().GetMessage().GetIsInternal() {
			return
		}
		if ev.GetBy().GetType() == "user" || (ev.GetBy().GetType() == "" && strings.HasPrefix(ev.GetBy().GetId(), "us")) {
			if at := slaEventTime(ev); at > 0 && at <= cutoff {
				users = append(users, at)
			}
		}
	}
	for _, ev := range history {
		addUser(ev)
	}
	addUser(c.GetLastMessageSent())
	for _, m := range c.GetMembers() {
		if m.GetType() == "user" {
			for _, at := range []int64{slaTimeMs(m.GetFirstMessageAt()), slaTimeMs(m.GetLastSent())} {
				if at > 0 && at <= cutoff {
					users = append(users, at)
				}
			}
		}
	}
	latest := c.GetUnrepliedAt()
	for _, at := range users {
		latest = max(latest, at)
	}
	lastReply := int64(0)
	for _, at := range conversationSLAReplyTimes(c, history, cutoff) {
		if at < latest {
			lastReply = max(lastReply, at)
		}
	}
	start := latest
	for _, at := range users {
		if at >= c.GetUnrepliedAt() && at > lastReply {
			start = min(start, at)
		}
	}
	return start
}

func computeConversationSLA(c, old *header.Conversation, history []*header.Event, policy *header.SLAPolicy, acc *apb.Account, now int64) ([]*header.Event, int64, error) {
	// Use private snapshots for SLA cycle identity; never change the public
	// human-unreplied clock or persist the derived value in event snapshots.
	current := proto.Clone(c).(*header.Conversation)
	current.UnrepliedAt = conversationSLACycleStart(c, history, now)
	var previous *header.Conversation
	if old != nil {
		previous = proto.Clone(old).(*header.Conversation)
		previous.UnrepliedAt = conversationSLACycleStart(old, history, now)
	}
	events, next, err := computeConversationSLAWithCycles(current, previous, history, policy, acc, now)
	if err != nil {
		return nil, 0, err
	}
	CopyConversationSLA(c, current)
	for _, ev := range events {
		ev.Data.Conversation = proto.Clone(c).(*header.Conversation)
	}
	return events, next, nil
}

func computeConversationSLAWithCycles(c, old *header.Conversation, history []*header.Event, policy *header.SLAPolicy, acc *apb.Account, now int64) ([]*header.Event, int64, error) {
	oldDeadlines := conversationSLADeadlines(old, history, policy, now)
	deadlines := map[string]int64{}
	CopyConversationSLA(c, old)
	// No pending customer turn means no active SLA. A real reply may complete
	// a previous overdue target; AI dismissal must never create such a breach.
	if c.GetUnrepliedAt() == 0 {
		previous := proto.Clone(c).(*header.Conversation)
		previous.UnrepliedAt = old.GetUnrepliedAt()
		var events []*header.Event
		if conversationSLAFirstReply(conversationSLAReplyTimes(c, history, now), max(old.GetSlaAppliedAt(), old.GetUnrepliedAt())) > 0 {
			events = checkConversationSLABreaches(now, previous, history, oldDeadlines)
			CopyConversationSLA(c, previous)
		}
		c.SlaDueAt = 0
		c.NextResponseSlaBreached = 0
		return append(events, conversationSLALifecycleEvents(previous, c, history, now, oldDeadlines, deadlines)...), 0, nil
	}
	replies := conversationSLAReplyTimes(c, history, now)
	previous := proto.Clone(c).(*header.Conversation)
	previous.UnrepliedAt = old.GetUnrepliedAt()
	if old != nil {
		previous.Members = c.GetMembers()
		// A created/last_contact trigger can have a qualifying reply before
		// the policy application. Its first target was already completed.
		if policy != nil && policy.GetId() == old.GetSlaPolicyId() {
			if reply := conversationSLAFirstReply(replies, conversationSLAStart(old, policy, replies, history)); reply > 0 && reply < old.GetSlaAppliedAt() {
				delete(oldDeadlines, "first_response")
			}
		}
	}
	events := checkConversationSLABreaches(now, previous, history, oldDeadlines)
	CopyConversationSLA(c, previous)
	var err error
	c.SlaDueAt = 0
	if policy == nil {
		// Closing stops the deadlines but retains the assignment for history.
		if c.GetState() != "ended" && c.GetEnded() == 0 {
			c.SlaPolicyId, c.SlaAppliedAt = "", 0
			c.NextResponseSlaBreached = 0
		}
	} else {
		changed := c.GetSlaPolicyId() != policy.GetId()
		if changed {
			c.SlaPolicyId, c.SlaAppliedAt = policy.GetId(), now
			c.FirstResponseSlaBreached, c.NextResponseSlaBreached = 0, 0
		}
		start := conversationSLAStart(c, policy, replies, history)
		response := conversationSLAFirstReply(replies, start)
		if policy.GetFirstContactDueSec() > 0 && response == 0 {
			if old.GetSlaPolicyId() == c.SlaPolicyId && old.GetSlaAppliedAt() == c.SlaAppliedAt && oldDeadlines["first_response"] > 0 {
				deadlines["first_response"] = oldDeadlines["first_response"]
			} else {
				deadlines["first_response"], err = AddBusinessTime(start, policy.GetFirstContactDueSec(), acc)
			}
			if err != nil {
				return nil, 0, err
			}
		}
		cycle := c.GetUnrepliedAt()
		if changed || cycle != old.GetUnrepliedAt() {
			c.NextResponseSlaBreached = 0
		}
		if policy.GetContactIntervalSec() > 0 && cycle > 0 && conversationSLAFirstReply(replies, cycle) == 0 && (response > 0 || policy.GetFirstContactDueSec() == 0) {
			if !changed && cycle == old.GetUnrepliedAt() && oldDeadlines["next_response"] > 0 {
				deadlines["next_response"] = oldDeadlines["next_response"]
			} else {
				deadlines["next_response"], err = AddBusinessTime(cycle, policy.GetContactIntervalSec(), acc)
			}
			if err != nil {
				return nil, 0, err
			}
		}
	}
	events = append(events, conversationSLALifecycleEvents(previous, c, history, now, oldDeadlines, deadlines)...)
	if policy != nil {
		history = append(append([]*header.Event(nil), history...), events...)
		events = append(events, checkConversationSLABreaches(now, c, history, deadlines)...)
	}
	for _, due := range deadlines {
		if due > 0 && (c.SlaDueAt == 0 || due < c.SlaDueAt) {
			c.SlaDueAt = due
		}
	}
	// Realtime receives the final conversation, while Event and its cycle
	// key retain the deadline/application that actually breached.
	for _, ev := range events {
		ev.Data.Conversation = proto.Clone(c).(*header.Conversation)
	}
	return events, conversationSLATimerDue(c, deadlines), nil
}

// Reminder identity excludes assignee and deadline, so reassignment or
// duration edits do not repeat a reminder for the same cycle.
func conversationSLAReminders(c *header.Conversation, history []*header.Event, policy *header.SLAPolicy, acc *apb.Account, now int64) ([]*header.Event, int64, error) {
	if c.GetState() == "ended" || c.GetEnded() > 0 || c.GetMarkedAsSpam() > 0 || c.GetUnrepliedAt() == 0 {
		return nil, 0, nil
	}
	snapshot := c
	c = proto.Clone(c).(*header.Conversation)
	c.UnrepliedAt = conversationSLACycleStart(c, history, now)
	if c.GetUnrepliedAt() == 0 {
		return nil, 0, nil
	}
	if policy == nil {
		return nil, 0, nil
	}
	deadlines := conversationSLADeadlines(c, history, policy, now)
	var events []*header.Event
	var next int64
	for _, kind := range []string{"first_response", "next_response"} {
		target := conversationSLATarget(c, kind, deadlines)
		seconds, start := policy.GetFirstContactDueSec(), conversationSLAStart(c, policy, conversationSLAReplyTimes(c, history, now), history)
		if kind == "next_response" {
			seconds, start = policy.GetContactIntervalSec(), c.GetUnrepliedAt()
		}
		if seconds < 60 || target.GetDueAt() <= now || target.GetBreachedAt() > 0 {
			continue
		}
		key := "sla_due_soon:" + conversationSLABreachKey(c, kind)
		seen := false
		for _, ev := range history {
			if ev.GetType() == "sla_due_soon" && ev.GetSourceEventId() == key {
				seen = true
				break
			}
		}
		if seen {
			continue
		}
		// Use working time, so a lunch break or overnight pause does not turn
		// a short SLA into a reminder sent outside business hours.
		at, err := AddBusinessTime(start, seconds-min(seconds/5, 120), acc)
		if err != nil {
			return nil, 0, err
		}
		if at > now {
			if next == 0 || at < next {
				next = at
			}
			continue
		}
		if c.GetAssignee() == "" {
			continue
		}
		ev := newConversationSLALifecycleEvent(c, kind, "sla_due_soon", 0, now, deadlines)
		ev.Data.SlaEvent.Status = "active"
		ev.Data.Conversation = proto.Clone(snapshot).(*header.Conversation)
		events = append(events, ev)
	}
	return events, next, nil
}

func compactConversationSLAEvent(ev *header.Event) *header.Event {
	out := proto.Clone(ev).(*header.Event)
	out.Ctx, out.Ref = nil, nil
	if out.By != nil {
		out.By.Device = nil
	}
	if out.Data == nil {
		return out
	}
	out.Data.Account = nil
	c := out.Data.Conversation
	if c != nil {
		c.Ctx = nil
		c.LastMessageSent, c.LastInternalMessageSent, c.MatchedEvent = nil, nil, nil
		c.CallRequest = nil // Transient call-driver command, not SLA state.
	}
	return out
}

// slaStoredConversation returns the conversation snapshot kept in a stored SLA
// event: SLA projection, eligibility, matching and member clocks stay; content
// SLA never reads (custom fields, ratings, analysis, media, routing) is dropped
// so long-lived conversations do not grow their event partition with copies.
func slaStoredConversation(c *header.Conversation) *header.Conversation {
	if c == nil {
		return nil
	}
	out := proto.Clone(c).(*header.Conversation)
	out.Ctx, out.LastMessageSent, out.LastInternalMessageSent, out.MatchedEvent, out.CallRequest = nil, nil, nil, nil, nil
	out.Fields, out.Ratings, out.Rating, out.Analysis, out.Ticket, out.Error = nil, nil, nil, nil, nil, nil
	out.GoogleReview, out.YoutubeVideo, out.AirbnbBooking, out.TiktokVideo, out.FormSubmission = nil, nil, nil, nil, nil
	out.AssignedTo, out.ReassignedTo, out.TrafficUtm, out.Referrer = nil, nil, nil, nil
	out.AssociatedTickets, out.AssociatedConversations = nil, nil
	for _, m := range out.Members {
		m.Ctx, m.InvitedBy = nil, nil
	}
	return out
}

func slaMemberSentAt(m *header.ConversationMember) int64 {
	at := m.GetLastSentEventTime()
	if at == 0 {
		at = m.GetLastSent()
	}
	return slaTimeMs(at)
}

// ConversationMember returns the conversation member with the ID, or nil.
func ConversationMember(c *header.Conversation, id string) *header.ConversationMember {
	for _, m := range c.GetMembers() {
		if m.GetId() == id {
			return m
		}
	}
	return nil
}

// replayConversation rebuilds the evaluation state from SLA records. Records
// carry the conversation snapshot published with each transition.
func replayConversation(records []Event) State {
	var d State
	targets := map[string]TargetState{}
	for _, r := range records {
		if r.Conversation == nil {
			continue
		}
		d.Conversation = slaCloneConversation(r.Conversation)
		d.InputRevision = max(d.InputRevision, r.Revision)
		d.EvaluatedAt = max(d.EvaluatedAt, r.RecordedAt)
		// Started events of a running application keep only the fingerprint;
		// the snapshot and calendar come from the event that pinned them.
		if r.Type == Started && r.Fingerprint != "" {
			d.MatchFingerprint = r.Fingerprint
		}
		if r.Type == Started && r.PolicySnapshot != nil {
			d.PolicySnapshot = cloneSLAPolicy(r.PolicySnapshot)
			d.Timezone, d.BusinessHours = r.Timezone, r.BusinessHours
		}
		if r.Target != nil {
			target := *r.Target
			target.RemindedAt = max(target.RemindedAt, targets[target.Key].RemindedAt)
			targets[target.Key] = target
		}

	}
	if c := d.Conversation; c != nil {
		d.PolicyID, d.AppliedAt = c.SlaPolicyId, c.SlaAppliedAt
		d.ApplicationKey = c.SlaPolicyId + ":" + strconv.FormatInt(c.SlaAppliedAt, 10)
		d.BreachCount, d.DueAt = c.SlaBreachCount, c.SlaDueAt
		d.Eligible = conversationSLAEligible(c) && c.State != "ended" && c.Ended == 0
		for _, t := range targets {
			if t.CompletedAt == 0 && t.CancelledAt == 0 {
				d.Targets = append(d.Targets, t)
			}
		}
	}
	return d
}

// ConversationDomain implements the SLA rules of conversations: first and next
// response targets, channel eligibility, conversation filter conditions and
// the projection fields carried on header.Conversation.
type ConversationDomain struct{}

func (ConversationDomain) Type() string { return "conversation" }

func (ConversationDomain) ValidatePolicy(accid string, policy *header.SLAPolicy) error {
	if len(policy.GetConditions()) != 0 {
		return log.EInvalidInput(nil, []string{"conditions"}, "use convo_conditions for conversation SLA")
	}
	if _, err := normalizeSLAConvoFilter(policy.GetConvoConditions()); err != nil {
		return log.EInvalidInput(err, []string{"convo_conditions"}, err.Error())
	}
	hasChannel := false
	for _, cond := range policy.GetConvoConditions().GetConditions() {
		if cond.GetKey() != "touchpoint" {
			continue
		}
		hasChannel = true
		if !conversationSLAChannelEligible(cond.GetTouchpointChannel()) {
			return log.EInvalidInput(nil, []string{"convo_conditions"}, fmt.Sprintf("unsupported SLA channel %q", cond.GetTouchpointChannel()))
		}
	}
	if !hasChannel {
		return log.EInvalidInput(nil, []string{"convo_conditions"}, "SLA requires a touchpoint channel condition")
	}
	if policy.GetMaxDurationSec() != 0 {
		return log.EInvalidInput(nil, []string{"max_duration_sec"}, "conversation SLA supports first and next responses only")
	}
	return nil
}

func (ConversationDomain) ValidateObject(o Object) error {
	c := o.Conversation
	if c == nil || o.Record != nil || o.Ticket != nil || c.GetId() != o.ID || c.GetAccountId() != o.AccountID {
		return fmt.Errorf("slalib: invalid object identity, revision or time")
	}
	return nil
}

func (ConversationDomain) HasProjection(o Object) bool {
	return hasConversationSLAProjection(o.Conversation)
}

func (ConversationDomain) ValidateEvent(o Object, ev *header.Event) error {
	if id := ev.GetData().GetMessage().GetConversationId(); id != "" && id != o.ID {
		return fmt.Errorf("slalib: event belongs to another conversation")
	}
	if id := ev.GetData().GetConversation().GetId(); id != "" && id != o.ID {
		return fmt.Errorf("slalib: event snapshot belongs to another conversation")
	}
	return nil
}

func (ConversationDomain) Replay(records []Event) State { return replayConversation(records) }

func (ConversationDomain) Evaluate(in Evaluation) (State, []Event, bool, error) {
	d := in.State
	selected, newApplication, err := selectSLAApplication(in.Object, in.History, in.Policies, &d, in.Now)
	if err != nil {
		return State{}, nil, false, err
	}
	old := d.Conversation
	if old == nil {
		old = in.Object.Conversation
	}
	acc, err := in.Calendar(d, newApplication, selected != nil || old.SlaPolicyId != "")
	if err != nil {
		return State{}, nil, false, err
	}
	next, events, err := d.evaluateConversation(in.Object, in.History, selected, acc, newApplication, in.Now)
	return next, events, newApplication, err
}
