package slalib

import (
	"context"
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/gocql/gocql"
	"github.com/subiz/acclient/v2"
	"github.com/subiz/header"
	"github.com/subiz/log"
	"google.golang.org/protobuf/proto"
)

// Policy methods back the hosting service's SLA gRPC handlers. Handlers retain
// authorization, account/type routing and protobuf response wrapping. The
// library owns lookups, IDs, field merging, validation, ranks, audit fields,
// and policy persistence. Policy changes do not emit SLA events.
// Validation is dispatched by policy.RecordType to the registered Domain
// (conditions, supported targets) and then checks the common settings.
// Unsupported object types or conditions are rejected, never silently matched.
// Each object type keeps its own priority order; one account may hold policies
// of several types.

// ReadPolicy returns the current policy; nil, nil means not found.
func (s *Engine) ReadPolicy(ctx context.Context, accountID, objectType, policyID string) (*header.SLAPolicy, error) {
	return s.readPolicy(ctx, accountID, objectType, policyID)
}

// MatchPolicies is the bulk ID lookup used by MatchSLAPolicies gRPC, not domain
// condition matching. It preserves input order and duplicates, returning an
// identity-only policy for each missing ID, as the existing RPC does.
func (s *Engine) MatchPolicies(ctx context.Context, accountID, objectType string, policyIDs []string) ([]*header.SLAPolicy, error) {
	return s.matchPolicies(ctx, accountID, objectType, policyIDs)
}

// ListPolicies returns policies in effective priority order.
func (s *Engine) ListPolicies(ctx context.Context, accountID, objectType string) ([]*header.SLAPolicy, error) {
	return s.listPolicies(ctx, accountID, objectType)
}

// CreatePolicy assigns identity/audit fields and appends the validated policy
// to the priority order. Caller-supplied statistics are ignored.
func (s *Engine) CreatePolicy(ctx context.Context, policy *header.SLAPolicy) (*header.SLAPolicy, error) {
	return s.createPolicy(ctx, policy)
}

// UpdatePolicy loads and merges the patch using the existing header.Assign
// field-mask semantics, protects server-owned fields, validates and updates
// ranks. Updates affect future applications only; no objects are rescanned.
func (s *Engine) UpdatePolicy(ctx context.Context, policy *header.SLAPolicy, fields []string) (*header.SLAPolicy, error) {
	return s.updatePolicy(ctx, policy, fields)
}

// DeletePolicy removes a policy and compacts ranks for future applications.
// Existing applications retain their policy snapshots and scheduled deadlines.
func (s *Engine) DeletePolicy(ctx context.Context, accountID, objectType, policyID string) error {
	return s.deletePolicy(ctx, accountID, objectType, policyID)
}

// commitPolicies replaces the account's policies of one object type.
func (s *Engine) commitPolicies(ctx context.Context, account, typ string, policies []*header.SLAPolicy) error {
	if err := validateSLAPayload(policies); err != nil {
		return err
	}
	return s.savePolicies(ctx, account, typ, policies)
}

// loadAccountPolicies returns the cached policies of every type, loading them
// on first use. The returned slice is shared: callers must not modify it.
func (s *Engine) loadAccountPolicies(ctx context.Context, account string) ([]*header.SLAPolicy, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	defer header.KLock(s.keyspace + ".sla_jobs:policies:" + account)()
	s.mu.Lock()
	policies, cached := s.policies[account]
	s.mu.Unlock()
	if cached {
		return policies, nil
	}
	if s.session != nil {
		iter := s.session.Query("SELECT data FROM "+s.keyspace+".sla_policies WHERE account_id=?", account).WithContext(ctx).Iter()
		var raw []byte
		for iter.Scan(&raw) {
			p := &header.SLAPolicy{}
			if err := proto.Unmarshal(raw, p); err != nil {
				_ = iter.Close()
				return nil, err
			}
			p.AccountId = account
			policies = append(policies, p)
		}
		if err := iter.Close(); err != nil {
			return nil, err
		}
	}
	sortSLAPolicies(policies)
	s.mu.Lock()
	s.policies[account] = policies
	s.mu.Unlock()
	return policies, nil
}

// HasPolicies reports whether the account has policies of the object type. It
// reads sla_policies once per account, then the cache. The engine skips
// objects of accounts without such policies, so hosts use it to clear the SLA
// projection an object kept after the last policy was deleted.
func (s *Engine) HasPolicies(ctx context.Context, account, objectType string) (bool, error) {
	return s.hasPolicies(ctx, account, objectType)
}

// hasPolicies reports whether the account has policies of the object type.
// It reads only the policy cache (one query on first use), never sla_jobs:
// accounts without SLA cause no job writes, recovery scans or evaluations.
func (s *Engine) hasPolicies(ctx context.Context, account, typ string) (bool, error) {
	if account == "" {
		return false, fmt.Errorf("slalib: missing account")
	}
	policies, err := s.loadAccountPolicies(ctx, account)
	if err != nil {
		return false, err
	}
	for _, p := range policies {
		if p.GetRecordType() == typ {
			return true, nil
		}
	}
	return false, nil
}

// loadPolicies returns copies of the account's policies of one object type in
// priority order.
func (s *Engine) loadPolicies(ctx context.Context, account, typ string) ([]*header.SLAPolicy, bool, error) {
	if _, err := s.domain(typ); err != nil {
		return nil, false, err
	}
	policies, err := s.loadAccountPolicies(ctx, account)
	if err != nil {
		return nil, false, err
	}
	out := make([]*header.SLAPolicy, 0, len(policies))
	for _, p := range policies {
		if p.RecordType == typ {
			out = append(out, cloneSLAPolicy(p))
		}
	}
	return out, len(out) > 0, nil
}

// savePolicies replaces the policies of one object type. Policies of other
// types are neither rewritten nor deleted.
func (s *Engine) savePolicies(ctx context.Context, account, typ string, policies []*header.SLAPolicy) error {
	defer header.KLock(s.keyspace + ".sla_jobs:policies:" + account)()
	var batch *gocql.Batch
	if s.session != nil {
		batch = s.session.NewBatch(gocql.LoggedBatch).WithContext(ctx)
		batch.Cons = gocql.LocalQuorum
	}
	s.mu.Lock()
	previous := s.policies[account]
	s.mu.Unlock()
	cached := make([]*header.SLAPolicy, 0, len(previous)+len(policies))
	for _, p := range previous {
		if p.RecordType != typ {
			cached = append(cached, p)
		}
	}
	ids := make(map[string]bool, len(policies))
	for _, p := range policies {
		if p.RecordType != typ {
			return fmt.Errorf("slalib: policy %s has type %q, want %q", p.Id, p.RecordType, typ)
		}
		raw, err := proto.Marshal(p)
		if err != nil {
			return err
		}
		if batch != nil {
			batch.Query("INSERT INTO "+s.keyspace+".sla_policies (account_id,id,data) VALUES(?,?,?)", account, p.Id, raw)
		}
		ids[p.Id] = true
		cached = append(cached, cloneSLAPolicy(p))
	}
	if batch != nil {
		for _, p := range previous {
			if p.RecordType == typ && !ids[p.Id] {
				batch.Query("DELETE FROM "+s.keyspace+".sla_policies WHERE account_id=? AND id=?", account, p.Id)
			}
		}
		if len(batch.Entries) > 0 {
			if err := s.session.ExecuteBatch(batch); err != nil {
				return err
			}
		}
	}
	sortSLAPolicies(cached)
	s.mu.Lock()
	s.policies[account] = cached
	// Saved data includes the latest statistics of this type's policies.
	for _, p := range previous {
		if p.RecordType == typ {
			delete(s.policyStatsDirty[account], p.Id)
		}
	}
	if len(s.policyStatsDirty[account]) == 0 {
		delete(s.policyStatsDirty, account)
	}
	s.mu.Unlock()
	return nil
}

// Statistics are best-effort; failures do not block SLA event delivery.
func (s *Engine) updatePolicyStats(ctx context.Context, account, typ string, events []Event, newApplication bool) error {
	needed := false
	for _, event := range events {
		needed = needed || event.Type == Breached || newApplication && (event.Type == Started || event.Type == Updated)
	}
	if !needed {
		return nil
	}
	defer s.lock(slaPolicyRow(account))()
	policies, _, err := s.loadPolicies(ctx, account, typ)
	if err != nil {
		return err
	}
	changed := map[string]bool{}
	for _, p := range policies {
		used := false
		for _, event := range events {
			if event.PolicyID != p.Id {
				continue
			}
			switch event.Type {
			case Started, Updated:
				if newApplication && !used {
					p.NumUseds++
					p.LastUsed = max(p.LastUsed, event.At)
					used, changed[p.Id] = true, true
				}
			case Breached:
				p.NumBreaches++
				p.LastBreached = max(p.LastBreached, event.At)
				changed[p.Id] = true
			}
		}
	}
	if len(changed) == 0 {
		return nil
	}
	s.mu.Lock()
	// Replace only this type's cached policies; other types are untouched.
	merged := make([]*header.SLAPolicy, 0, len(s.policies[account]))
	for _, p := range s.policies[account] {
		if p.RecordType != typ {
			merged = append(merged, p)
		}
	}
	merged = append(merged, policies...)
	sortSLAPolicies(merged)
	s.policies[account] = merged
	if s.policyStatsDirty[account] == nil {
		s.policyStatsDirty[account] = map[string]bool{}
	}
	for id := range changed {
		s.policyStatsDirty[account][id] = true
	}
	s.mu.Unlock()
	return nil
}

// Flush best-effort statistics once per tick. Failed writes are not retried
// unless a subsequent event changes the policy again. Always use current cache
// under the policy lock so a flush cannot overwrite edits or recreate deletions.
func (s *Engine) flushPolicyStats(ctx context.Context) {
	s.mu.Lock()
	accounts := make([]string, 0, len(s.policyStatsDirty))
	for account := range s.policyStatsDirty {
		accounts = append(accounts, account)
	}
	s.mu.Unlock()
	for _, account := range accounts {
		func() {
			defer s.lock(slaPolicyRow(account))()
			s.mu.Lock()
			dirty := s.policyStatsDirty[account]
			delete(s.policyStatsDirty, account)
			var policies []*header.SLAPolicy
			for _, p := range s.policies[account] {
				if dirty[p.Id] {
					policies = append(policies, cloneSLAPolicy(p))
				}
			}
			s.mu.Unlock()
			if s.session == nil || len(policies) == 0 {
				return
			}
			batch := s.session.NewBatch(gocql.LoggedBatch).WithContext(ctx)
			batch.Cons = gocql.LocalQuorum
			for _, p := range policies {
				raw, err := proto.Marshal(p)
				if err != nil {
					log.Err(account, err, "SLA policy statistics")
					return
				}
				batch.Query("INSERT INTO "+s.keyspace+".sla_policies (account_id,id,data) VALUES(?,?,?)", account, p.Id, raw)
			}
			if err := s.session.ExecuteBatch(batch); err != nil {
				log.Err(account, err, "SLA policy statistics")
			}
		}()
	}
}

func (s *Engine) listPolicies(ctx context.Context, account, typ string) ([]*header.SLAPolicy, error) {
	if err := s.requireAccount(account); err != nil {
		return nil, err
	}
	d, _, err := s.loadPolicies(ctx, account, typ)
	if err != nil {
		return nil, err
	}
	return d, nil
}

func (s *Engine) readPolicy(ctx context.Context, account, typ, id string) (*header.SLAPolicy, error) {
	policies, err := s.listPolicies(ctx, account, typ)
	if err != nil {
		return nil, err
	}
	for _, p := range policies {
		if p.Id == id {
			return p, nil
		}
	}
	return nil, nil
}

func (s *Engine) matchPolicies(ctx context.Context, account, typ string, ids []string) ([]*header.SLAPolicy, error) {
	policies, err := s.listPolicies(ctx, account, typ)
	if err != nil {
		return nil, err
	}
	byID := map[string]*header.SLAPolicy{}
	for _, p := range policies {
		byID[p.Id] = p
	}
	out := make([]*header.SLAPolicy, 0, len(ids))
	for _, id := range ids {
		p := byID[id]
		if p == nil {
			p = &header.SLAPolicy{AccountId: account, Id: id}
		}
		out = append(out, cloneSLAPolicy(p))
	}
	return out, nil
}

func (s *Engine) createPolicy(ctx context.Context, in *header.SLAPolicy) (*header.SLAPolicy, error) {
	if in == nil {
		return nil, log.EMissingId("SLA policy")
	}
	defer s.lock(slaPolicyRow(in.AccountId))()

	if err := s.requireAccount(in.AccountId); err != nil {
		return nil, err
	}
	dom, err := s.domain(in.RecordType)
	if err != nil {
		return nil, err
	}
	p := cloneSLAPolicy(in)
	normalizeNewSLAPolicy(p)
	if err := validateSLAPolicy(dom, p.AccountId, p); err != nil {
		return nil, err
	}
	newID := s.newID
	if newID == nil {
		newID = acclient.NewID2
	}
	p.Id = "sla" + strconv.FormatInt(newID(p.AccountId, "sla-policy"), 10)
	p.Created = s.now()
	p.Updated = p.Created
	p.CreatedBy = header.FromGrpcCtx(ctx).GetCredential().GetIssuer()
	p.UpdatedBy = p.CreatedBy

	d, _, err := s.loadPolicies(ctx, p.AccountId, p.RecordType)
	if err != nil {
		return nil, err
	}
	p.Rank = int64(len(d))
	appendAndCompactSLAPolicyRanks(d, p, p.Created, p.CreatedBy)
	d = append(d, cloneSLAPolicy(p))
	sortSLAPolicies(d)
	err = s.commitPolicies(ctx, p.AccountId, p.RecordType, d)
	if err != nil {
		return nil, err
	}

	return cloneSLAPolicy(p), nil

}

func (s *Engine) updatePolicy(ctx context.Context, in *header.SLAPolicy, fields []string) (*header.SLAPolicy, error) {
	if in == nil || in.Id == "" {
		return nil, log.EMissingId("SLA policy")
	}
	defer s.lock(slaPolicyRow(in.AccountId))()

	if err := s.requireAccount(in.AccountId); err != nil {
		return nil, err
	}

	d, _, err := s.loadPolicies(ctx, in.AccountId, in.RecordType)
	if err != nil {
		return nil, err
	}
	var current *header.SLAPolicy
	for _, p := range d {
		if p.Id == in.Id {
			current = p
			break
		}
	}
	if current == nil {
		return nil, log.EMissing(in.Id, "SLA policy")
	}
	rank, rankRequested := requestedSLAPolicyRank(fields, in, current)
	p := header.Assign(cloneSLAPolicy(current), in, fields, protectedSLAPolicyFields()).(*header.SLAPolicy)
	p.AccountId = current.AccountId
	p.Id = current.Id
	p.Created = current.Created
	p.CreatedBy = current.CreatedBy
	p.RecordType = current.RecordType
	p.Updated = s.now()
	p.UpdatedBy = header.FromGrpcCtx(ctx).GetCredential().GetIssuer()
	normalizeSLAPolicy(p)
	dom, err := s.domain(p.RecordType)
	if err != nil {
		return nil, err
	}
	if err := validateSLAPolicy(dom, p.AccountId, p); err != nil {
		return nil, err
	}
	reorderSLAPolicyRanks(d, p, rank, rankRequested, p.Updated, p.UpdatedBy)
	for i, q := range d {
		if q.Id == p.Id {
			d[i] = p
		}
	}
	sortSLAPolicies(d)
	err = s.commitPolicies(ctx, p.AccountId, p.RecordType, d)
	if err != nil {
		return nil, err
	}

	return cloneSLAPolicy(p), nil

}

func (s *Engine) deletePolicy(ctx context.Context, account, typ, id string) error {
	defer s.lock(slaPolicyRow(account))()

	if err := s.requireAccount(account); err != nil {
		return err
	}

	d, _, err := s.loadPolicies(ctx, account, typ)
	if err != nil {
		return err
	}
	var removed *header.SLAPolicy
	remaining := make([]*header.SLAPolicy, 0, len(d))
	for _, p := range d {
		if p.Id == id {
			removed = p
		} else {
			remaining = append(remaining, p)
		}
	}
	if removed == nil {
		return log.EMissing(id, "SLA policy")
	}
	compactSLAPolicyRanks(remaining, s.now(), header.FromGrpcCtx(ctx).GetCredential().GetIssuer())
	d = remaining
	err = s.commitPolicies(ctx, account, typ, d)
	if err != nil {
		return err
	}

	return nil

}

func normalizeNewSLAPolicy(policy *header.SLAPolicy) {
	policy.Ctx = nil
	policy.Updated = 0
	policy.UpdatedBy = ""
	policy.Created = 0
	policy.CreatedBy = ""
	policy.LastBreached = 0
	policy.NumBreaches = 0
	policy.NumUseds = 0
	policy.LastUsed = 0
	normalizeSLAPolicy(policy)
}

func normalizeSLAPolicy(policy *header.SLAPolicy) {
	policy.Name = strings.TrimSpace(policy.GetName())
	policy.Note = strings.TrimSpace(policy.GetNote())
	if policy.GetAction() == "" {
		policy.Action = "set"
	}
}

// slaPolicyLimit is the largest JSON-encoded policy, leaving room in the
// 32 KiB SLA event for the object snapshot.
const slaPolicyLimit = 16 * 1024

// validateSLAPolicy checks the domain rules first, then the settings common
// to every object type.
func validateSLAPolicy(dom Domain, accid string, policy *header.SLAPolicy) error {
	if err := dom.ValidatePolicy(accid, policy); err != nil {
		return err
	}
	// Every application start stores the policy snapshot in an SLA event,
	// which is capped at 32 KiB with the object snapshot. Reject oversized
	// policies when saved instead of failing every evaluation later.
	if raw, err := json.Marshal(policy); err != nil || len(raw) > slaPolicyLimit {
		return log.EInvalidInput(err, []string{"policy"}, fmt.Sprintf("SLA policy exceeds %d KiB", slaPolicyLimit/1024), log.M{"account_id": accid})
	}
	for _, duration := range []int64{policy.GetFirstContactDueSec(), policy.GetContactIntervalSec(), policy.GetMaxDurationSec()} {
		if duration > 10*366*86400 {
			return log.EInvalidInput(nil, []string{"duration"}, "SLA duration exceeds ten years")
		}
	}
	if policy.GetName() == "" {
		return log.EInvalidInput(nil, []string{"name"}, "", log.M{"account_id": accid})
	}
	if policy.GetFirstContactDueSec() < 0 || policy.GetContactIntervalSec() < 0 || policy.GetMaxDurationSec() < 0 {
		return log.EInvalidInput(nil, []string{"SLA durations must be non-negative"}, "", log.M{"account_id": accid})
	}
	if policy.GetAction() != "set" && policy.GetAction() != "clear" {
		return log.EInvalidInput(nil, []string{"action"}, "must be set or clear", log.M{"account_id": accid})
	}
	switch policy.GetStartTrigger() {
	case "", "unspecified", "created", "last_contact", "condition_matched":
	default:
		return log.EInvalidInput(nil, []string{"start_trigger"}, "invalid SLA start trigger", log.M{"account_id": accid})
	}
	return nil
}

func cloneSLAPolicy(p *header.SLAPolicy) *header.SLAPolicy {
	if p == nil {
		return nil
	}
	return proto.Clone(p).(*header.SLAPolicy)
}

func protectedSLAPolicyFields() []string {
	return []string{"ctx", "account_id", "id", "created", "created_by", "updated", "updated_by", "last_breached", "num_breaches", "num_useds", "last_used", "record_type"}
}

func sortSLAPolicies(policies []*header.SLAPolicy) {
	sort.Slice(policies, func(i, j int) bool {
		if policies[i].GetRank() != policies[j].GetRank() {
			return policies[i].GetRank() < policies[j].GetRank()
		}
		if policies[i].GetCreated() != policies[j].GetCreated() {
			return policies[i].GetCreated() < policies[j].GetCreated()
		}
		return policies[i].GetId() < policies[j].GetId()
	})
}

func requestedSLAPolicyRank(fields []string, in, current *header.SLAPolicy) (int64, bool) {
	for _, field := range fields {
		if field == "rank" {
			return in.GetRank(), true
		}
	}
	if len(fields) == 0 && in.GetRank() != current.GetRank() {
		return in.GetRank(), true
	}
	return current.GetRank(), false
}

func appendAndCompactSLAPolicyRanks(policies []*header.SLAPolicy, added *header.SLAPolicy, now int64, issuer string) []*header.SLAPolicy {
	policies = append(policies, added)
	changed := compactOrderedSLAPolicyRanks(policies, now, issuer)
	return includeChangedSLAPolicy(changed, added)
}

func reorderSLAPolicyRanks(policies []*header.SLAPolicy, updated *header.SLAPolicy, requestedRank int64, rankRequested bool, now int64, issuer string) []*header.SLAPolicy {
	sortSLAPolicies(policies)
	ordered := make([]*header.SLAPolicy, 0, len(policies))
	oldPosition := 0
	for _, policy := range policies {
		if policy.GetId() == updated.GetId() {
			oldPosition = len(ordered)
			continue
		}
		ordered = append(ordered, policy)
	}
	target := oldPosition
	if rankRequested {
		target = int(requestedRank)
	}
	if target < 0 {
		target = 0
	}
	if target > len(ordered) {
		target = len(ordered)
	}
	ordered = append(ordered, nil)
	copy(ordered[target+1:], ordered[target:])
	ordered[target] = updated
	changed := compactOrderedSLAPolicyRanks(ordered, now, issuer)
	return includeChangedSLAPolicy(changed, updated)
}

func compactSLAPolicyRanks(policies []*header.SLAPolicy, now int64, issuer string) []*header.SLAPolicy {
	sortSLAPolicies(policies)
	return compactOrderedSLAPolicyRanks(policies, now, issuer)
}

func compactOrderedSLAPolicyRanks(policies []*header.SLAPolicy, now int64, issuer string) []*header.SLAPolicy {
	changed := make([]*header.SLAPolicy, 0, len(policies))
	for i, policy := range policies {
		if policy.GetRank() == int64(i) {
			continue
		}
		policy.Rank = int64(i)
		policy.Updated = now
		policy.UpdatedBy = issuer
		changed = append(changed, policy)
	}
	return changed
}

func includeChangedSLAPolicy(changed []*header.SLAPolicy, policy *header.SLAPolicy) []*header.SLAPolicy {
	for _, existing := range changed {
		if existing.GetId() == policy.GetId() {
			return changed
		}
	}
	return append(changed, policy)
}
