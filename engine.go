package slalib

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/gocql/gocql"
	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
	"github.com/subiz/idgen"
	"github.com/subiz/log"
)

// Engine owns SLA persistence and scheduling within the hosting service.
// It works only with accounts explicitly loaded through InitAccount. Account
// operations require successful initialization; they never discover or load
// other accounts implicitly. Engine must not be copied after first use.
type Engine struct {
	ctx      context.Context
	session  *gocql.Session
	keyspace string
	adapter  Adapter
	domains  map[string]Domain
	// Asynchronous tasks (deliveries, wakeup cleanup). A counter rather than a
	// WaitGroup: Wait must be safe while new tasks keep starting.
	taskMu           sync.Mutex
	taskIdle         *sync.Cond
	tasks            int
	failures         map[slaRow]int                 // consecutive worker failures per object, guarded by mu
	deliveries       map[slaRow]*slaPendingDelivery // guarded by mu
	mu               sync.Mutex
	accounts         map[string]bool
	policies         map[string][]*header.SLAPolicy
	policyStatsDirty map[string]map[string]bool
	processingJobs   map[string]int64 // job key -> WriteTS of the version a consumer owns
	loadedHours      map[string]map[int64]bool
	jobs             map[string]slaJob          // job key -> job; mutate via putJob/dropJob
	rowJobs          map[slaRow]map[string]bool // index: object -> job keys
	accountRows      map[string]map[slaRow]bool // index: account -> objects with cached jobs
	pending          map[slaRow]int64           // row -> due; mutate via setPending
	dueHeap          slaDueHeap                 // min-heap over pending, may hold stale entries
	wake             chan struct{}
	account          func(string, bool) (*apb.Account, error)
	now              func() int64
	newID            func(string, string) int64
	running          map[slaRow]bool
	writeTS          int64 // last sla_jobs write timestamp (µs), guarded by mu
	storageMu        sync.Mutex
	storage          map[string]*sync.RWMutex // account -> sla_jobs storage lock
}

// Options configure an Engine. Keyspace and Adapter are required.
type Options struct {
	// Session is the Cassandra session holding the keyspace's sla_jobs and
	// sla_policies tables (CQL in the README). The caller retains ownership. A nil
	// session keeps jobs and policies in memory only (tests).
	Session  *gocql.Session
	Keyspace string
	Adapter  Adapter
	// Domains are the object types the engine evaluates. Default: conversation.
	Domains []Domain
	// Now is the engine clock in Unix milliseconds. Default: wall clock.
	Now func() int64
	// Calendar returns the account's business calendar (timezone and business
	// hours). Default: acclient.GetAccount.
	Calendar func(account string, needed bool) (*apb.Account, error)
	// NewID allocates policy IDs. Default: acclient.NewID2.
	NewID func(account, kind string) int64
	// NoWorkers disables the background scheduler and recovery loops. The host
	// (usually a test) drives due jobs itself with RunDue.
	NoWorkers bool
}

// New creates the engine and, unless Options.NoWorkers, starts its workers
// under serviceCtx. Use a service-lifetime context; cancellation stops the
// workers. Workers process only initialized accounts, retry recoverable
// failures and report errors through logging/monitoring.
func New(serviceCtx context.Context, opts Options) *Engine {
	s := buildSLALib(serviceCtx, opts.Session, opts.Keyspace, opts.Adapter)
	if len(opts.Domains) > 0 {
		s.domains = map[string]Domain{}
		for _, d := range opts.Domains {
			if d == nil || d.Type() == "" || s.domains[d.Type()] != nil {
				panic("slalib: invalid or duplicate domain")
			}
			s.domains[d.Type()] = d
		}
	}
	if opts.Now != nil {
		s.now = opts.Now
	}
	if opts.Calendar != nil {
		s.account = opts.Calendar
	}
	if opts.NewID != nil {
		s.newID = opts.NewID
	}
	if !opts.NoWorkers {
		s.start(serviceCtx)
	}
	return s
}

// InitAccount recovers the last 24 hours of overdue jobs and current/next-hour
// jobs of the account and loads its policies. Concurrent calls share
// initialization; successful repeats are no-ops. Errors are logged; a later
// call retries the unfinished load.
func (s *Engine) InitAccount(accid string) {
	if err := s.initAccount(accid); err != nil {
		log.Err(accid, err, "SLA initialization")
	}
}

// InitPolicyAccounts initializes every account that has SLA policies and is
// accepted by owns. Lazy initialization alone would leave a quiet account's
// pending deadlines unloaded after a restart until its next request.
// Accounts are initialized concurrently; failures are returned for retry.
func (s *Engine) InitPolicyAccounts(ctx context.Context, owns func(string) bool) error {
	accounts, err := s.policyAccounts(ctx)
	if err != nil {
		return err
	}
	var mu sync.Mutex
	var errs []error
	var wg sync.WaitGroup
	sem := make(chan struct{}, 8)
	for _, account := range accounts {
		if owns != nil && !owns(account) {
			continue
		}
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			if err := s.initAccount(account); err != nil {
				mu.Lock()
				errs = append(errs, fmt.Errorf("slalib: init %s: %w", account, err))
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	return errors.Join(append(errs, ctx.Err())...)
}

func (s *Engine) policyAccounts(ctx context.Context) ([]string, error) {
	if s.session == nil {
		return nil, nil // In-memory engines have no durable accounts to discover.
	}
	// Plain paged full scan; deduplicate here instead of SELECT DISTINCT.
	iter := s.session.Query("SELECT account_id FROM " + s.keyspace + ".sla_policies").WithContext(ctx).PageSize(1000).Iter()
	seen := map[string]bool{}
	var accounts []string
	var account string
	for iter.Scan(&account) {
		if account != "" && !seen[account] {
			seen[account] = true
			accounts = append(accounts, account)
		}
	}
	if err := iter.Close(); err != nil {
		return nil, err
	}
	return accounts, nil
}

func (s *Engine) run(ctx context.Context) error {
	return s.runWorkers(ctx)
}

// Apply evaluates the supplied object using events fetched through ReadObjectEvents.
// It reads all business and SLA events and uses the engine clock.
// It never reloads the supplied object or asks callers to classify SLA actions.
// Accounts without policies of the object's type are skipped: nothing is read
// beyond the cached policies, nothing is written, and an application left by a
// deleted last policy is not finished.
// Object must have a positive business Revision and matching identity/payload.
// Persist source business changes/events before calling; do not mutate the object
// until this returns. Missing history is an error, not an empty event list.
//
// Evaluations serialize per object under a single account owner, without CAS/LWT.
// Existing event facts deduplicate target transitions. Older source revisions are
// ignored; late replies still breach at the original deadline. Spam/closure stop
// active targets; redundant jobs only reevaluate the current facts.
//
// OnSLAEvent handles new events asynchronously; Apply does not wait for delivery.
// Callback errors are logged and do not propagate to Apply.
func (s *Engine) Apply(ctx context.Context, object Object) error {
	return s.applyAt(ctx, object, s.now())
}

// ApplyAt is Apply with an explicit evaluation time, e.g. the time of a read
// that refreshes an object's SLA projection.
func (s *Engine) ApplyAt(ctx context.Context, object Object, now int64) error {
	return s.apply(ctx, object, now)
}

func (s *Engine) applyAt(ctx context.Context, object Object, now int64) error {
	return s.apply(ctx, object, now)
}

// Wait blocks until the asynchronous work started so far finishes: SLA event
// deliveries and wakeup cleanups. Call it on shutdown after cancelling the
// service context (then FlushPolicyStats), and in tests before asserting.
func (s *Engine) Wait() {
	s.taskMu.Lock()
	defer s.taskMu.Unlock()
	for s.tasks > 0 {
		s.taskIdle.Wait()
	}
}

// goTask runs f asynchronously as a task Wait waits for.
func (s *Engine) goTask(f func()) {
	s.taskMu.Lock()
	s.tasks++
	s.taskMu.Unlock()
	go func() {
		defer func() {
			s.taskMu.Lock()
			s.tasks--
			if s.tasks == 0 {
				s.taskIdle.Broadcast()
			}
			s.taskMu.Unlock()
		}()
		f()
	}()
}

// FlushPolicyStats writes the policy statistics changed since the last flush.
// Workers flush every 10 seconds; call it on shutdown to keep the last ones.
func (s *Engine) FlushPolicyStats(ctx context.Context) {
	s.flushPolicyStats(ctx)
}

// Recover loads the account's job buckets that became due (the current and
// next hour) and drops expired cached jobs. An unreadable bucket is skipped
// and tracked as sla-db-bug, never retried. Workers call it every 30 seconds;
// engines built with Options.NoWorkers call it themselves.
func (s *Engine) Recover(ctx context.Context, account string) error {
	if err := s.requireAccount(account); err != nil {
		return err
	}
	return s.recoverAccount(ctx, account)
}

// Wakeup is a scheduled recomputation of one object.
type Wakeup struct {
	ObjectType, ObjectID string
	Due                  int64 // Unix ms.
	Hour                 int64 // sla_jobs partition hour (Due / 3600000).
	ID                   string
}

// Wakeups lists the account's wakeups held in memory: due and current/next
// hour jobs. Later jobs stay only in sla_jobs until their hour is loaded.
// Intended for diagnostics and tests.
func (s *Engine) Wakeups(account string) []Wakeup {
	s.mu.Lock()
	defer s.mu.Unlock()
	var out []Wakeup
	for row := range s.accountRows[account] {
		for _, j := range s.jobsOf(row) {
			out = append(out, Wakeup{ObjectType: j.ObjectType, ObjectID: j.ObjectID, Due: j.Due, Hour: j.Hour, ID: j.ID})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Due != out[j].Due {
			return out[i].Due < out[j].Due
		}
		return out[i].ObjectID+out[i].ID < out[j].ObjectID+out[j].ID
	})
	return out
}

// RunDue evaluates one object now and consumes its due jobs, exactly as a
// worker does. Hosts can use it to force a recomputation; tests built with
// Options.NoWorkers use it to drive the scheduler deterministically.
func (s *Engine) RunDue(ctx context.Context, account, objectType, id string, now int64) error {
	return s.process(ctx, slaRow{Account: account, Type: objectType, ID: id, Kind: "object"}, now)
}

// ReadState reconstructs the historical SLA view without changing the object.
// Only identity is required; nil, nil means no retained SLA history.
func (s *Engine) ReadState(ctx context.Context, object Object) (*State, error) {
	return s.readState(ctx, object)
}

const slaPayloadLimit = 256 * 1024

type slaRow struct {
	Account, Type, ID string
	Kind              string
}

func slaObjectRow(o Object) slaRow {
	return slaRow{Account: o.AccountID, Type: o.Type, ID: o.ID, Kind: "object"}
}

// slaPolicyRow locks all policies of an account. Types share the lock because
// the policy cache and statistics flush are per account.
func slaPolicyRow(account string) slaRow {
	return slaRow{Account: account, ID: "policies", Kind: "policy"}
}

func (s *Engine) start(ctx context.Context) {
	go func() {
		if err := s.run(ctx); err != nil && ctx.Err() == nil {
			log.Err("subiz", err, "SLA workers stopped")
		}
	}()
}

func buildSLALib(ctx context.Context, session *gocql.Session, keyspace string, adapter Adapter) *Engine {
	if ctx == nil || !regexp.MustCompile(`^[a-zA-Z][a-zA-Z0-9_]*$`).MatchString(keyspace) {
		panic("slalib: invalid context or keyspace")
	}
	if adapter.ReadObject == nil || adapter.ReadObjectEvents == nil || adapter.OnSLAEvent == nil {
		panic("slalib: all adapter callbacks are required")
	}
	s := &Engine{
		ctx:              ctx,
		session:          session,
		keyspace:         keyspace,
		adapter:          adapter,
		domains:          map[string]Domain{"conversation": ConversationDomain{}},
		accounts:         map[string]bool{},
		policies:         map[string][]*header.SLAPolicy{},
		policyStatsDirty: map[string]map[string]bool{},
		processingJobs:   map[string]int64{},
		loadedHours:      map[string]map[int64]bool{},
		jobs:             map[string]slaJob{},
		rowJobs:          map[slaRow]map[string]bool{},
		accountRows:      map[string]map[slaRow]bool{},
		pending:          map[slaRow]int64{},
		running:          map[slaRow]bool{},
		deliveries:       map[slaRow]*slaPendingDelivery{},
		wake:             make(chan struct{}, 1),
		account:          acclientAccountForSLA,
		now:              func() int64 { return time.Now().UnixMilli() },
		failures:         map[slaRow]int{},
	}
	s.taskIdle = sync.NewCond(&s.taskMu)
	return s
}

func (s *Engine) requireAccount(account string) error {
	if account == "" {
		return fmt.Errorf("slalib: missing account")
	}
	s.mu.Lock()
	ready := s.accounts[account]
	s.mu.Unlock()
	if !ready {
		return fmt.Errorf("slalib: account %s is not initialized", account)
	}
	return nil
}

func (s *Engine) initAccount(account string) error {
	if account == "" {
		return fmt.Errorf("slalib: missing account")
	}
	defer header.KLock(s.keyspace + ".sla_jobs:init:" + account)()
	if s.requireAccount(account) == nil {
		return nil
	}
	if _, err := s.loadAccountPolicies(s.ctx, account); err != nil {
		return err
	}
	// Recovery skips unreadable buckets (e.g. tombstone overflow) and only
	// fails on shutdown; neither blocks business writes.
	if err := s.recoverAccount(s.ctx, account); err != nil {
		log.Err(account, err, "SLA recovery")
	}
	s.mu.Lock()
	s.accounts[account] = true
	s.mu.Unlock()
	return nil
}

func (s *Engine) evaluateHistory(ctx context.Context, row slaRow) (State, []Event, error) {
	dom, err := s.domain(row.Type)
	if err != nil {
		return State{}, nil, err
	}
	events, err := s.adapter.ReadObjectEvents(ctx, row.Account, row.Type, row.ID)
	if err != nil {
		return State{}, nil, err
	}
	records, err := slaRecords(events)
	if err != nil {
		return State{}, nil, err
	}
	return dom.Replay(records), records, nil
}

func (s *Engine) scheduleEarlier(row slaRow, due int64) {
	s.mu.Lock()
	if current := s.pending[row]; current == 0 || due < current {
		s.setPending(row, due)
	}
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func validateSLAPayload(value any) error {
	raw, err := json.Marshal(value)
	if err != nil {
		return err
	}
	if len(raw) > slaPayloadLimit {
		return fmt.Errorf("slalib: evaluation/policy exceeds %d bytes", slaPayloadLimit)
	}
	return nil
}

// slaSnapshotRefresh is how old the last stored policy snapshot may get before
// a started event stores it again. Started events expire after 90 days, so a
// long-running application keeps a retained snapshot.
const slaSnapshotRefresh = 60 * 24 * time.Hour

// commitEvaluation records a wakeup before handing transitions to the service.
// With pin, started and updated events carry the policy snapshot and calendar; otherwise
// the snapshot already retained in history stays authoritative.
func (s *Engine) commitEvaluation(ctx context.Context, row slaRow, d State, events []Event, pin bool) error {
	if err := validateSLAPayload(d); err != nil {
		return err
	}
	records := make([]Event, 0, len(events))
	for _, e := range events {
		r := e
		// The calculator returns deterministic transitions. Assign storage IDs
		// only after the complete decision has been computed successfully.
		if r.ID == "" {
			r.ID = idgen.NewEventID()
		}
		r.Revision = d.InputRevision
		if e.Type == Started || e.Type == Updated {
			r.Fingerprint = d.MatchFingerprint
			if pin {
				r.PolicySnapshot = cloneSLAPolicy(d.PolicySnapshot)
				r.Timezone, r.BusinessHours = d.Timezone, d.BusinessHours
			}
		}
		b, err := json.Marshal(r)
		if err != nil {
			return err
		}
		// Measure the form StoredEvent persists, not the delivered snapshot.
		stored := r
		stored.Conversation = slaStoredConversation(r.Conversation)
		if raw, err := json.Marshal(stored); err != nil || len(raw) > 32*1024 {
			return fmt.Errorf("slalib: event %s exceeds 32 KiB", r.ID)
		}
		// Detach nested snapshots before the asynchronous callback owns them.
		var snapshot Event
		if err := json.Unmarshal(b, &snapshot); err != nil {
			return err
		}
		records = append(records, snapshot)
	}
	// Persist a wakeup first so any partial failure is reevaluated from facts.
	if processing, _ := ctx.Value(slaProcessingKey).(slaRow); processing != row && (d.Dirty || len(events) > 0) {
		if err := s.enqueue(ctx, row, d.EvaluatedAt); err != nil {
			return err
		}
	}
	if len(records) > 0 {
		pending := &slaPendingDelivery{done: make(chan struct{})}
		s.mu.Lock()
		s.deliveries[row] = pending
		s.mu.Unlock()
		if delivery, _ := ctx.Value(slaDeliveryKey).(*slaDelivery); delivery != nil {
			delivery.pending = pending
		}
		s.goTask(func() {
			defer func() {
				s.mu.Lock()
				delete(s.deliveries, row)
				s.mu.Unlock()
				close(pending.done)
			}()
			for _, event := range records {
				if err := s.adapter.OnSLAEvent(context.WithoutCancel(ctx), event); err != nil {
					log.Err(event.AccountID, err, "SLA event", event.ID, event.Type)
					pending.err = err
					return
				}
			}
		})
	}
	return s.enqueue(ctx, row, d.NextCheck)
}

func (s *Engine) schedule(row slaRow, due int64) {
	s.mu.Lock()
	s.setPending(row, due)
	s.mu.Unlock()
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

func (s *Engine) readState(ctx context.Context, o Object) (*State, error) {
	if err := s.requireAccount(o.AccountID); err != nil {
		return nil, err
	}
	d, records, err := s.evaluateHistory(ctx, slaObjectRow(o))
	if err != nil || len(records) == 0 {
		return nil, err
	}
	return &d, nil
}

func (s *Engine) runWorkers(ctx context.Context) error {
	tick := time.NewTicker(250 * time.Millisecond)
	defer tick.Stop()
	queue := make(chan slaRow, 32)
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-ctx.Done():
					return
				case row := <-queue:
					workCtx, cancel := context.WithTimeout(ctx, 15*time.Second)
					now := time.Now().UnixMilli()
					err := s.process(workCtx, row, now)
					cancel()
					if err == nil {
						s.mu.Lock()
						delete(s.failures, row)
						s.mu.Unlock()
					} else if ctx.Err() == nil {
						log.Err(row.Account, err, "SLA recompute", row.ID)
						if due, ok := s.retryAfterFailure(row, now); ok {
							s.schedule(row, due)
						}
					}
					s.mu.Lock()
					delete(s.running, row)
					s.mu.Unlock()
				}
			}
		}()
	}
	wg.Add(1)
	go func() {
		defer wg.Done()
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				s.mu.Lock()
				var accounts []string
				for a := range s.accounts {
					accounts = append(accounts, a)
				}
				s.mu.Unlock()
				for _, a := range accounts {
					if err := s.recoverAccount(ctx, a); err != nil && ctx.Err() == nil {
						log.Err(a, err, "SLA recovery")
					}
				}
			}
		}
	}()
	wg.Add(1)
	go func() {
		defer wg.Done()
		ticker := time.NewTicker(10 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				flushCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
				s.flushPolicyStats(flushCtx)
				cancel()
			}
		}
	}()
	defer wg.Wait()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case <-s.wake:
		}
		s.mu.Lock()
		s.dispatchDue(queue, time.Now().UnixMilli())
		s.mu.Unlock()
	}
}

// domain returns the rules registered for an object type. Unregistered types
// are rejected; one domain's rules are never applied to another type.
func (s *Engine) domain(typ string) (Domain, error) {
	if d := s.domains[typ]; d != nil {
		return d, nil
	}
	return nil, fmt.Errorf("slalib: unsupported object type %q", typ)
}

// CanSkipRefresh is the read-side equivalent of Apply's no-SLA fast path: it
// reports that refreshing the object cannot change anything because the
// account has no policy of the object's type. Only a loaded policy cache can
// prove there is no work; policy edits are visible immediately under the same
// mutex. It never reads Cassandra. The object is not retained.
func (s *Engine) CanSkipRefresh(o Object) bool {
	if _, err := s.domain(o.Type); err != nil {
		return false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	policies, loaded := s.policies[o.AccountID]
	if !loaded {
		return false
	}
	for _, p := range policies {
		if p.GetRecordType() == o.Type {
			return false
		}
	}
	return s.deliveries[slaObjectRow(o)] == nil
}

func (s *Engine) apply(ctx context.Context, o Object, now int64) error {
	dom, err := s.domain(o.Type)
	if err != nil {
		return err
	}
	if has, err := s.hasPolicies(ctx, o.AccountID, o.Type); err != nil || !has {
		return err
	}
	if err := s.requireAccount(o.AccountID); err != nil {
		return err
	}
	if o.ID == "" || o.Revision <= 0 || now <= 0 {
		return fmt.Errorf("slalib: invalid object identity, revision or time")
	}
	if err := dom.ValidateObject(o); err != nil {
		return err
	}
	row := slaObjectRow(o)
	// Serialize the read of authoritative events with other SLA evaluations.
	// Event delivery is asynchronous; the host owns its object updates.
	unlock := s.lock(row)
	s.mu.Lock()
	pending := s.deliveries[row]
	s.mu.Unlock()
	if pending != nil {
		// A business caller may hold the lock needed by OnSLAEvent. Never wait
		// here, or evaluate history that does not yet contain our last decision.
		if delivery, _ := ctx.Value(slaDeliveryKey).(*slaDelivery); delivery != nil {
			delivery.pending = pending
		}
		err := s.enqueue(ctx, row, now)
		unlock()
		return err
	}
	policies, _, err := s.loadPolicies(ctx, o.AccountID, o.Type)
	if err != nil {
		unlock()
		return err
	}
	// The last policy may have been deleted after the check above.
	if len(policies) == 0 {
		unlock()
		return nil
	}
	events, err := s.adapter.ReadObjectEvents(ctx, row.Account, row.Type, row.ID)
	if err != nil {
		unlock()
		return err
	}
	history, err := slaNormalizeHistory(dom, o, events)
	if err != nil {
		unlock()
		return err
	}
	_, err = s.applyState(ctx, dom, row, o, history, now)
	unlock()
	return err
}

func (s *Engine) applyState(ctx context.Context, dom Domain, row slaRow, o Object, history []*header.Event, now int64) (*State, error) {
	records, err := slaRecords(history)
	if err != nil {
		return nil, err
	}
	d := dom.Replay(records)
	if d.InputRevision > o.Revision || d.InputRevision == o.Revision && d.EvaluatedAt > now {
		return &d, nil
	}
	policies, _, err := s.loadPolicies(ctx, o.AccountID, o.Type)
	if err != nil {
		return nil, err
	}
	calendar := func(state State, newApplication, needed bool) (*apb.Account, error) {
		// A retained started event pins even an empty calendar (unrestricted hours).
		if len(records) > 0 && state.PolicySnapshot != nil && !newApplication {
			return &apb.Account{Timezone: new(state.Timezone), BusinessHours: state.BusinessHours}, nil
		}
		if !needed {
			return &apb.Account{}, nil
		}
		acc, err := s.account(o.AccountID, true)
		if err != nil {
			return nil, err
		}
		if acc == nil {
			return nil, fmt.Errorf("slalib: missing calendar")
		}
		return acc, nil
	}
	d, events, newApplication, err := dom.Evaluate(Evaluation{Object: o, State: d, History: history, Policies: policies, Now: now, Calendar: calendar})
	if err != nil {
		return nil, err
	}
	if err := s.commitEvaluation(ctx, row, d, events, newApplication || slaSnapshotStale(records, now)); err != nil {
		return nil, err
	}
	if err := s.updatePolicyStats(ctx, o.AccountID, o.Type, events, newApplication); err != nil {
		log.Err(o.AccountID, err, "SLA policy statistics", o.ID)
	}
	return &d, nil
}

// slaSnapshotStale reports that history retains no policy snapshot recorded
// within slaSnapshotRefresh of now.
func slaSnapshotStale(records []Event, now int64) bool {
	for _, r := range records {
		if (r.Type == Started || r.Type == Updated) && r.PolicySnapshot != nil && r.RecordedAt >= now-slaSnapshotRefresh.Milliseconds() {
			return false
		}
	}
	return true
}

type slaContextKey int

const (
	slaProcessingKey slaContextKey = iota
	slaDeliveryKey
)

// The worker waits only after Apply releases the evaluator lock. Callbacks take
// the host conversation lock, which business writes hold while calling Apply.
type slaDelivery struct {
	pending *slaPendingDelivery
}

type slaPendingDelivery struct {
	done chan struct{}
	err  error // read only after done closes
}

func (s *Engine) process(ctx context.Context, row slaRow, now int64) error {
	defer header.KLock(s.keyspace + ".sla_jobs:process:" + row.Account + ":" + row.Type + ":" + row.ID)()
	if err := s.requireAccount(row.Account); err != nil {
		return err
	}
	// Snapshot only the jobs this run consumes. Jobs added concurrently are not
	// deleted, even if they refer to the same object and due time.
	consumed := s.takeDueJobs(row, now)
	defer s.releaseJobs(consumed)
	if len(consumed) > 0 {
		ctx = context.WithValue(ctx, slaProcessingKey, row)
	}
	delivery := &slaDelivery{}
	ctx = context.WithValue(ctx, slaDeliveryKey, delivery)
	for {
		delivery.pending = nil
		if err := s.evaluateDue(ctx, row, now); err != nil {
			return err
		}
		if delivery.pending == nil {
			break
		}
		select {
		case <-delivery.pending.done:
			if delivery.pending.err != nil {
				return delivery.pending.err
			}
		case <-ctx.Done():
			return ctx.Err()
		}
	}
	return s.finishJobs(ctx, row, consumed)
}

// MarkChanged records a durable wakeup to reevaluate an object, e.g. after a
// late or backfilled business event that was saved without calling Apply.
// Business updates only enqueue a recomputation; there is no SLA-owned durable
// business revision allocator or object state hidden in a job.
func (s *Engine) MarkChanged(ctx context.Context, account, objectType, id string, at int64) error {
	if _, err := s.domain(objectType); err != nil {
		return err
	}
	if has, err := s.hasPolicies(ctx, account, objectType); err != nil || !has {
		return err
	}
	if err := s.initAccount(account); err != nil {
		return err
	}
	return s.enqueue(ctx, slaRow{Account: account, Type: objectType, ID: id, Kind: "object"}, at)
}

// ApplyChange records a durable wakeup for a business change, then evaluates
// the supplied object right away. When the evaluation emits no transition the
// wakeup is consumed in the background, so the worker does not recompute the
// same change a second time. Transitions, failures and in-flight deliveries
// leave the wakeup to the worker, which reevaluates after delivery.
// Accounts without policies of the object's type are skipped before any
// sla_jobs write or account initialization.
// Object Revision must be at least changedAt.
func (s *Engine) ApplyChange(ctx context.Context, o Object, changedAt int64) error {
	if _, err := s.domain(o.Type); err != nil {
		return err
	}
	if has, err := s.hasPolicies(ctx, o.AccountID, o.Type); err != nil || !has {
		return err
	}
	if err := s.initAccount(o.AccountID); err != nil {
		return err
	}
	row := slaObjectRow(o)
	if err := s.enqueueJob(ctx, row, changedAt, false); err != nil {
		return err
	}
	now := s.now()
	consumed := s.takeDueJobs(row, now)
	evalCtx := ctx
	if len(consumed) > 0 {
		// The consumed wakeup already makes this evaluation durable.
		evalCtx = context.WithValue(evalCtx, slaProcessingKey, row)
	}
	delivery := &slaDelivery{}
	evalCtx = context.WithValue(evalCtx, slaDeliveryKey, delivery)
	if err := s.applyAt(evalCtx, o, now); err != nil {
		s.releaseJobs(consumed)
		s.scheduleEarlier(row, now)
		return err
	}
	if delivery.pending != nil || len(consumed) == 0 {
		s.releaseJobs(consumed)
		s.scheduleEarlier(row, now)
		return nil
	}
	s.goTask(func() {
		defer s.releaseJobs(consumed)
		if err := s.finishJobs(context.WithoutCancel(ctx), row, consumed); err != nil {
			log.Err(row.Account, err, "SLA finish wakeup", row.ID)
			s.scheduleEarlier(row, now)
		}
	})
	return nil
}

func (s *Engine) evaluateDue(ctx context.Context, row slaRow, now int64) error {
	// Always recompute, even if the job is redundant or no job exists at all.
	o, err := s.adapter.ReadObject(ctx, row.Account, row.Type, row.ID)
	if log.IsErr(err, "missing_resource") {
		return nil // The source object was removed; consume its wakeup.
	}
	if err != nil {
		return err
	}
	if o == nil {
		return nil
	}
	return s.apply(ctx, *o, now)
}

func (s *Engine) lock(row slaRow) func() {
	return header.KLock(s.keyspace + ".sla_jobs:" + row.Account + ":" + row.Kind + ":" + row.Type + ":" + row.ID)
}
