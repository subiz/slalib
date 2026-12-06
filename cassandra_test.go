package slalib

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/gocql/gocql"
	"github.com/subiz/header"
	"google.golang.org/protobuf/proto"
)

// Observe real partition reads rather than relying only on cache flags.
type slaQueryObserver func(gocql.ObservedQuery)

func (observe slaQueryObserver) ObserveQuery(_ context.Context, query gocql.ObservedQuery) {
	observe(query)
}

func TestSLAIntegrationJobTTL(t *testing.T) {
	f := newSLAIntegration(t)
	f.now.Store(slaIntegrationStart)
	engine := f.engine
	row := slaRow{Account: f.account, Type: "conversation", ID: "ttl_test", Kind: "object"}
	if err := engine.enqueue(context.Background(), row, slaIntegrationStart+60000); err != nil {
		t.Fatal(err)
	}
	var jobs []slaJob
	engine.mu.Lock()
	for _, job := range engine.jobs {
		if job.row() == row {
			jobs = append(jobs, job)
		}
	}
	engine.mu.Unlock()
	if len(jobs) != 1 {
		t.Fatalf("got %d jobs, want 1", len(jobs))
	}
	job := jobs[0]
	var ttl int
	if err := f.session.Query("SELECT TTL(data) FROM slalib_test.sla_jobs WHERE account_id=? AND hour=? AND id=?", job.AccountID, job.Hour, job.ID).Scan(&ttl); err != nil {
		t.Fatal(err)
	}
	if ttl < 7776000-60 || ttl > 7776000 {
		t.Fatalf("job TTL = %d, want 90 days from write", ttl)
	}
}

func TestSLAIntegrationJobHourCache(t *testing.T) {
	var scans atomic.Int64
	f := newSLAIntegration(t, slaQueryObserver(func(query gocql.ObservedQuery) {
		if strings.HasPrefix(query.Statement, "SELECT id,data,TTL(data) FROM slalib_test.sla_jobs") {
			scans.Add(1)
		}
	}))
	f.now.Store(slaIntegrationStart)
	f.restart()
	scans.Store(0)
	engine := f.engine
	hour := slaIntegrationStart / 3600000
	recover := func() {
		t.Helper()
		if err := engine.recoverAccount(context.Background(), f.account); err != nil {
			t.Fatal(err)
		}
	}
	// Concurrent periodic calls must reuse both buckets, including empty ones.
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); recover() }()
	}
	wg.Wait()
	if scans.Load() != 0 {
		t.Fatalf("cached buckets rescanned %d times", scans.Load())
	}
	for offset := int64(0); offset <= 2; offset++ {
		f.jobHours[hour+offset] = true
		row := slaRow{Account: f.account, Type: "conversation", ID: fmt.Sprint("cache-", offset), Kind: "object"}
		if err := engine.enqueue(context.Background(), row, (hour+offset)*3600000+60000); err != nil {
			t.Fatal(err)
		}
	}
	contains := func(id string) bool {
		engine.mu.Lock()
		defer engine.mu.Unlock()
		for _, j := range engine.jobs {
			if j.ObjectID == id {
				return true
			}
		}
		return false
	}
	if !contains("cache-0") || !contains("cache-1") || contains("cache-2") {
		t.Fatal("local inserts must cache only current/next hour")
	}
	recover()
	if scans.Load() != 0 {
		t.Fatal("local inserts forced a rescan")
	}
	f.now.Store((hour + 1) * 3600000)
	recover()
	recover()
	if scans.Load() != 1 {
		t.Fatalf("hour rollover scanned %d buckets, want 1", scans.Load())
	}
	if !contains("cache-2") || !contains("cache-0") {
		t.Fatal("future job not loaded or unfinished overdue job discarded")
	}
	// Cold recovery reads 24 past buckets and the current/next-hour buckets.
	scans.Store(0)
	f.restart()
	if want := int64(26); scans.Load() != want {
		t.Fatalf("cold cache made %d scans, want %d", scans.Load(), want)
	}
}

func TestSLAIntegrationRecoverySkipsInvalidJobs(t *testing.T) {
	var scans atomic.Int64
	f := newSLAIntegration(t, slaQueryObserver(func(query gocql.ObservedQuery) {
		if strings.HasPrefix(query.Statement, "SELECT id,data,TTL(data) FROM slalib_test.sla_jobs") {
			scans.Add(1)
		}
	}))
	f.now.Store(slaIntegrationStart)
	hour := slaIntegrationStart / 3600000
	f.jobHours[hour] = true
	valid := slaJob{ID: "valid", AccountID: f.account, ObjectType: "conversation", ObjectID: "cs_valid", Due: slaIntegrationStart, Hour: hour}
	validJSON, err := json.Marshal(valid)
	if err != nil {
		t.Fatal(err)
	}
	// A job of an older format: no object identity.
	legacyJSON, err := json.Marshal(map[string]any{"Kind": "account", "AccountID": f.account, "Due": slaIntegrationStart})
	if err != nil {
		t.Fatal(err)
	}
	rows := map[string][]byte{
		"invalid-json":               []byte("invalid JSON"),
		"missing-object":             []byte(`{"Due":1}`),
		"invalid-due":                []byte(`{"ObjectID":"cs_bad","ObjectType":"conversation","Due":0}`),
		"account:" + f.account + ":": legacyJSON,
		valid.ID:                     validJSON,
	}
	for id, raw := range rows {
		if err := f.session.Query("INSERT INTO slalib_test.sla_jobs(account_id,hour,id,data) VALUES(?,?,?,?) USING TTL 7776000", f.account, hour, id, raw).Exec(); err != nil {
			t.Fatal(err)
		}
	}
	scans.Store(0)
	f.restart()
	engine := f.engine
	if err := engine.requireAccount(f.account); err != nil {
		t.Fatal(err)
	}
	if len(engine.jobs) != 1 {
		t.Fatalf("recovered %d jobs, want only the valid job", len(engine.jobs))
	}
	for _, job := range engine.jobs {
		if job.ID != valid.ID || job.ObjectID != valid.ObjectID {
			t.Fatalf("wrong recovered job: %+v", job)
		}
	}
	if scans.Load() != 26 {
		t.Fatalf("cold scans=%d, want 26", scans.Load())
	}
	if err := engine.recoverAccount(context.Background(), f.account); err != nil {
		t.Fatal(err)
	}
	if scans.Load() != 26 {
		t.Fatal("invalid rows caused bucket rescanning")
	}
}

func TestSLAIntegrationJobSlotsReuseRows(t *testing.T) {
	var mu sync.Mutex
	inserted := map[string]bool{}
	f := newSLAIntegration(t, slaQueryObserver(func(query gocql.ObservedQuery) {
		if strings.HasPrefix(query.Statement, "INSERT INTO slalib_test.sla_jobs") && len(query.Values) > 2 {
			mu.Lock()
			inserted[fmt.Sprint(query.Values[2])] = true
			mu.Unlock()
		}
	}))
	start := slaIntegrationStart + 60000
	f.now.Store(start)
	engine := f.engine
	row := slaRow{Account: f.account, Type: "conversation", ID: "chatty", Kind: "object"}
	f.jobHours[start/3600000] = true
	ctx := context.Background()
	engine.adapter.ReadObject = func(context.Context, string, string, string) (*Object, error) { return nil, nil }
	for i := int64(0); i < 20; i++ {
		now := start + i*1000
		f.now.Store(now)
		if err := engine.enqueue(ctx, row, now); err != nil {
			t.Fatal(err)
		}
		if err := engine.enqueue(ctx, row, start+300000-i); err != nil {
			t.Fatal(err)
		}
		if err := engine.process(ctx, row, now); err != nil {
			t.Fatal(err)
		}
	}
	mu.Lock()
	if len(inserted) != 2 {
		t.Fatalf("inserted job ids = %v, want two fixed slots", inserted)
	}
	mu.Unlock()
	var ids []string
	iter := f.session.Query("SELECT id FROM slalib_test.sla_jobs WHERE account_id=? AND hour=?", f.account, start/3600000).Iter()
	var id string
	for iter.Scan(&id) {
		ids = append(ids, id)
	}
	if err := iter.Close(); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != slaJobID(row, false) {
		t.Fatalf("durable jobs = %v, want the scheduled slot only", ids)
	}
	// A cold engine recovers the slot with its write timestamp and deletes it.
	f.now.Store(start + 300000)
	f.restart()
	engine = f.engine
	engine.adapter.ReadObject = func(context.Context, string, string, string) (*Object, error) { return nil, nil }
	if err := engine.process(ctx, row, start+300000); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := f.session.Query("SELECT COUNT(*) FROM slalib_test.sla_jobs WHERE account_id=? AND hour=?", f.account, start/3600000).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 0 || len(engine.jobs) != 0 {
		t.Fatalf("recovered slot not deleted: rows=%d cached=%d", count, len(engine.jobs))
	}
}

// An unreadable sla_jobs bucket must not keep the account uninitialized, nor
// be rescanned every tick: SLA is best effort, the bucket is skipped.
func TestSLAIntegrationInitSurvivesUnreadableBuckets(t *testing.T) {
	f := newSLAIntegration(t)
	const keyspace = "slalib_test_nojobs"
	for _, q := range []string{
		`CREATE KEYSPACE IF NOT EXISTS ` + keyspace + ` WITH replication = {'class':'SimpleStrategy','replication_factor':1}`,
		`CREATE TABLE IF NOT EXISTS ` + keyspace + `.sla_policies (account_id text, id text, data blob, PRIMARY KEY (account_id, id))`,
	} {
		if err := f.session.Query(q).Exec(); err != nil {
			t.Fatal(err)
		}
	}
	engine := buildSLALib(context.Background(), f.session, keyspace, f.adapter)
	engine.now = func() int64 { return slaIntegrationStart }
	engine.InitAccount(f.account)
	if err := engine.requireAccount(f.account); err != nil {
		t.Fatalf("bucket failure blocked initialization: %v", err)
	}
	if n := len(engine.loadedHours[f.account]); n != 26 {
		t.Fatalf("skipped buckets = %d, want 26 (not retried)", n)
	}
	if err := engine.recoverAccount(context.Background(), f.account); err != nil {
		t.Fatalf("skipped buckets were scanned again: %v", err)
	}
}

// A quiet account must get its pending wakeups back after a restart without
// waiting for its next request.
func TestSLAIntegrationStartupInitializesPolicyAccounts(t *testing.T) {
	f := newSLAIntegration(t)
	f.now.Store(slaIntegrationStart)
	f.policy(300, 300)
	row := slaRow{Account: f.account, Type: "conversation", ID: "quiet", Kind: "object"}
	due := slaIntegrationStart + 60000
	f.jobHours[due/3600000] = true
	if err := f.engine.enqueue(context.Background(), row, due); err != nil {
		t.Fatal(err)
	}
	engine := buildSLALib(context.Background(), f.session, "slalib_test", f.adapter)
	engine.now = func() int64 { return slaIntegrationStart }
	var offered []string
	err := engine.InitPolicyAccounts(context.Background(), func(account string) bool {
		offered = append(offered, account) // single-threaded: filtering runs before workers start
		return account == f.account
	})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(offered, f.account) {
		t.Fatal("policy account was not discovered")
	}
	if err := engine.requireAccount(f.account); err != nil {
		t.Fatal(err)
	}
	if len(engine.accounts) != 1 {
		t.Fatalf("initialized %d accounts, want only the owned one", len(engine.accounts))
	}
	if engine.pending[row] != due {
		t.Fatalf("pending wakeup = %d, want %d", engine.pending[row], due)
	}
}

func TestSLAIntegrationCoalescePendingJobs(t *testing.T) {
	f := newSLAIntegration(t)
	f.now.Store(slaIntegrationStart + 60000)
	engine := f.engine
	row := slaRow{Account: f.account, Type: "conversation", ID: "coalesce", Kind: "object"}
	ctx := context.Background()
	due := slaIntegrationStart + 60000
	// Different timestamps for already-due requests share one durable wakeup.
	for _, at := range []int64{due - 2, due - 1, due, due + 60000, due + 60000} {
		if err := engine.enqueue(ctx, row, at); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if err := f.session.Query("SELECT COUNT(*) FROM slalib_test.sla_jobs WHERE account_id=? AND hour=?", f.account, due/3600000).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("got %d durable jobs, want immediate + deadline", count)
	}
	// A new request arriving after the worker takes its snapshot must survive.
	entered, release := make(chan struct{}), make(chan struct{})
	engine.adapter.ReadObject = func(context.Context, string, string, string) (*Object, error) {
		close(entered)
		<-release
		return nil, nil
	}
	done := make(chan error, 1)
	go func() { done <- engine.process(ctx, row, due) }()
	<-entered
	err := engine.enqueue(ctx, row, due)
	close(release)
	if err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if err := f.session.Query("SELECT COUNT(*) FROM slalib_test.sla_jobs WHERE account_id=? AND hour=?", f.account, due/3600000).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 2 {
		t.Fatalf("new input lost during processing: got %d jobs, want new wakeup + deadline", count)
	}
}

// Saving one type's policies must not delete another type's rows.
func TestSLAIntegrationPoliciesPerType(t *testing.T) {
	f := newSLAIntegration(t)
	open := func() *Engine {
		e := New(context.Background(), Options{Session: f.session, Keyspace: testKeyspace, Adapter: f.adapter,
			Domains: []Domain{ConversationDomain{}, ticketDomain{}}, NewID: func(string, string) int64 { return f.sequence.Add(1) }, NoWorkers: true})
		e.InitAccount(f.account)
		return e
	}
	engine := open()
	conv, err := engine.CreatePolicy(f.ctx(), &header.SLAPolicy{AccountId: f.account, RecordType: "conversation", Name: "support", FirstContactDueSec: 60, ConvoConditions: slaTestChannelFilter("website")})
	if err != nil {
		t.Fatal(err)
	}
	ticket, err := engine.CreatePolicy(f.ctx(), &header.SLAPolicy{AccountId: f.account, RecordType: "ticket", Name: "resolution"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := engine.UpdatePolicy(f.ctx(), &header.SLAPolicy{AccountId: f.account, RecordType: "ticket", Id: ticket.Id, Name: "renamed"}, []string{"name"}); err != nil {
		t.Fatal(err)
	}
	reloaded := open()
	for typ, want := range map[string]string{"conversation": conv.Id, "ticket": ticket.Id} {
		got, err := reloaded.ListPolicies(context.Background(), f.account, typ)
		if err != nil || len(got) != 1 || got[0].Id != want {
			t.Fatalf("%s policies after reload = %v, %v", typ, got, err)
		}
	}
	if err := reloaded.DeletePolicy(f.ctx(), f.account, "ticket", ticket.Id); err != nil {
		t.Fatal(err)
	}
	var ids []string
	iter := f.session.Query("SELECT id FROM "+testKeyspace+".sla_policies WHERE account_id=?", f.account).Iter()
	var id string
	for iter.Scan(&id) {
		ids = append(ids, id)
	}
	if err := iter.Close(); err != nil {
		t.Fatal(err)
	}
	if len(ids) != 1 || ids[0] != conv.Id {
		t.Fatalf("stored policies = %v, want only %s", ids, conv.Id)
	}
}

func TestSLAIntegrationPolicyStatsDeferred(t *testing.T) {
	f := newSLAIntegration(t)
	p := f.policy(60, 30)
	untouched := f.policy(120, 30)
	engine := f.engine
	ctx := context.Background()
	read := func(id string) (*header.SLAPolicy, int64) {
		t.Helper()
		var raw []byte
		var written int64
		if err := f.session.Query("SELECT data,WRITETIME(data) FROM "+testKeyspace+".sla_policies WHERE account_id=? AND id=?", f.account, id).Scan(&raw, &written); err != nil {
			t.Fatal(err)
		}
		policy := &header.SLAPolicy{}
		if err := proto.Unmarshal(raw, policy); err != nil {
			t.Fatal(err)
		}
		return policy, written
	}
	_, originalWrite := read(untouched.Id)
	for i := 0; i < 3; i++ {
		if err := engine.updatePolicyStats(ctx, f.account, "conversation", []Event{{Type: Breached, PolicyID: p.Id, At: slaIntegrationStart}}, false); err != nil {
			t.Fatal(err)
		}
	}
	stored, _ := read(p.Id)
	cached, err := engine.ReadPolicy(ctx, f.account, "conversation", p.Id)
	if err != nil || stored.NumBreaches != 0 || cached.GetNumBreaches() != 3 {
		t.Fatalf("stats must change only in cache before flush: stored=%v cached=%v err=%v", stored, cached, err)
	}
	engine.flushPolicyStats(ctx)
	stored, written := read(p.Id)
	_, untouchedWrite := read(untouched.Id)
	if stored.NumBreaches != 3 || untouchedWrite != originalWrite {
		t.Fatal("flush must persist only changed policies")
	}
	engine.flushPolicyStats(ctx)
	_, repeatedWrite := read(p.Id)
	if repeatedWrite != written {
		t.Fatal("idle flush rewrote unchanged statistics")
	}
	// A failed flush must not trigger automatic retries or fail SLA processing.
	if err := engine.updatePolicyStats(ctx, f.account, "conversation", []Event{{Type: Breached, PolicyID: p.Id}}, false); err != nil {
		t.Fatal(err)
	}
	cancelled, cancel := context.WithCancel(ctx)
	cancel()
	engine.flushPolicyStats(cancelled)
	engine.flushPolicyStats(ctx)
	stored, _ = read(p.Id)
	cached, err = engine.ReadPolicy(ctx, f.account, "conversation", p.Id)
	if err != nil || stored.NumBreaches != 3 || cached.GetNumBreaches() != 4 {
		t.Fatal("failed statistics flush must be dropped while keeping cache")
	}
	// A queued flush cannot resurrect an explicitly deleted policy.
	if err := engine.updatePolicyStats(ctx, f.account, "conversation", []Event{{Type: Breached, PolicyID: p.Id}}, false); err != nil {
		t.Fatal(err)
	}
	if err := engine.DeletePolicy(ctx, f.account, "conversation", p.Id); err != nil {
		t.Fatal(err)
	}
	engine.flushPolicyStats(ctx)
	var raw []byte
	if err := f.session.Query("SELECT data FROM "+testKeyspace+".sla_policies WHERE account_id=? AND id=?", f.account, p.Id).Scan(&raw); err != gocql.ErrNotFound {
		t.Fatalf("deleted policy recreated: %v", err)
	}
}
