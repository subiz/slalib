package slalib

import (
	"context"
	"flag"
	"net"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gocql/gocql"
	"github.com/subiz/header"
	apb "github.com/subiz/header/account"
	cpb "github.com/subiz/header/common"
	"github.com/subiz/idgen"
)

var slaDBAddress = flag.String("sla-db-address", "127.0.0.1:9042", "development Cassandra for integration tests (schema is created if missing)")

const testKeyspace = "slalib_test"

// slaIntegration runs the engine against a real Cassandra keyspace. Every
// fixture owns a unique account; shared tables are never truncated.
type slaIntegration struct {
	t        *testing.T
	session  *gocql.Session
	account  string
	engine   *Engine
	adapter  Adapter
	now      atomic.Int64
	sequence atomic.Int64
	jobHours map[int64]bool
}

func newSLAIntegration(t *testing.T, observers ...gocql.QueryObserver) *slaIntegration {
	t.Helper()
	host, port, err := net.SplitHostPort(*slaDBAddress)
	if err != nil {
		t.Fatal(err)
	}
	n, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	cluster := gocql.NewCluster(host)
	cluster.Port, cluster.Timeout, cluster.ConnectTimeout = n, 10*time.Second, 10*time.Second
	if len(observers) > 0 {
		cluster.QueryObserver = observers[0]
	}
	s, err := cluster.CreateSession()
	if err != nil {
		t.Skipf("Cassandra unavailable at %s: %v", *slaDBAddress, err)
	}
	f := &slaIntegration{t: t, session: s, account: "ac_slalib_" + idgen.NewEventID(), jobHours: map[int64]bool{}}
	t.Cleanup(func() { f.cleanup(); s.Close() })
	// Same tables as the README setup.
	stmts := []string{
		`CREATE KEYSPACE IF NOT EXISTS ` + testKeyspace + ` WITH replication = {'class':'SimpleStrategy','replication_factor':1}`,
		`CREATE TABLE IF NOT EXISTS ` + testKeyspace + `.sla_jobs (account_id text, hour bigint, id text, data blob, PRIMARY KEY ((account_id, hour), id)) WITH gc_grace_seconds = 10800 AND compaction = {'class': 'LeveledCompactionStrategy', 'unchecked_tombstone_compaction': 'true', 'tombstone_threshold': '0.1', 'tombstone_compaction_interval': '10800'}`,
		`CREATE TABLE IF NOT EXISTS ` + testKeyspace + `.sla_policies (account_id text, id text, data blob, PRIMARY KEY (account_id, id))`,
	}
	for _, q := range stmts {
		if err := s.Query(q).Exec(); err != nil {
			t.Fatal(err)
		}
	}
	f.adapter = Adapter{
		ReadObject:       func(context.Context, string, string, string) (*Object, error) { return nil, nil },
		ReadObjectEvents: func(context.Context, string, string, string) ([]*header.Event, error) { return nil, nil },
		OnSLAEvent:       func(context.Context, Event) error { return nil },
	}
	f.now.Store(slaIntegrationStart)
	f.restart()
	return f
}

// restart replaces the engine, as a process restart does. Durable state stays.
func (f *slaIntegration) restart() {
	f.t.Helper()
	if f.engine != nil {
		f.engine.Wait()
		for _, job := range f.engine.jobs {
			f.jobHours[job.Hour] = true
		}
	}
	f.engine = New(context.Background(), Options{
		Session:   f.session,
		Keyspace:  testKeyspace,
		Adapter:   f.adapter,
		Now:       func() int64 { return f.now.Load() },
		Calendar:  func(string, bool) (*apb.Account, error) { return &apb.Account{}, nil },
		NewID:     func(string, string) int64 { return f.sequence.Add(1) },
		NoWorkers: true,
	})
	f.engine.InitAccount(f.account)
}

func (f *slaIntegration) cleanup() {
	if f.engine != nil {
		f.engine.Wait()
		for _, job := range f.engine.jobs {
			f.jobHours[job.Hour] = true
		}
	}
	for hour := range f.jobHours {
		if err := f.session.Query("DELETE FROM "+testKeyspace+".sla_jobs WHERE account_id=? AND hour=?", f.account, hour).Exec(); err != nil {
			f.t.Error(err)
		}
	}
	if err := f.session.Query("DELETE FROM "+testKeyspace+".sla_policies WHERE account_id=?", f.account).Exec(); err != nil {
		f.t.Error(err)
	}
}

func (f *slaIntegration) ctx() context.Context {
	return header.ToGrpcCtx(&cpb.Context{AccountId: f.account, Credential: &cpb.Credential{Issuer: "ag_test", Type: cpb.Type_subiz}})
}

// policy creates a website conversation policy created a day before the test start.
func (f *slaIntegration) policy(first, next int64) *header.SLAPolicy {
	f.t.Helper()
	now := f.now.Load()
	f.now.Store(slaIntegrationStart - 86400000)
	defer f.now.Store(now)
	p, err := f.engine.CreatePolicy(f.ctx(), &header.SLAPolicy{AccountId: f.account, RecordType: "conversation", Name: "support", Action: "set", FirstContactDueSec: first, ContactIntervalSec: next, ConvoConditions: slaTestChannelFilter("website")})
	if err != nil {
		f.t.Fatal(err)
	}
	return p
}
