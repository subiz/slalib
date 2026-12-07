# slalib

Shared SLA engine for Subiz services (conversation, ticket, record). It is a Go
library embedded in each service: the host keeps its own data, event store,
sharding and Cassandra keyspace. Full documentation: `go doc github.com/subiz/slalib`.

- **Engine** (generic): durable wakeups in `sla_jobs`, crash recovery, workers,
  policy storage/ranking/statistics in `sla_policies`, asynchronous delivery of
  SLA transitions to the host.
- **Domain** (per object type): eligibility, policy matching, deadlines and the
  SLA projection on the object. `ConversationDomain` is built in.

## Setup

Create the tables in the service keyspace:

```sql
CREATE TABLE IF NOT EXISTS <ks>.sla_jobs (account_id text, hour bigint, id text, data blob, PRIMARY KEY ((account_id, hour), id)) WITH gc_grace_seconds = 10800 AND compaction = {'class': 'LeveledCompactionStrategy', 'unchecked_tombstone_compaction': 'true', 'tombstone_threshold': '0.1', 'tombstone_compaction_interval': '10800'};
CREATE TABLE IF NOT EXISTS <ks>.sla_policies (account_id text, id text, data blob, PRIMARY KEY (account_id, id));
```

## Usage

```go
engine := slalib.New(serviceCtx, slalib.Options{
	Session:  session,
	Keyspace: "convo",
	Adapter: slalib.Adapter{
		ReadObject:       readObject,       // latest object; nil, nil when deleted
		ReadObjectEvents: readObjectEvents, // full history, including SLA events
		OnSLAEvent:       onSLAEvent,       // ev := slalib.RecordEvent(e); persist slalib.StoredEvent(ev), publish ev
	},
	Domains: []slalib.Domain{slalib.ConversationDomain{}},
})
go engine.InitPolicyAccounts(serviceCtx, ownsAccount) // load shard-owned accounts at startup

// After persisting a business change and its events:
err := engine.ApplyChange(ctx, slalib.Object{AccountID: acc, Type: "conversation",
	ID: id, Revision: rev, Conversation: c}, now)
```

Policy CRUD (`CreatePolicy`, `UpdatePolicy`, `DeletePolicy`, `ListPolicies`,
`ReadPolicy`, `MatchPolicies`) backs the service's gRPC handlers; the policy's
`RecordType` selects the domain.

## Adding an object type

1. Implement `slalib.Domain` for the type (see `ConversationDomain`; `ticketDomain`
   in `domain_test.go` is a minimal example).
2. Register it in `Options.Domains` and store policies with `RecordType == Domain.Type()`.
3. Carry the payload in the `Ticket`/`Record` field of `Object`; transitions arrive
   in `OnSLAEvent` with the same field set.
4. `State` is never persisted: when `Evaluate` changes the application or the
   projection without a target transition, return an `Updated` event (no
   target) so the change is stored in history and replayed.
5. The engine skips accounts without policies of the type; use
   `HasPolicies` / `CanSkipRefresh` to clear a projection left by a deleted
   last policy.

Shared helpers: `AddBusinessTime`, `NextBusinessTime` (business calendar),
`RecordEvent`, `StoredEvent`, `ReadRecord` (SLA event codec). `RecordEvent`
keeps the full object snapshot for publishing; persist `StoredEvent(ev)`.

## Tests

```sh
go test ./...                                   # integration tests need Cassandra
go test ./... -sla-db-address=127.0.0.1:9042    # default address; skipped if unreachable
```

Integration tests create the `slalib_test` keyspace and use a unique account per test.
