package slalib

// Schema returns the CQL statements creating the engine's tables in keyspace.
//
// sla_jobs is a work queue: rows are rewritten and deleted constantly, and a
// replayed or resurrected job only causes a redundant recomputation. A short
// gc_grace_seconds therefore keeps tombstones from accumulating in the hour
// partitions that recovery scans. CREATE TABLE IF NOT EXISTS leaves existing
// tables unchanged: apply these options to them with ALTER TABLE.
func Schema(keyspace string) []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS ` + keyspace + `.sla_jobs (
	account_id text,
	hour bigint,
	id text,
	data blob,
	PRIMARY KEY ((account_id, hour), id)
) WITH gc_grace_seconds = 10800
	AND compaction = {'class': 'LeveledCompactionStrategy', 'unchecked_tombstone_compaction': 'true', 'tombstone_threshold': '0.1'}`,
		`CREATE TABLE IF NOT EXISTS ` + keyspace + `.sla_policies (
	account_id text,
	id text,
	data blob,
	PRIMARY KEY (account_id, id)
)`,
	}
}
