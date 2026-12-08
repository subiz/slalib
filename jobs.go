package slalib

import (
	"context"
	"encoding/json"
	"fmt"
	"strconv"
	"sync"
	"time"

	"github.com/gocql/gocql"
	"github.com/subiz/header"
	"github.com/subiz/log"
)

// A job only requests reevaluation of the latest object and events.
type slaJob struct {
	AccountID, ObjectType, ObjectID string
	ID                              string
	Due, Hour                       int64
	WriteTS                         int64 `json:",omitempty"` // Cassandra write timestamp (µs) of this version.
	ExpiresAt                       int64 `json:"-"`          // Cache expiry mirrors Cassandra TTL.
}

func (j slaJob) row() slaRow {
	return slaObjectRow(Object{AccountID: j.AccountID, Type: j.ObjectType, ID: j.ObjectID})
}

func (j slaJob) key() string { return j.AccountID + ":" + strconv.FormatInt(j.Hour, 10) + ":" + j.ID }

// putJob caches a job and indexes it by object and account. Caller holds mu.
func (s *Engine) putJob(j slaJob) {
	key, row := j.key(), j.row()
	s.jobs[key] = j
	if s.rowJobs[row] == nil {
		s.rowJobs[row] = map[string]bool{}
	}
	s.rowJobs[row][key] = true
	if s.accountRows[row.Account] == nil {
		s.accountRows[row.Account] = map[slaRow]bool{}
	}
	s.accountRows[row.Account][row] = true
}

// dropJob removes a cached job and its index entries. Caller holds mu.
func (s *Engine) dropJob(key string) {
	j, ok := s.jobs[key]
	if !ok {
		return
	}
	delete(s.jobs, key)
	row := j.row()
	delete(s.rowJobs[row], key)
	if len(s.rowJobs[row]) == 0 {
		delete(s.rowJobs, row)
		delete(s.accountRows[row.Account], row)
		if len(s.accountRows[row.Account]) == 0 {
			delete(s.accountRows, row.Account)
		}
	}
}

// jobsOf returns the cached jobs of one object. Caller holds mu.
func (s *Engine) jobsOf(row slaRow) []slaJob {
	out := make([]slaJob, 0, len(s.rowJobs[row]))
	for key := range s.rowJobs[row] {
		out = append(out, s.jobs[key])
	}
	return out
}

func (s *Engine) processing(key string) bool {
	_, ok := s.processingJobs[key]
	return ok
}

// takeDueJobs marks the object's due jobs as owned by the caller. Jobs another
// consumer owns are left to it. Release with releaseJobs.
func (s *Engine) takeDueJobs(row slaRow, now int64) []slaJob {
	var consumed []slaJob
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range s.jobsOf(row) {
		if j.Due <= now && !s.processing(j.key()) {
			consumed = append(consumed, j)
			s.processingJobs[j.key()] = j.WriteTS
		}
	}
	return consumed
}

func (s *Engine) releaseJobs(jobs []slaJob) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, j := range jobs {
		// A newer version of the slot may have been taken by another consumer.
		if ts, ok := s.processingJobs[j.key()]; ok && ts == j.WriteTS {
			delete(s.processingJobs, j.key())
		}
	}
}

// storageLock returns the account's sla_jobs storage lock. Recovery scans hold
// it exclusively; object writes share it. Accounts are few and long-lived, so
// locks are kept for the engine's lifetime.
func (s *Engine) storageLock(account string) *sync.RWMutex {
	s.storageMu.Lock()
	defer s.storageMu.Unlock()
	if s.storage == nil {
		s.storage = map[string]*sync.RWMutex{}
	}
	l := s.storage[account]
	if l == nil {
		l = &sync.RWMutex{}
		s.storage[account] = l
	}
	return l
}

// lockObjectStorage serializes sla_jobs writes and deletes of one object and
// excludes recovery scans of its account. Different objects of an account write
// concurrently: they own disjoint job slots, and holding one account-wide lock
// across Cassandra round-trips capped a busy account at one write at a time.
func (s *Engine) lockObjectStorage(row slaRow) func() {
	storage := s.storageLock(row.Account)
	storage.RLock()
	unlock := header.KLock(s.keyspace + ".sla_jobs:storage:" + row.Account + ":" + row.Kind + ":" + row.Type + ":" + row.ID)
	return func() {
		unlock()
		storage.RUnlock()
	}
}

// Each object owns at most two rows per hour bucket: one immediate wakeup and
// one scheduled check. Rewrites overwrite the same cells, so chatty objects no
// longer leave one tombstone per write in the partition recovery scans.
func slaJobID(row slaRow, immediate bool) string {
	if immediate {
		return row.Type + ":" + row.ID + ":now"
	}
	return row.Type + ":" + row.ID + ":at"
}

func (s *Engine) enqueue(ctx context.Context, row slaRow, due int64) error {
	return s.enqueueJob(ctx, row, due, true)
}

// enqueueJob persists a wakeup. With schedule false the job is durable and
// cached but not handed to the workers: the caller evaluates it itself.
func (s *Engine) enqueueJob(ctx context.Context, row slaRow, due int64, schedule bool) error {
	if due <= 0 {
		return nil
	}
	if due == 1 {
		due = time.Now().UnixMilli()
	}
	defer s.lockObjectStorage(row)()
	now := s.now()
	j := slaJob{AccountID: row.Account, ObjectType: row.Type, ObjectID: row.ID, ID: slaJobID(row, due <= now), Due: due, Hour: max(int64(1), due/3600000), ExpiresAt: now + 7776000000}
	s.mu.Lock()
	for _, existing := range s.jobsOf(row) {
		if !s.processing(existing.key()) && (existing.Due == due || existing.Due <= now && due <= now) {
			s.mu.Unlock()
			return nil
		}
	}
	// An earlier wakeup in the same slot already covers this one: the worker
	// always reevaluates and enqueues the next check itself.
	if existing, ok := s.jobs[j.key()]; ok && !s.processing(j.key()) && existing.Due <= due {
		s.mu.Unlock()
		return nil
	}
	// A worker deletes its snapshot USING TIMESTAMP of the version it consumed,
	// so a newer version written meanwhile must carry a strictly newer timestamp.
	s.writeTS = max(s.writeTS+1, time.Now().UnixMicro())
	j.WriteTS = s.writeTS
	s.mu.Unlock()
	raw, err := json.Marshal(j)
	if err != nil {
		return err
	}
	if s.session != nil {
		if err := s.session.Query("INSERT INTO "+s.keyspace+".sla_jobs (account_id,hour,id,data) VALUES(?,?,?,?) USING TTL 7776000 AND TIMESTAMP ?", row.Account, j.Hour, j.ID, raw, j.WriteTS).WithContext(ctx).Exec(); err != nil {
			return err
		}
	}
	// Far-future jobs stay durable without occupying the scheduler cache.
	// Without Cassandra, jobs also serves as the in-memory backing store.
	if s.session != nil && j.Hour > s.now()/3600000+1 {
		return nil
	}
	s.mu.Lock()
	s.putJob(j)
	// The replaced version may be a consumer's snapshot; this one is not.
	delete(s.processingJobs, j.key())
	s.mu.Unlock()
	if schedule {
		s.scheduleEarlier(row, due)
	}
	return nil
}

func (s *Engine) recoverAccount(ctx context.Context, account string) error {
	// Serialize scans with enqueue/delete so a scan cannot resurrect a finished
	// job or miss a local insert while marking the bucket loaded.
	storage := s.storageLock(account)
	storage.Lock()
	defer storage.Unlock()
	now := s.now()
	currentHour := now / 3600000
	cutoff := now - 24*3600000
	firstHour := max(int64(1), cutoff/3600000)
	s.mu.Lock()
	// Cassandra TTL does not evict in-memory jobs. Keep retries until their
	// durable row expires or the job leaves the 24-hour retry window (cold
	// recovery skips such jobs too), then remove the cached job and wakeup.
	for row := range s.accountRows[account] {
		for _, job := range s.jobsOf(row) {
			expired := job.ExpiresAt > 0 && job.ExpiresAt <= now || job.Due < now-slaRetryWindow.Milliseconds()
			if expired && !s.processing(job.key()) && !s.running[row] {
				s.dropJob(job.key())
			}
		}
		if len(s.rowJobs[row]) == 0 {
			s.setPending(row, 0)
			delete(s.failures, row)
		}
	}
	if s.loadedHours[account] == nil {
		s.loadedHours[account] = map[int64]bool{}
	}
	for hour := range s.loadedHours[account] {
		if hour < firstHour || hour > currentHour+1 {
			delete(s.loadedHours[account], hour)
		}
	}
	var hours []int64
	for hour := firstHour; hour <= currentHour+1; hour++ {
		if !s.loadedHours[account][hour] {
			hours = append(hours, hour)
		}
	}
	s.mu.Unlock()
	// Cold start reads up to 26 buckets; scan them concurrently. Each bucket is
	// independent: a failed one stays unloaded and is retried on the next tick.
	found := make([][]slaJob, len(hours))
	errs := make([]error, len(hours))
	sem := make(chan struct{}, 8)
	var wg sync.WaitGroup
	for i, hour := range hours {
		wg.Add(1)
		sem <- struct{}{}
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			found[i], errs[i] = s.scanJobBucket(ctx, account, hour, cutoff)
		}()
	}
	wg.Wait()
	if err := ctx.Err(); err != nil {
		return err // Shutdown: leave every bucket to the next engine.
	}
	var loaded []slaJob
	var skipped []int
	s.mu.Lock()
	for i, hour := range hours {
		if errs[i] != nil {
			// SLA is best effort. An unreadable bucket (e.g. tombstone overflow)
			// is skipped, not retried, so it cannot keep loading Cassandra.
			// Its jobs are lost; the next business change reschedules them.
			skipped = append(skipped, i)
		}
		for _, j := range found[i] {
			s.putJob(j)
			s.writeTS = max(s.writeTS, j.WriteTS)
		}
		loaded = append(loaded, found[i]...)
		s.loadedHours[account][hour] = true
	}
	s.mu.Unlock()
	for _, i := range skipped {
		log.Track(ctx, "sla-db-bug", "account_id", account, "hour", hours[i], "error", errs[i].Error())
	}
	for _, j := range loaded {
		s.scheduleEarlier(j.row(), j.Due)
	}
	return nil
}

// scanJobBucket reads one (account, hour) partition, skipping invalid rows and
// jobs overdue by more than 24 hours.
func (s *Engine) scanJobBucket(ctx context.Context, account string, hour, cutoff int64) ([]slaJob, error) {
	var jobs []slaJob
	if s.session == nil {
		s.mu.Lock()
		defer s.mu.Unlock()
		for row := range s.accountRows[account] {
			for _, j := range s.jobsOf(row) {
				if j.Hour == hour && j.Due >= cutoff {
					jobs = append(jobs, j)
				}
			}
		}
		return jobs, nil
	}
	iter := s.session.Query("SELECT id,data,TTL(data) FROM "+s.keyspace+".sla_jobs WHERE account_id=? AND hour=?", account, hour).WithContext(ctx).PageSize(100).Iter()
	var id string
	var raw []byte
	var ttl int
	for iter.Scan(&id, &raw, &ttl) {
		var j slaJob
		if err := json.Unmarshal(raw, &j); err != nil {
			continue
		}
		if j.ObjectID == "" || j.ObjectType == "" || j.Due <= 0 || j.AccountID != "" && j.AccountID != account {
			continue
		}
		j.AccountID, j.ID, j.Hour = account, id, hour
		if ttl > 0 {
			j.ExpiresAt = s.now() + int64(ttl)*1000
		}
		if j.Due < cutoff {
			continue
		}
		jobs = append(jobs, j)
	}
	if err := iter.Close(); err != nil {
		return nil, fmt.Errorf("slalib: scan %s hour %d: %w", account, hour, err)
	}
	return jobs, nil
}

func (s *Engine) finishJobs(ctx context.Context, row slaRow, jobs []slaJob) error {
	if s.session != nil && len(jobs) > 0 {
		defer s.lockObjectStorage(row)()
		// Keep batches bounded even if many redundant wakeups accumulated.
		for start := 0; start < len(jobs); start += 100 {
			batch := s.session.NewBatch(gocql.LoggedBatch).WithContext(ctx)
			batch.Cons = gocql.LocalQuorum
			for _, j := range jobs[start:min(start+100, len(jobs))] {
				if j.WriteTS > 0 {
					// Shadow only the consumed version; a newer rewrite of the slot survives.
					batch.Query("DELETE FROM "+s.keyspace+".sla_jobs USING TIMESTAMP ? WHERE account_id=? AND hour=? AND id=?", j.WriteTS, j.AccountID, j.Hour, j.ID)
				} else {
					batch.Query("DELETE FROM "+s.keyspace+".sla_jobs WHERE account_id=? AND hour=? AND id=?", j.AccountID, j.Hour, j.ID)
				}
			}
			if err := s.session.ExecuteBatch(batch); err != nil {
				return err
			}
		}
	}
	s.mu.Lock()
	for _, j := range jobs {
		if current, ok := s.jobs[j.key()]; ok && current.WriteTS == j.WriteTS {
			s.dropJob(j.key())
		}
	}
	next := int64(0)
	for _, j := range s.jobsOf(row) {
		if next == 0 || j.Due < next {
			next = j.Due
		}
	}
	s.setPending(row, next)
	s.mu.Unlock()
	return nil
}

const (
	slaRetryMin = 5 * time.Second
	slaRetryMax = 10 * time.Minute
	// slaRetryWindow matches cold recovery: jobs overdue by more than 24 hours
	// are not reloaded after a restart, so they are not retried either.
	slaRetryWindow = 24 * time.Hour
)

// retryAfterFailure records a failed worker run and returns when to retry:
// 5s, doubling up to 10 minutes. It reports false when the object has no
// cached job left (all expired or outside the retry window), so a persistent
// failure stops instead of retrying forever. The next business change of the
// object schedules a fresh evaluation.
func (s *Engine) retryAfterFailure(row slaRow, now int64) (int64, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	live := false
	for _, j := range s.jobsOf(row) {
		live = live || j.Due >= now-slaRetryWindow.Milliseconds()
	}
	if !live {
		delete(s.failures, row)
		return 0, false
	}
	n := s.failures[row]
	s.failures[row] = n + 1
	delay := slaRetryMax
	if n < 20 {
		delay = min(slaRetryMin<<n, slaRetryMax)
	}
	return now + delay.Milliseconds(), true
}
