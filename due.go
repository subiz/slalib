package slalib

import "container/heap"

// slaDue is one wakeup in the due heap. An entry is stale once pending no
// longer holds the same due for its row; stale entries are dropped when they
// reach the top of the heap, or by compaction.
type slaDue struct {
	row slaRow
	due int64
}

type slaDueHeap []slaDue

func (h slaDueHeap) Len() int           { return len(h) }
func (h slaDueHeap) Less(i, j int) bool { return h[i].due < h[j].due }
func (h slaDueHeap) Swap(i, j int)      { h[i], h[j] = h[j], h[i] }
func (h *slaDueHeap) Push(x any)        { *h = append(*h, x.(slaDue)) }
func (h *slaDueHeap) Pop() any {
	old := *h
	n := len(old)
	x := old[n-1]
	old[n-1] = slaDue{}
	*h = old[:n-1]
	return x
}

// setPending schedules row at due; a due <= 0 unschedules it. Every pending
// (row, due) pair has a matching heap entry, so the dispatcher only looks at
// due rows instead of scanning all of pending. Caller holds mu.
func (s *Engine) setPending(row slaRow, due int64) {
	if due <= 0 {
		delete(s.pending, row)
		return
	}
	if current, ok := s.pending[row]; ok && current == due {
		return
	}
	s.pending[row] = due
	heap.Push(&s.dueHeap, slaDue{row: row, due: due})
	// Rescheduled rows leave stale entries behind; rebuild before they dominate.
	if len(s.dueHeap) > 1024 && len(s.dueHeap) > 4*len(s.pending) {
		h := make(slaDueHeap, 0, len(s.pending))
		for r, d := range s.pending {
			h = append(h, slaDue{row: r, due: d})
		}
		heap.Init(&h)
		s.dueHeap = h
	}
}

// dispatchDue hands rows due at now to the workers until the queue is full.
// A row still running stays pending and is retried on the next tick. Caller
// holds mu.
func (s *Engine) dispatchDue(queue chan<- slaRow, now int64) {
	var busy []slaDue
	defer func() {
		for _, d := range busy {
			heap.Push(&s.dueHeap, d)
		}
	}()
	for len(s.dueHeap) > 0 {
		top := s.dueHeap[0]
		if top.due > now {
			return
		}
		if due, ok := s.pending[top.row]; !ok || due != top.due {
			heap.Pop(&s.dueHeap) // stale
			continue
		}
		if s.running[top.row] {
			busy = append(busy, heap.Pop(&s.dueHeap).(slaDue))
			continue
		}
		select {
		case queue <- top.row:
			heap.Pop(&s.dueHeap)
			s.running[top.row] = true
			delete(s.pending, top.row)
		default:
			return
		}
	}
}
