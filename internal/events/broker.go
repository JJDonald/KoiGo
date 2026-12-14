package events

import (
	"sync"

	"github.com/JJDonald/KoiGo/internal/store"
)

const DefaultSubscriberBuffer = 32

// Subscription represents one active SSE reader subscribed to post-commit notifications for a single task.
type Subscription struct {
	taskID   string
	Notify   chan int64
	Overflow chan struct{}

	mu         sync.Mutex
	overflowed bool
	closed     bool
}

func (s *Subscription) signal(seq int64) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || s.overflowed {
		return false
	}
	select {
	case s.Notify <- seq:
		return true
	default:
		s.overflowed = true
		close(s.Overflow)
		return false
	}
}

func (s *Subscription) closeLocked() {
	s.mu.Lock()
	s.closed = true
	s.mu.Unlock()
}

// Broker fans out strictly post-commit task event sequence notifications to active SSE subscribers.
// Publish is non-blocking: slow readers whose bounded buffer fills are signalled via Overflow and detached
// so they can never block task execution or database commits.
type Broker struct {
	mu      sync.RWMutex
	subs    map[string]map[*Subscription]struct{}
	bufSize int
}

// NewBroker creates a Broker with the given per-subscriber bounded channel capacity.
func NewBroker(bufferSize int) *Broker {
	if bufferSize <= 0 {
		bufferSize = DefaultSubscriberBuffer
	}
	return &Broker{
		subs:    make(map[string]map[*Subscription]struct{}),
		bufSize: bufferSize,
	}
}

// Subscribe registers a new bounded subscriber for taskID and returns it with an unsubscribe function.
// Callers MUST call Subscribe BEFORE reading SQLite snapshots/events to avoid missing in-flight commits.
func (b *Broker) Subscribe(taskID string) (*Subscription, func()) {
	sub := &Subscription{
		taskID:   taskID,
		Notify:   make(chan int64, b.bufSize),
		Overflow: make(chan struct{}),
	}
	b.mu.Lock()
	m := b.subs[taskID]
	if m == nil {
		m = make(map[*Subscription]struct{})
		b.subs[taskID] = m
	}
	m[sub] = struct{}{}
	b.mu.Unlock()

	var once sync.Once
	unsub := func() {
		once.Do(func() {
			sub.closeLocked()
			b.mu.Lock()
			if m := b.subs[taskID]; m != nil {
				delete(m, sub)
				if len(m) == 0 {
					delete(b.subs, taskID)
				}
			}
			b.mu.Unlock()
		})
	}
	return sub, unsub
}

// Publish notifies subscribers of committed EventRecords. Must ONLY be called after DB commit succeeds.
func (b *Broker) Publish(records ...store.EventRecord) {
	if b == nil || len(records) == 0 {
		return
	}
	for _, ev := range records {
		if !ev.Committed() {
			continue
		}
		b.mu.RLock()
		m := b.subs[ev.TaskID]
		if len(m) == 0 {
			b.mu.RUnlock()
			continue
		}
		snapshot := make([]*Subscription, 0, len(m))
		for sub := range m {
			snapshot = append(snapshot, sub)
		}
		b.mu.RUnlock()

		var dropped []*Subscription
		for _, sub := range snapshot {
			if !sub.signal(ev.Seq) {
				dropped = append(dropped, sub)
			}
		}
		if len(dropped) > 0 {
			b.mu.Lock()
			if cur := b.subs[ev.TaskID]; cur != nil {
				for _, sub := range dropped {
					delete(cur, sub)
				}
				if len(cur) == 0 {
					delete(b.subs, ev.TaskID)
				}
			}
			b.mu.Unlock()
		}
	}
}
