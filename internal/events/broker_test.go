package events

import (
	"testing"

	"github.com/JJDonald/KoiGo/internal/store"
)

func TestBrokerNonBlockingAndBoundedOverflow(t *testing.T) {
	b := NewBroker(2)
	sub, unsub := b.Subscribe("t1")
	defer unsub()

	b.Publish(store.EventRecord{TaskID: "t1", Seq: 1})
	b.Publish(store.EventRecord{TaskID: "t1", Seq: 2})
	// 3rd event overflows bounded buffer(2) and must NOT block Publish.
	b.Publish(store.EventRecord{TaskID: "t1", Seq: 3})

	select {
	case <-sub.Overflow:
	default:
		t.Fatal("expected Overflow channel to close when bounded buffer exceeded")
	}

	// Further publishes must remain non-blocking.
	b.Publish(store.EventRecord{TaskID: "t1", Seq: 4})
}
