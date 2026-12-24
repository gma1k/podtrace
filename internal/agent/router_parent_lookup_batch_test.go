package agent

import (
	"context"
	"fmt"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestTheRouterLooksUpEachUnknownCgroupOncePerBatchNotOncePerRule(t *testing.T) {
	r := NewRouter(nil)
	lookups := map[uint64]int{}
	r.FollowRestartedContainers(func(id uint64) (uint64, bool) {
		lookups[id]++
		return inheritedParents(id)
	})
	owner := &recExp{}
	rules := []CRRule{mkRule("ns", "owner", []uint64{podCgroup}, nil, owner)}
	for i := 0; i < 300; i++ {
		rules = append(rules, mkRule("ns", fmt.Sprintf("idle-%d", i), []uint64{uint64(10_000 + i)}, nil, &recExp{}))
	}
	r.Publish(rules)

	var batch []*events.Event
	for i := 0; i < 50; i++ {
		batch = append(batch,
			&events.Event{CgroupID: restarted, Type: events.EventConnect},
			&events.Event{CgroupID: unrelatedCgroup, Type: events.EventConnect})
	}
	if err := r.Export(context.Background(), batch); err != nil {
		t.Fatal(err)
	}
	if lookups[restarted] != 1 || lookups[unrelatedCgroup] != 1 {
		t.Fatalf("lookups = %v, want each unknown cgroup looked up once for a batch of 100 events across 301 rules", lookups)
	}
	if got := owner.count(); got != 50 {
		t.Fatalf("the pod's CR got %d events of its restarted container, want 50", got)
	}

	if err := r.Export(context.Background(), batch[:1]); err != nil {
		t.Fatal(err)
	}
	if lookups[restarted] != 2 {
		t.Fatalf("a new batch reused the previous batch's answer (lookups %d), want a fresh lookup", lookups[restarted])
	}
}
