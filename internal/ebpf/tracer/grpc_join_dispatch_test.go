package tracer

import (
	"context"
	"encoding/binary"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/gma1k/podtrace/internal/ebpf/h2decode"
	"github.com/gma1k/podtrace/internal/events"
)

func joinCounters() *eventCounters {
	var collected, filtered, parsed atomic.Int64
	var filteringDisabled atomic.Bool
	filteringDisabled.Store(true)
	return &eventCounters{collected: &collected, filtered: &filtered, parsed: &parsed, filteringDisabled: &filteringDisabled}
}

func TestTheJoinRunsOnlyWhileTheDecoderDoes(t *testing.T) {
	tr := newDispatchTestTracer()
	if tr.joinsGRPC() {
		t.Error("the join ran without a decoder; a held probe event would never be released")
	}
	tr.h2Decoder = h2decode.New()
	if tr.joinsGRPC() {
		t.Error("the join ran without the decoder's ring buffer")
	}
	tr.h2Reader = &ringbuf.Reader{}
	if !tr.joinsGRPC() {
		t.Error("the join did not run with the decoder and its ring buffer")
	}
}

func TestDispatchJoinedSendsTheKeptEventsAndReturnsTheDroppedOnes(t *testing.T) {
	tr := newDispatchTestTracer()
	tr.grpcCoverage = activeJoin(time.Now())
	now := time.Now()
	tr.grpcCoverage.decoded(joinNamed(events.EventHTTPReq, 1), now)
	tr.grpcCoverage.probe(joinProbe(events.EventHTTPReq, 1), now)
	kept := joinNamed(events.EventHTTPResp, 1)
	ch := make(chan *events.Event, 4)
	tr.dispatchJoined(context.Background(), []*events.Event{kept}, ch, nil, joinCounters(), now)
	if got := drain(ch); len(got) != 1 || got[0] != kept {
		t.Errorf("dispatched %v, want the kept event", got)
	}
	if left := tr.grpcCoverage.takeDropped(); len(left) != 0 {
		t.Errorf("%d dropped events were not returned to their pool", len(left))
	}
}

func TestTheSweeperReleasesAHeldCallAndStopsWithItsContext(t *testing.T) {
	tr := newDispatchTestTracer()
	tr.grpcCoverage = newGRPCDecodeCoverage()
	probe := joinProbe(events.EventHTTPReq, 1)
	tr.grpcCoverage.probe(probe, time.Now())
	ctx, cancel := context.WithCancel(context.Background())
	ch := make(chan *events.Event, 4)
	done := make(chan struct{})
	go func() {
		defer close(done)
		tr.runGRPCJoinSweeper(ctx, ch, nil, joinCounters())
	}()
	select {
	case got := <-ch:
		if got != probe {
			t.Errorf("released %+v, want the held probe event", got)
		}
	case <-time.After(5 * grpcHoldWindow):
		t.Error("the sweeper never released a held probe event the decoder did not see")
	}
	cancel()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Error("the sweeper did not stop with its context")
	}
}

func TestTheSweeperSurvivesAPanicInARelease(t *testing.T) {
	tr := newDispatchTestTracer()
	tr.grpcCoverage = newGRPCDecodeCoverage()
	tr.grpcCoverage.probe(joinProbe(events.EventHTTPReq, 1), time.Now())
	ctx, cancel := context.WithTimeout(context.Background(), 3*grpcHoldWindow)
	defer cancel()
	tr.runGRPCJoinSweeper(ctx, nil, nil, nil)
}

func probeRecord(t *testing.T, stream uint32) []byte {
	t.Helper()
	raw := make([]byte, 448)
	binary.LittleEndian.PutUint32(raw[8:], joinPID)
	binary.LittleEndian.PutUint32(raw[12:], uint32(events.EventHTTPReq))
	binary.LittleEndian.PutUint32(raw[40:], grpcGoProbeTransport)
	binary.LittleEndian.PutUint64(raw[432:], joinConn)
	binary.LittleEndian.PutUint32(raw[440:], stream)
	return raw
}

func TestAMainRingRecordGoesThroughTheJoinOnlyWhileTheDecoderRuns(t *testing.T) {
	tr := newDispatchTestTracer()
	tr.grpcCoverage = newGRPCDecodeCoverage()
	ch := make(chan *events.Event, 4)
	now := time.Now()
	tr.handleEventRecord(context.Background(), []byte{1, 2, 3}, ch, nil, joinCounters(), now)
	if got := drain(ch); len(got) != 0 {
		t.Fatalf("a malformed record was dispatched: %v", got)
	}
	tr.handleEventRecord(context.Background(), probeRecord(t, 1), ch, nil, joinCounters(), now)
	if got := drain(ch); len(got) != 1 || got[0].L7Conn != joinConn || got[0].L7Stream != 1 || !got[0].GRPC {
		t.Fatalf("without a decoder the probe event was not dispatched as it is: %v", got)
	}
	tr.h2Decoder = h2decode.New()
	tr.h2Reader = &ringbuf.Reader{}
	tr.handleEventRecord(context.Background(), probeRecord(t, 3), ch, nil, joinCounters(), now)
	if got := drain(ch); len(got) != 0 {
		t.Fatalf("with the decoder running, an undecided probe event was not held for its copy: %v", got)
	}
	if tr.grpcCoverage.heldCount != 1 {
		t.Errorf("%d events held, want the probe event", tr.grpcCoverage.heldCount)
	}
}
