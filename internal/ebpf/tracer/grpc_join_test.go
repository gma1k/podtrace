package tracer

import (
	"slices"
	"testing"
	"time"

	"github.com/gma1k/podtrace/internal/events"
)

const (
	joinPID  = 7
	joinConn = 0xabc
)

func joinProbe(typ events.EventType, stream uint32) *events.Event {
	return &events.Event{Type: typ, PID: joinPID, TCPState: grpcGoProbeTransport, L7Conn: joinConn, L7Stream: stream,
		Target: "POST /pkg.Svc/Do"}
}

func joinAnonymous(typ events.EventType, stream uint32) *events.Event {
	return &events.Event{Type: typ, PID: joinPID, TCPState: 2, L7Conn: joinConn, L7Stream: stream,
		Target: "POST <unknown-path>", CorrelationID: 1}
}

func joinNamed(typ events.EventType, stream uint32) *events.Event {
	return &events.Event{Type: typ, PID: joinPID, TCPState: 2, L7Conn: joinConn, L7Stream: stream,
		Target: "POST /pkg.Svc/Do", CorrelationID: 1, HTTPMethod: "POST"}
}

func activeJoin(now time.Time) *grpcDecodeCoverage {
	c := newGRPCDecodeCoverage()
	c.probePIDs[joinPID] = now
	return c
}

func same(got []*events.Event, want ...*events.Event) bool {
	return slices.Equal(got, want)
}

func TestAProbeEventWaitsForTheDecoderAndWinsOverItsAnonymousCopy(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	probe := joinProbe(events.EventHTTPReq, 1)
	if out := c.probe(probe, now); len(out) != 0 {
		t.Fatalf("an undecided probe event was dispatched at once: %v", out)
	}
	anonymous := joinAnonymous(events.EventHTTPReq, 1)
	if out := c.decoded(anonymous, now); !same(out, probe) {
		t.Fatalf("the decoder's anonymous copy released %v, want the held probe event", out)
	}
	if c.heldCount != 0 {
		t.Errorf("%d events still held", c.heldCount)
	}
	if out := c.decoded(joinAnonymous(events.EventHTTPResp, 1), now); len(out) != 0 {
		t.Errorf("the anonymous response of a call the probes own was dispatched: %v", out)
	}
	resp := joinProbe(events.EventHTTPResp, 1)
	if out := c.probe(resp, now); !same(out, resp) {
		t.Errorf("the probe response of a call the probes own was not dispatched: %v", out)
	}
	if dropped := c.takeDropped(); len(dropped) != 0 {
		t.Errorf("decoder events were handed back to the main ring's pool: %v", dropped)
	}
}

func TestAnAnonymousCallIsHeldForAnActiveProcessAndGivesWayToTheProbe(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	if out := c.decoded(joinAnonymous(events.EventHTTPReq, 3), now); len(out) != 0 {
		t.Fatalf("an anonymous request of a grpc-go process was dispatched before the probes could name it: %v", out)
	}
	probe := joinProbe(events.EventHTTPReq, 3)
	if out := c.probe(probe, now); !same(out, probe) {
		t.Fatalf("the probe event was not dispatched: %v", out)
	}
	if c.heldCount != 0 || len(c.calls[grpcCallKey{grpcConnKey{joinPID, joinConn}, 3}].held) != 0 {
		t.Error("the anonymous request is still held after the probes named the call")
	}
	if c.takeDropped() != nil {
		t.Error("a decoder event was handed back to the main ring's pool")
	}
}

func TestACallTheDecoderNamedDropsItsProbeCopy(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	named := joinNamed(events.EventHTTPReq, 5)
	if out := c.decoded(named, now); !same(out, named) {
		t.Fatalf("the decoder's named request was not dispatched: %v", out)
	}
	probe := joinProbe(events.EventHTTPReq, 5)
	if out := c.probe(probe, now); len(out) != 0 {
		t.Fatalf("the probe copy of a call the decoder named was dispatched: %v", out)
	}
	if dropped := c.takeDropped(); !same(dropped, probe) {
		t.Errorf("dropped %v, want the probe event back for its pool", dropped)
	}
	resp := joinNamed(events.EventHTTPResp, 5)
	if out := c.decoded(resp, now); !same(out, resp) {
		t.Errorf("the decoder's response of a call it owns was not dispatched: %v", out)
	}
}

func TestAHeldProbeEventIsDroppedWhenTheDecoderNamesTheCall(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	probe := joinProbe(events.EventHTTPReq, 7)
	c.probe(probe, now)
	named := joinNamed(events.EventHTTPReq, 7)
	if out := c.decoded(named, now); !same(out, named) {
		t.Fatalf("released %v, want only the named request", out)
	}
	if dropped := c.takeDropped(); !same(dropped, probe) {
		t.Errorf("dropped %v, want the held probe event", dropped)
	}
	if c.heldCount != 0 {
		t.Errorf("%d events still held", c.heldCount)
	}
}

func TestAProbeEventTheDecoderNeverSawIsReleasedAndItsConnectionStopsWaiting(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	probe := joinProbe(events.EventHTTPReq, 9)
	c.probe(probe, now)
	if out := c.expire(now.Add(grpcHoldWindow / 2)); len(out) != 0 {
		t.Fatalf("released %v before the window passed", out)
	}
	if out := c.expire(now.Add(grpcHoldWindow)); !same(out, probe) {
		t.Fatalf("released %v, want the held probe event", out)
	}
	later := joinProbe(events.EventHTTPReq, 11)
	if out := c.probe(later, now.Add(grpcHoldWindow)); !same(out, later) {
		t.Errorf("a connection the decoder does not see kept holding new calls: %v", out)
	}
	if out := c.decoded(joinAnonymous(events.EventHTTPReq, 11), now.Add(grpcHoldWindow)); len(out) != 0 {
		t.Errorf("a late anonymous copy of a call the probes own was dispatched: %v", out)
	}
}

func TestAnAnonymousCallNoProbeNamedIsReleasedAndItsConnectionStopsWaiting(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	anonymous := joinAnonymous(events.EventHTTPReq, 13)
	c.decoded(anonymous, now)
	later := now.Add(grpcHoldWindow)
	if out := c.expire(later); !same(out, anonymous) {
		t.Fatalf("released %v, want the held anonymous request", out)
	}
	next := joinAnonymous(events.EventHTTPReq, 15)
	if out := c.decoded(next, later); !same(out, next) {
		t.Errorf("a connection the probes do not see kept holding anonymous calls: %v", out)
	}
	if out := c.probe(joinProbe(events.EventHTTPReq, 15), later); len(out) != 0 {
		t.Errorf("the probe copy of a call the decoder already counted was dispatched: %v", out)
	}
}

func TestAProbeEventOnAConnectionTheDecoderCannotNamePassesAtOnce(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	c.decoded(joinAnonymous(events.EventHTTPReq, 1), now)
	c.probe(joinProbe(events.EventHTTPReq, 1), now)
	probe := joinProbe(events.EventHTTPReq, 3)
	if out := c.probe(probe, now); !same(out, probe) {
		t.Errorf("a probe event on a connection whose calls the decoder cannot name was held: %v", out)
	}
}

func TestAnAnonymousEventOfAProcessWithoutProbesPassesUntouched(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	for _, ev := range []*events.Event{joinAnonymous(events.EventHTTPReq, 1), joinNamed(events.EventHTTPReq, 3)} {
		if out := c.decoded(ev, now); !same(out, ev) {
			t.Errorf("%q was not dispatched at once: %v", ev.Target, out)
		}
	}
	if len(c.calls) != 0 || len(c.conns) != 0 {
		t.Errorf("a process with no grpc-go probes was tracked: %d calls, %d connections", len(c.calls), len(c.conns))
	}
}

func joinUnwired(typ events.EventType, stream uint32) *events.Event {
	return &events.Event{Type: typ, PID: joinPID, TCPState: grpcGoProbeTransport, L7Stream: stream}
}

func TestTheFirstCallOfAProcessIsNotCountedByBothSources(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	request, response := joinUnwired(events.EventHTTPReq, 1), joinUnwired(events.EventHTTPResp, 1)
	for _, ev := range []*events.Event{request, response} {
		if out := c.probe(ev, now); len(out) != 0 {
			t.Fatalf("dispatched %v before the decoder could report the call", out)
		}
	}
	decoded := &events.Event{Type: events.EventHTTPResp, PID: joinPID, TCPState: 2, Details: "200\ngrpc-status: 0"}
	if out := c.decoded(decoded, now); !same(out, decoded) {
		t.Fatalf("a decoded call without a connection was not dispatched: %v", out)
	}
	if out := c.expire(now.Add(grpcHoldWindow)); len(out) != 0 {
		t.Errorf("released %v although the decoder reported the call", out)
	}
	later := joinUnwired(events.EventHTTPReq, 3)
	if out := c.probe(later, now); len(out) != 0 {
		t.Errorf("a probe event of a process the decoder names was dispatched: %v", out)
	}
	if dropped := c.takeDropped(); !same(dropped, request, response, later) {
		t.Errorf("dropped %v, want every probe event handed back", dropped)
	}
	if c.heldCount != 0 {
		t.Errorf("%d events still held", c.heldCount)
	}
}

func TestAProcessTheDecoderNeverSeesKeepsItsProbeEvents(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	first := joinUnwired(events.EventHTTPReq, 1)
	if out := c.probe(first, now); len(out) != 0 {
		t.Fatalf("dispatched %v at once", out)
	}
	if out := c.expire(now.Add(grpcHoldWindow)); !same(out, first) {
		t.Fatalf("released %v, want the held event", out)
	}
	second := joinUnwired(events.EventHTTPReq, 3)
	if out := c.probe(second, now.Add(grpcHoldWindow)); !same(out, second) {
		t.Errorf("an event of a process the decoder is blind to waited again: %v", out)
	}
}

func TestAnUnwiredProbeEventPassesWhenTheJoinIsFull(t *testing.T) {
	now := time.Now()
	ev := joinUnwired(events.EventHTTPReq, 1)
	holding := newGRPCDecodeCoverage()
	holding.heldCount = maxGRPCHeldEvents
	if out := holding.probe(ev, now); !same(out, ev) {
		t.Errorf("with the hold budget spent the event was not dispatched: %v", out)
	}
	connections := newGRPCDecodeCoverage()
	for i := range maxGRPCConns {
		connections.conns[grpcConnKey{pid: joinPID + 1, conn: uint64(i)}] = &grpcConnState{seen: now}
	}
	if out := connections.probe(ev, now); !same(out, ev) {
		t.Errorf("with the connection table full the event was not dispatched: %v", out)
	}
}

func TestOnlyGRPCProbeAndHTTPEventsAreJoined(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	tcp := &events.Event{Type: events.EventTCPSend, PID: joinPID, TCPState: grpcGoProbeTransport, L7Conn: joinConn}
	if out := c.probe(tcp, now); !same(out, tcp) {
		t.Errorf("a TCP event was joined: %v", out)
	}
	h1 := &events.Event{Type: events.EventHTTPReq, PID: joinPID, TCPState: 0, L7Conn: joinConn}
	if out := c.probe(h1, now); !same(out, h1) {
		t.Errorf("an HTTP/1 event was joined: %v", out)
	}
	if out := c.decoded(tcp, now); !same(out, tcp) {
		t.Errorf("a decoded non-HTTP event was joined: %v", out)
	}
	var none *grpcDecodeCoverage
	probe := joinProbe(events.EventHTTPReq, 1)
	if out := none.probe(probe, now); !same(out, probe) {
		t.Error("a nil join held a probe event")
	}
	if out := none.decoded(probe, now); !same(out, probe) {
		t.Error("a nil join held a decoded event")
	}
	if none.expire(now) != nil || none.takeDropped() != nil {
		t.Error("a nil join released events")
	}
}

func TestTheJoinHoldsAtMostItsBudget(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	c.heldCount = maxGRPCHeldEvents
	probe := joinProbe(events.EventHTTPReq, 1)
	if out := c.probe(probe, now); !same(out, probe) {
		t.Errorf("a probe event was held past the budget: %v", out)
	}
	anonymous := joinAnonymous(events.EventHTTPReq, 3)
	if out := c.decoded(anonymous, now); !same(out, anonymous) {
		t.Errorf("an anonymous event was held past the budget: %v", out)
	}
}

func TestAFullJoinPassesEventsUntrackedAndReclaimsIdleState(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	for i := uint32(0); i < maxGRPCCalls; i++ {
		c.calls[grpcCallKey{grpcConnKey{joinPID, 1}, i}] = &grpcCallState{seen: now}
	}
	probe := joinProbe(events.EventHTTPReq, 1)
	if out := c.probe(probe, now); !same(out, probe) {
		t.Errorf("with every call slot fresh, a probe event was not passed untracked: %v", out)
	}
	later := now.Add(grpcCallTTL + time.Second)
	next := joinProbe(events.EventHTTPReq, 3)
	c.probe(next, later)
	if len(c.calls) > 2 {
		t.Errorf("%d calls tracked after their TTL; idle calls are never reclaimed", len(c.calls))
	}

	c = activeJoin(now)
	for i := uint64(0); i < maxGRPCConns; i++ {
		c.conns[grpcConnKey{joinPID, i + 1<<32}] = &grpcConnState{seen: now}
	}
	anonymous := joinAnonymous(events.EventHTTPReq, 1)
	if out := c.decoded(anonymous, now); !same(out, anonymous) {
		t.Errorf("with every connection slot fresh, an anonymous event was not passed untracked: %v", out)
	}
	afterTTL := now.Add(grpcConnTTL + time.Second)
	c.probePIDs[joinPID] = afterTTL
	c.decoded(joinAnonymous(events.EventHTTPReq, 3), afterTTL)
	if len(c.conns) > 1 {
		t.Errorf("%d connections tracked after their TTL; idle connections are never reclaimed", len(c.conns))
	}
}

func TestExpireForgetsIdleCallsButKeepsHeldOnes(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	idle := grpcCallKey{grpcConnKey{joinPID, joinConn}, 99}
	c.calls[idle] = &grpcCallState{seen: now, owner: grpcOwnerProbe}
	held := grpcCallKey{grpcConnKey{joinPID, joinConn}, 101}
	c.calls[held] = &grpcCallState{seen: now, held: []*events.Event{joinProbe(events.EventHTTPReq, 101)},
		deadline: now.Add(time.Hour)}
	c.queue = append(c.queue, grpcHeldRef{key: idle, deadline: now}, grpcHeldRef{key: held, deadline: now.Add(time.Hour)})
	c.expire(now.Add(grpcCallTTL + time.Second))
	if c.calls[idle] != nil {
		t.Error("an idle call was kept past its TTL")
	}
	if c.calls[held] == nil {
		t.Error("a call still holding events was forgotten before its events were released")
	}
	if len(c.queue) != 1 {
		t.Errorf("%d queue entries left, want the one still waiting", len(c.queue))
	}
}

func TestExpireSkipsAWindowThatWasAlreadySettled(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	c.probe(joinProbe(events.EventHTTPReq, 1), now)
	c.decoded(joinAnonymous(events.EventHTTPReq, 1), now)
	if out := c.expire(now.Add(time.Hour)); len(out) != 0 {
		t.Errorf("a settled call released %v", out)
	}
	if c.queue != nil {
		t.Error("the queue kept a settled entry")
	}
}

func TestOnlyProbeEventsAreHandedBackAndAtMostTheBudget(t *testing.T) {
	c := newGRPCDecodeCoverage()
	c.dropLocked(joinAnonymous(events.EventHTTPReq, 1))
	if len(c.dropped) != 0 {
		t.Error("a decoder event was handed back to the main ring's pool")
	}
	for i := 0; i <= maxGRPCHeldEvents; i++ {
		c.dropLocked(joinProbe(events.EventHTTPReq, 1))
	}
	if len(c.dropped) != maxGRPCHeldEvents {
		t.Errorf("%d dropped events kept, want at most %d", len(c.dropped), maxGRPCHeldEvents)
	}
}

func TestProbeProcessesAreBoundedAndReclaimed(t *testing.T) {
	now := time.Now()
	c := newGRPCDecodeCoverage()
	for pid := uint32(1); pid <= maxGRPCProbePIDs; pid++ {
		c.noteProbePIDLocked(pid, now)
	}
	c.noteProbePIDLocked(maxGRPCProbePIDs+1, now)
	if len(c.probePIDs) != maxGRPCProbePIDs || c.probeActiveLocked(maxGRPCProbePIDs+1, now) {
		t.Fatalf("%d processes tracked against a bound of %d", len(c.probePIDs), maxGRPCProbePIDs)
	}
	later := now.Add(grpcProbeActiveTTL + time.Second)
	c.noteProbePIDLocked(maxGRPCProbePIDs+1, later)
	if !c.probeActiveLocked(maxGRPCProbePIDs+1, later) {
		t.Error("a full set did not make room by dropping stale processes")
	}
}

func TestADecodedNamedCallClearsAConnectionMarkedBlind(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	key := grpcConnKey{joinPID, joinConn}
	c.conns[key] = &grpcConnState{blind: true, probeless: true, seen: now}
	c.decoded(joinNamed(events.EventHTTPReq, 1), now)
	if c.conns[key].blind || c.conns[key].probeless {
		t.Error("a connection the decoder names stayed marked as unseen")
	}
	probe := joinProbe(events.EventHTTPReq, 3)
	if out := c.probe(probe, now); len(out) != 0 {
		t.Errorf("a probe event on a connection the decoder names was not held for it: %v", out)
	}
}

func TestEventsOfACallWithAnOwnerFollowIt(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	c.decoded(joinNamed(events.EventHTTPReq, 1), now)
	again := joinAnonymous(events.EventHTTPResp, 1)
	if out := c.decoded(again, now); !same(out, again) {
		t.Errorf("a decoder event of a call the decoder owns was not dispatched: %v", out)
	}
	c.decoded(joinAnonymous(events.EventHTTPReq, 3), now)
	c.probe(joinProbe(events.EventHTTPReq, 3), now)
	if out := c.decoded(joinNamed(events.EventHTTPResp, 3), now); len(out) != 0 {
		t.Errorf("a named decoder event of a call the probes own was dispatched: %v", out)
	}
}

func TestADecodedEventOnAGRPCGoConnectionIsMarkedAsGRPC(t *testing.T) {
	now := time.Now()
	c := activeJoin(now)
	before := joinNamed(events.EventHTTPResp, 7)
	c.decoded(before, now)
	c.probe(joinProbe(events.EventHTTPReq, 9), now)
	after := joinNamed(events.EventHTTPResp, 9)
	c.decoded(after, now)
	if before.GRPC || !after.GRPC {
		t.Errorf("marked before the probes saw the connection = %v, after = %v; want false, true", before.GRPC, after.GRPC)
	}
}
