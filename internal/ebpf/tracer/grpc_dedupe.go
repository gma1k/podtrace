package tracer

import (
	"sync"
	"time"

	"github.com/gma1k/podtrace/internal/ebpf/h2decode"
	"github.com/gma1k/podtrace/internal/events"
)

// A gRPC-Go call is seen twice: by the grpc-go uprobes (bpf/grpcgo.c), which
// read the headers grpc-go hands its transport, and by the HTTP/2 decoder,
// which reads the same headers off the wire. Counting both counts every call
// twice, so each call keeps one source.
const (
	grpcCoverageTTL      = time.Minute
	maxGRPCCoverageProcs = 4096

	grpcHoldWindow     = 500 * time.Millisecond
	grpcCallTTL        = 30 * time.Second
	grpcConnTTL        = 2 * time.Minute
	grpcPruneInterval  = 5 * time.Second
	maxGRPCHeldEvents  = 4096
	maxGRPCCalls       = 1 << 16
	maxGRPCConns       = 1 << 14
	maxGRPCProbePIDs   = 4096
	grpcSweepInterval  = 100 * time.Millisecond
	grpcProbeActiveTTL = time.Minute
)

// grpcGoProbeTransport is the transport bpf/grpcgo.c stamps on its events. On
// the main ring buffer no other probe emits an HTTP event with an HTTP/2
// transport: HTTP/2 events are built in userspace by the decoder.
const grpcGoProbeTransport = 3

type grpcOwner uint8

const (
	grpcOwnerNone grpcOwner = iota
	grpcOwnerDecoder
	grpcOwnerProbe
)

type grpcConnKey struct {
	pid  uint32
	conn uint64
}

type grpcCallKey struct {
	grpcConnKey
	stream uint32
}

type grpcConnState struct {
	named     time.Time
	anonymous time.Time
	probe     time.Time
	blind     bool
	probeless bool
	seen      time.Time
}

type grpcCallState struct {
	owner     grpcOwner
	held      []*events.Event
	heldProbe bool
	deadline  time.Time
	seen      time.Time
}

type grpcHeldRef struct {
	key      grpcCallKey
	deadline time.Time
}

type grpcDecodeCoverage struct {
	mu        sync.Mutex
	seen      map[uint32]time.Time
	probePIDs map[uint32]time.Time
	conns     map[grpcConnKey]*grpcConnState
	calls     map[grpcCallKey]*grpcCallState
	queue     []grpcHeldRef
	heldCount int
	lastPrune time.Time
	dropped   []*events.Event
}

func newGRPCDecodeCoverage() *grpcDecodeCoverage {
	return &grpcDecodeCoverage{
		seen:      map[uint32]time.Time{},
		probePIDs: map[uint32]time.Time{},
		conns:     map[grpcConnKey]*grpcConnState{},
		calls:     map[grpcCallKey]*grpcCallState{},
	}
}

// noteDecoded records that the decoder produced a gRPC call for a process.
func (c *grpcDecodeCoverage) noteDecoded(ev *events.Event, now time.Time) {
	if c == nil || !h2decode.IsGRPCResponse(ev) {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noteDecodedLocked(ev, now)
}

func (c *grpcDecodeCoverage) noteDecodedLocked(ev *events.Event, now time.Time) {
	if !h2decode.IsGRPCResponse(ev) {
		return
	}
	if _, ok := c.seen[ev.PID]; !ok && len(c.seen) >= maxGRPCCoverageProcs {
		for pid, at := range c.seen {
			if now.Sub(at) > grpcCoverageTTL {
				delete(c.seen, pid)
			}
		}
		if len(c.seen) >= maxGRPCCoverageProcs {
			return
		}
	}
	c.seen[ev.PID] = now
}

// suppresses reports whether an event is a grpc-go uprobe event for a
// process whose calls the decoder has seen within grpcCoverageTTL.
func (c *grpcDecodeCoverage) suppresses(ev *events.Event, now time.Time) bool {
	if c == nil || !isGRPCProbeEvent(ev) {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.suppressesLocked(ev, now)
}

func (c *grpcDecodeCoverage) suppressesLocked(ev *events.Event, now time.Time) bool {
	at, ok := c.seen[ev.PID]
	return ok && now.Sub(at) <= grpcCoverageTTL
}

// isGRPCProbeEvent reports whether an event from the main ring buffer is a
// grpc-go uprobe request or response.
func isGRPCProbeEvent(ev *events.Event) bool {
	if ev == nil || ev.HTTPTransport() != grpcGoProbeTransport {
		return false
	}
	return ev.Type == events.EventHTTPReq || ev.Type == events.EventHTTPResp
}

func isHTTPEvent(ev *events.Event) bool {
	return ev != nil && (ev.Type == events.EventHTTPReq || ev.Type == events.EventHTTPResp)
}

// probe admits a grpc-go uprobe event and returns the events to dispatch
// now: the event itself when it owns its call, and any it released.
func (c *grpcDecodeCoverage) probe(ev *events.Event, now time.Time) []*events.Event {
	if c == nil || !isGRPCProbeEvent(ev) {
		return []*events.Event{ev}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noteProbePIDLocked(ev.PID, now)
	if ev.L7Conn == 0 {
		return c.probeWithoutConnLocked(ev, now)
	}
	conn := c.connLocked(grpcConnKey{pid: ev.PID, conn: ev.L7Conn}, now)
	call := c.callLocked(grpcCallKey{grpcConnKey{pid: ev.PID, conn: ev.L7Conn}, ev.L7Stream}, now)
	if conn == nil || call == nil {
		return []*events.Event{ev}
	}
	conn.probe = now
	switch call.owner {
	case grpcOwnerDecoder:
		c.dropLocked(ev)
		return nil
	case grpcOwnerProbe:
		return []*events.Event{ev}
	}
	if len(call.held) > 0 && !call.heldProbe {
		c.discardHeldLocked(call)
		call.owner = grpcOwnerProbe
		return []*events.Event{ev}
	}
	if conn.blind || recent(conn.anonymous, now, grpcConnTTL) {
		call.owner = grpcOwnerProbe
		return []*events.Event{ev}
	}
	if c.holdLocked(grpcCallKey{grpcConnKey{pid: ev.PID, conn: ev.L7Conn}, ev.L7Stream}, call, ev, true, now) {
		return nil
	}
	call.owner = grpcOwnerProbe
	return []*events.Event{ev}
}

// probeWithoutConnLocked admits a grpc-go uprobe event whose wire connection
// is not known, as on the first call of a process. The decoder's copy of that
// call arrives moments later, so the event waits for it unless the decoder
// already proved blind to the process.
func (c *grpcDecodeCoverage) probeWithoutConnLocked(ev *events.Event, now time.Time) []*events.Event {
	if c.suppressesLocked(ev, now) {
		c.dropLocked(ev)
		return nil
	}
	key := grpcCallKey{grpcConnKey: grpcConnKey{pid: ev.PID}, stream: ev.L7Stream}
	conn := c.connLocked(key.grpcConnKey, now)
	if conn == nil || conn.blind {
		return []*events.Event{ev}
	}
	call := c.callLocked(key, now)
	if call == nil || !c.holdLocked(key, call, ev, true, now) {
		return []*events.Event{ev}
	}
	return nil
}

// decoded admits an event the HTTP/2 decoder built and returns the events to
// dispatch now.
func (c *grpcDecodeCoverage) decoded(ev *events.Event, now time.Time) []*events.Event {
	if c == nil || !isHTTPEvent(ev) {
		return []*events.Event{ev}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.noteDecodedLocked(ev, now)
	if ev.L7Conn == 0 {
		return []*events.Event{ev}
	}
	anonymous := h2decode.IsAnonymous(ev)
	connKey := grpcConnKey{pid: ev.PID, conn: ev.L7Conn}
	if c.conns[connKey] == nil && !c.probeActiveLocked(ev.PID, now) {
		return []*events.Event{ev}
	}
	conn := c.connLocked(connKey, now)
	key := grpcCallKey{connKey, ev.L7Stream}
	call := c.callLocked(key, now)
	if conn == nil || call == nil {
		return []*events.Event{ev}
	}
	conn.blind = false
	if recent(conn.probe, now, grpcConnTTL) {
		ev.GRPC = true
	}
	if anonymous {
		conn.anonymous = now
	} else {
		conn.named = now
		conn.probeless = false
	}
	switch call.owner {
	case grpcOwnerProbe:
		c.dropLocked(ev)
		return nil
	case grpcOwnerDecoder:
		return []*events.Event{ev}
	}
	if !anonymous {
		if call.heldProbe {
			c.discardHeldLocked(call)
		}
		call.owner = grpcOwnerDecoder
		return []*events.Event{ev}
	}
	if len(call.held) > 0 && call.heldProbe {
		released := c.releaseHeldLocked(call)
		call.owner = grpcOwnerProbe
		c.dropLocked(ev)
		return released
	}
	if !conn.probeless && c.holdLocked(key, call, ev, false, now) {
		return nil
	}
	call.owner = grpcOwnerDecoder
	return []*events.Event{ev}
}

// expire releases every held event whose window has passed and returns
// them for dispatch.
func (c *grpcDecodeCoverage) expire(now time.Time) []*events.Event {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	var out []*events.Event
	for len(c.queue) > 0 && !c.queue[0].deadline.After(now) {
		ref := c.queue[0]
		c.queue = c.queue[1:]
		call := c.calls[ref.key]
		if call == nil || len(call.held) == 0 || !call.deadline.Equal(ref.deadline) {
			continue
		}
		conn := c.conns[ref.key.grpcConnKey]
		if ref.key.conn == 0 {
			if c.suppressesLocked(call.held[0], now) {
				c.discardHeldLocked(call)
				continue
			}
			if conn != nil {
				conn.blind = true
			}
		} else if call.heldProbe {
			call.owner = grpcOwnerProbe
			if conn != nil && !recent(conn.named, now, grpcConnTTL) && !recent(conn.anonymous, now, grpcConnTTL) {
				conn.blind = true
			}
		} else {
			call.owner = grpcOwnerDecoder
			if conn != nil && !recent(conn.probe, now, grpcConnTTL) {
				conn.probeless = true
			}
		}
		out = append(out, c.releaseHeldLocked(call)...)
	}
	if len(c.queue) == 0 {
		c.queue = nil
	}
	if now.Sub(c.lastPrune) >= grpcPruneInterval {
		c.pruneLocked(now)
	}
	return out
}

// takeDropped hands back the events the join dropped, so the caller can
// return the main ring buffer's to their pool.
func (c *grpcDecodeCoverage) takeDropped() []*events.Event {
	if c == nil {
		return nil
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	out := c.dropped
	c.dropped = nil
	return out
}

func (c *grpcDecodeCoverage) dropLocked(ev *events.Event) {
	if isGRPCProbeEvent(ev) && len(c.dropped) < maxGRPCHeldEvents {
		c.dropped = append(c.dropped, ev)
	}
}

func (c *grpcDecodeCoverage) holdLocked(key grpcCallKey, call *grpcCallState, ev *events.Event,
	fromProbe bool, now time.Time) bool {
	if c.heldCount >= maxGRPCHeldEvents {
		return false
	}
	if len(call.held) == 0 {
		call.heldProbe = fromProbe
		call.deadline = now.Add(grpcHoldWindow)
		c.queue = append(c.queue, grpcHeldRef{key: key, deadline: call.deadline})
	}
	call.held = append(call.held, ev)
	c.heldCount++
	return true
}

func (c *grpcDecodeCoverage) releaseHeldLocked(call *grpcCallState) []*events.Event {
	out := call.held
	c.heldCount -= len(out)
	call.held = nil
	return out
}

func (c *grpcDecodeCoverage) discardHeldLocked(call *grpcCallState) {
	for _, ev := range c.releaseHeldLocked(call) {
		c.dropLocked(ev)
	}
}

func (c *grpcDecodeCoverage) noteProbePIDLocked(pid uint32, now time.Time) {
	if _, ok := c.probePIDs[pid]; !ok && len(c.probePIDs) >= maxGRPCProbePIDs {
		for p, at := range c.probePIDs {
			if !recent(at, now, grpcProbeActiveTTL) {
				delete(c.probePIDs, p)
			}
		}
		if len(c.probePIDs) >= maxGRPCProbePIDs {
			return
		}
	}
	c.probePIDs[pid] = now
}

func (c *grpcDecodeCoverage) probeActiveLocked(pid uint32, now time.Time) bool {
	at, ok := c.probePIDs[pid]
	return ok && recent(at, now, grpcProbeActiveTTL)
}

func (c *grpcDecodeCoverage) connLocked(key grpcConnKey, now time.Time) *grpcConnState {
	if conn := c.conns[key]; conn != nil {
		conn.seen = now
		return conn
	}
	if len(c.conns) >= maxGRPCConns {
		c.pruneLocked(now)
		if len(c.conns) >= maxGRPCConns {
			return nil
		}
	}
	conn := &grpcConnState{seen: now}
	c.conns[key] = conn
	return conn
}

func (c *grpcDecodeCoverage) callLocked(key grpcCallKey, now time.Time) *grpcCallState {
	if call := c.calls[key]; call != nil {
		call.seen = now
		return call
	}
	if len(c.calls) >= maxGRPCCalls {
		c.pruneLocked(now)
		if len(c.calls) >= maxGRPCCalls {
			return nil
		}
	}
	call := &grpcCallState{seen: now}
	c.calls[key] = call
	return call
}

// pruneLocked forgets calls and connections idle past their TTL. A call
// still holding events is kept: expire releases it first.
func (c *grpcDecodeCoverage) pruneLocked(now time.Time) {
	c.lastPrune = now
	for key, call := range c.calls {
		if len(call.held) == 0 && !recent(call.seen, now, grpcCallTTL) {
			delete(c.calls, key)
		}
	}
	for key, conn := range c.conns {
		if !recent(conn.seen, now, grpcConnTTL) {
			delete(c.conns, key)
		}
	}
}

func recent(at, now time.Time, ttl time.Duration) bool {
	return !at.IsZero() && now.Sub(at) <= ttl
}
