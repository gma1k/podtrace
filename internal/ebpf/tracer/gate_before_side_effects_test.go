package tracer

import (
	"context"
	"encoding/binary"
	"net"
	"testing"
	"time"

	"github.com/cilium/ebpf/ringbuf"

	"github.com/gma1k/podtrace/internal/ebpf/h2decode"
	"github.com/gma1k/podtrace/internal/events"
)

func answeredPayloadRecord(cgroupID uint64, pid uint32, name string, ip net.IP) []byte {
	var msg []byte
	msg = binary.BigEndian.AppendUint16(msg, 0x1234)
	msg = binary.BigEndian.AppendUint16(msg, 0x8180)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 0)
	for _, label := range []string{name[:3], name[4:]} {
		msg = append(msg, byte(len(label)))
		msg = append(msg, label...)
	}
	msg = append(msg, 0)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = append(msg, 0xc0, 0x0c)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint16(msg, 1)
	msg = binary.BigEndian.AppendUint32(msg, 60)
	msg = binary.BigEndian.AppendUint16(msg, 4)
	msg = append(msg, ip.To4()...)

	const header, qnameAt = 192, 64
	raw := make([]byte, header+len(msg))
	binary.LittleEndian.PutUint64(raw[0:8], cgroupID)
	binary.LittleEndian.PutUint32(raw[24:28], pid)
	binary.LittleEndian.PutUint16(raw[50:52], 1)
	binary.LittleEndian.PutUint16(raw[52:54], uint16(len(msg)))
	copy(raw[qnameAt:], name)
	copy(raw[header:], msg)
	return raw
}

func TestHostnamesOfARefusedCgroupAreNotStored(t *testing.T) {
	tr := refusingTracer()
	m := newNameCacheMaps()
	tr.dnsNames = m.cache
	ec := gatedCounters()
	ch := make(chan *events.Event, 2)
	ip := net.IPv4(10, 1, 2, 3).To4()

	tr.handleDNSPayloadRecord(context.Background(), answeredPayloadRecord(222, deadPID, "api.example", ip), ch, nil, ec)
	if len(m.v4.rows)+len(m.slots.rows)+len(m.cursor.rows) != 0 {
		t.Fatal("a refused cgroup's answer was written into the kernel's hostname maps")
	}
	if receive(ch) != nil || ec.parsed.Load() != 1 || ec.filtered.Load() != 1 {
		t.Fatalf("parsed %d filtered %d; the refused record must be counted and dropped", ec.parsed.Load(), ec.filtered.Load())
	}

	tr.handleDNSPayloadRecord(context.Background(), answeredPayloadRecord(111, deadPID, "api.example", ip), ch, nil, ec)
	if name, ok := m.nameV4(t, 111, ip); !ok || name != "api.example" {
		t.Errorf("an admitted cgroup's hostname is %q (%v)", name, ok)
	}
	if ev := receive(ch); ev == nil || ev.Type != events.EventDNS {
		t.Errorf("the admitted record's event was not sent on: %+v", ev)
	}

	tr.handleDNSPayloadRecord(context.Background(), []byte{1, 2, 3}, ch, nil, ec)
	if ec.parsed.Load() != 2 {
		t.Error("a malformed record was counted")
	}
}

func TestADecodedCallOfARefusedCgroupNeverDecidesWhoOwnsIt(t *testing.T) {
	tr := refusingTracer()
	now := time.Now()
	tr.grpcCoverage = activeJoin(now)
	ec := gatedCounters()
	ch := make(chan *events.Event, 2)
	refused := joinNamed(events.EventHTTPResp, 1)
	refused.CgroupID = 222

	tr.dispatchDecoded(context.Background(), []*events.Event{refused}, ch, nil, ec)

	if receive(ch) != nil {
		t.Fatal("a refused decoded event was dispatched")
	}
	if len(tr.grpcCoverage.calls) != 0 || len(tr.grpcCoverage.conns) != 0 || len(tr.grpcCoverage.seen) != 0 {
		t.Errorf("the refused event left join state: calls %d conns %d seen %d",
			len(tr.grpcCoverage.calls), len(tr.grpcCoverage.conns), len(tr.grpcCoverage.seen))
	}
	if ec.parsed.Load() != 1 || ec.filtered.Load() != 1 {
		t.Errorf("parsed %d filtered %d, want 1 and 1", ec.parsed.Load(), ec.filtered.Load())
	}
}

func TestAProbeEventOfARefusedCgroupNeverReachesTheJoin(t *testing.T) {
	tr := refusingTracer()
	tr.grpcCoverage = newGRPCDecodeCoverage()
	tr.h2Decoder = h2decode.New()
	tr.h2Reader = &ringbuf.Reader{}
	ec := gatedCounters()
	ch := make(chan *events.Event, 2)

	raw := probeRecord(t, 1)
	binary.LittleEndian.PutUint64(raw[56:], 222)
	tr.handleEventRecord(context.Background(), raw, ch, nil, ec, time.Now())

	if len(tr.grpcCoverage.probePIDs) != 0 || tr.grpcCoverage.heldCount != 0 {
		t.Errorf("probe pids %d held %d; a refused probe event must leave no join state",
			len(tr.grpcCoverage.probePIDs), tr.grpcCoverage.heldCount)
	}
	if ec.parsed.Load() != 1 || ec.filtered.Load() != 1 || receive(ch) != nil {
		t.Errorf("parsed %d filtered %d, want the record counted and refused", ec.parsed.Load(), ec.filtered.Load())
	}
}

func TestAProbeEventTheJoinDropsIsStillCountedAsParsed(t *testing.T) {
	tr := newDispatchTestTracer()
	now := time.Now()
	tr.grpcCoverage = activeJoin(now)
	tr.h2Decoder = h2decode.New()
	tr.h2Reader = &ringbuf.Reader{}
	ec := joinCounters()
	ch := make(chan *events.Event, 4)

	tr.dispatchDecoded(context.Background(), []*events.Event{joinNamed(events.EventHTTPReq, 1)}, ch, nil, ec)
	tr.handleEventRecord(context.Background(), probeRecord(t, 1), ch, nil, ec, now)

	if got := drain(ch); len(got) != 1 {
		t.Fatalf("dispatched %d events, want the decoder's alone", len(got))
	}
	if ec.parsed.Load() != 2 {
		t.Errorf("parsed = %d, want both copies of the call counted", ec.parsed.Load())
	}
	if left := tr.grpcCoverage.takeDropped(); len(left) != 0 {
		t.Errorf("%d dropped events were not released", len(left))
	}
}

func TestAHeldEventIsCheckedAgainstTheTargetsWhenReleased(t *testing.T) {
	tr := refusingTracer()
	ec := gatedCounters()
	ch := make(chan *events.Event, 2)
	held := joinProbe(events.EventHTTPReq, 1)
	held.CgroupID = 222

	tr.dispatchJoined(context.Background(), []*events.Event{held}, ch, nil, ec, time.Now())

	if receive(ch) != nil {
		t.Fatal("an event held while its cgroup stopped being a target was dispatched")
	}
	if ec.filtered.Load() != 1 || ec.parsed.Load() != 0 {
		t.Errorf("filtered %d parsed %d; a released event is filtered but not parsed again", ec.filtered.Load(), ec.parsed.Load())
	}
}

func TestADNSTimeoutOfARefusedCgroupCostsNoProcfsRead(t *testing.T) {
	tr := refusingTracer()
	reads := 0
	orig := procCgroupID
	procCgroupID = func(uint32) (uint64, bool) {
		reads++
		return 0, false
	}
	t.Cleanup(func() { procCgroupID = orig })
	val := dnsQueryState{PID: deadPID}

	if ev := tr.buildDNSTimeoutEvent(dnsFlowKey{CgroupID: 222}, val, 2000, 1000); ev != nil {
		t.Fatal("a refused cgroup's timeout became an event")
	}
	if reads != 0 {
		t.Errorf("%d procfs reads for a timeout the gate refuses", reads)
	}

	tr.cgroupFilterBypassed.Store(true)
	if ev := tr.buildDNSTimeoutEvent(dnsFlowKey{CgroupID: 222}, val, 2000, 1000); ev == nil {
		t.Error("with the cgroup filter bypassed, the timeout was still refused")
	}
}

func TestTheDNSPayloadReaderStoresOnlyAdmittedHostnamesUntilClosed(t *testing.T) {
	tr := refusingTracer()
	m := newNameCacheMaps()
	tr.dnsNames = m.cache
	ip := net.IPv4(10, 1, 2, 4).To4()
	tr.dnsPayloadReader = &fakeRecordReader{records: [][]byte{
		answeredPayloadRecord(222, deadPID, "bad.example", ip),
		nil,
		answeredPayloadRecord(111, deadPID, "api.example", ip),
	}}
	ch := make(chan *events.Event, 4)
	tr.runDNSPayloadReader(context.Background(), ch, nil, gatedCounters())
	if _, ok := m.nameV4(t, 222, ip); ok {
		t.Error("the refused cgroup's hostname was stored")
	}
	if name, ok := m.nameV4(t, 111, ip); !ok || name != "api.example" {
		t.Errorf("the admitted hostname is %q (%v)", name, ok)
	}
	if got := drain(ch); len(got) != 1 {
		t.Errorf("dispatched %d events, want the admitted one", len(got))
	}
}
