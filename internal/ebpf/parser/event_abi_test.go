package parser

import (
	"encoding/binary"
	"errors"
	"io"
	"testing"

	"github.com/gma1k/podtrace/internal/events"
)

func TestBPFStructSizeMatchesV10Decoding(t *testing.T) {
	const bpfEventSize = 448
	const methodOffset = 424
	const l7ConnOffset = 432
	const l7StreamOffset = 440

	data := make([]byte, bpfEventSize)
	binary.LittleEndian.PutUint64(data[0:], 12345)
	binary.LittleEndian.PutUint32(data[8:], 99)
	binary.LittleEndian.PutUint32(data[12:], uint32(events.EventHTTPResp))
	data[methodOffset] = 3
	binary.LittleEndian.PutUint64(data[l7ConnOffset:], 0xfeedface)
	binary.LittleEndian.PutUint32(data[l7StreamOffset:], 41)

	event := ParseEvent(data)
	if event == nil {
		t.Fatalf("ParseEvent returned nil for a %d-byte record; the compiled BPF struct is that "+
			"size, so every event from the kernel would be dropped", bpfEventSize)
	}
	if event.HTTPMethod != "POST" {
		t.Errorf("HTTPMethod = %q, want POST. The compiled bpf/podtrace.bpf.c reports "+
			"sizeof(struct event) == %d with http_method at offset %d; if the Go rawEventV10 "+
			"disagrees, records decode as V8 and the method is silently lost",
			event.HTTPMethod, bpfEventSize, methodOffset)
	}
	if event.L7Conn != 0xfeedface || event.L7Stream != 41 {
		t.Errorf("L7Conn = %#x, L7Stream = %d, want 0xfeedface and 41 from offsets %d and %d; "+
			"without them a grpc-go call cannot be joined with the HTTP/2 decoder's copy and counts twice",
			event.L7Conn, event.L7Stream, l7ConnOffset, l7StreamOffset)
	}
}

func TestARecordFromAnOlderObjectCarriesNoConnection(t *testing.T) {
	data := make([]byte, 432)
	binary.LittleEndian.PutUint32(data[12:], uint32(events.EventHTTPResp))
	data[424] = 3
	event := ParseEvent(data)
	if event == nil {
		t.Fatal("ParseEvent refused a 432-byte record from an object built before the connection fields")
	}
	if event.HTTPMethod != "POST" || event.L7Conn != 0 || event.L7Stream != 0 {
		t.Errorf("HTTPMethod = %q, L7Conn = %#x, L7Stream = %d; want POST and no connection",
			event.HTTPMethod, event.L7Conn, event.L7Stream)
	}
}

func TestV9DecodeFailureReturnsNilRatherThanAPartialEvent(t *testing.T) {
	original := binaryRead
	binaryRead = func(io.Reader, binary.ByteOrder, any) error {
		return errors.New("short read")
	}
	defer func() { binaryRead = original }()

	if got := ParseEvent(make([]byte, 432)); got != nil {
		t.Errorf("ParseEvent returned %+v on a decode failure, want nil. The event came from a "+
			"pool, so handing back a half-filled one would leak the previous event's fields into "+
			"a caller that believes it read the kernel", got)
	}
}

func TestADecodeFailureReturnsNilForEveryRecordLayout(t *testing.T) {
	original := binaryRead
	binaryRead = func(io.Reader, binary.ByteOrder, any) error {
		return errors.New("short read")
	}
	defer func() { binaryRead = original }()

	for size := 0; size <= 448; size++ {
		if got := ParseEvent(make([]byte, size)); got != nil {
			t.Fatalf("a %d-byte record returned %+v on a decode failure, want nil. Every "+
				"layout the parser still accepts decodes into a pooled event, so each one must "+
				"refuse rather than hand back the previous event's fields", size, got)
		}
	}
}
