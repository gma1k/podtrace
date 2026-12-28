package netguard

import (
	"strings"
	"testing"
)

type countingBody struct {
	remaining int
	read      int
	closed    bool
}

func (b *countingBody) Read(p []byte) (int, error) {
	n := min(len(p), b.remaining)
	b.remaining -= n
	b.read += n
	return n, nil
}

func (b *countingBody) Close() error {
	b.closed = true
	return nil
}

type stringBody struct {
	*strings.Reader
	closed bool
}

func (b *stringBody) Close() error {
	b.closed = true
	return nil
}

func TestDrainAndCloseStopsReadingALongBody(t *testing.T) {
	body := &countingBody{remaining: 1 << 30}
	DrainAndClose(body)
	if body.read > maxDrainBytes || !body.closed {
		t.Fatalf("read %d bytes, closed = %v", body.read, body.closed)
	}
}

func TestDrainAndCloseReadsAShortBodyToItsEnd(t *testing.T) {
	body := &stringBody{Reader: strings.NewReader(`{"ok":true}`)}
	DrainAndClose(body)
	if body.Len() != 0 || !body.closed {
		t.Fatalf("%d bytes left, closed = %v", body.Len(), body.closed)
	}
}
