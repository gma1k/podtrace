package h3decode

import (
	"strings"
	"testing"
)

func TestRecordStringsLoseTheirControlCharacters(t *testing.T) {
	tx, ok := ParseRecord(buildRecordTP(1, 200, true, "GET\r", "/a\ncookie: forged", "00-aa\n-bb-01"))
	if !ok {
		t.Fatal("ParseRecord returned false")
	}
	if tx.Method != "GET " || tx.Path != "/a cookie: forged" || tx.Traceparent != "" {
		t.Fatalf("txn = %+v", tx)
	}
	for _, ev := range tx.Events() {
		if strings.ContainsAny(ev.Target+ev.Details, "\r\n") {
			t.Fatalf("event target %q details %q carry a line break", ev.Target, ev.Details)
		}
	}
}

func TestACleanTraceparentIsKept(t *testing.T) {
	const tp = "00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01"
	tx, ok := ParseRecord(buildRecordTP(1, 200, true, "GET", "/", tp))
	if !ok || tx.Traceparent != tp {
		t.Fatalf("txn = %+v", tx)
	}
}

func TestCapturedHeaderValuesLoseTheirControlCharacters(t *testing.T) {
	rec := buildRecord(1, 200, false, "GET", "/")
	value := "id\ntraceparent: 00-x"
	rec[hdrLenOffset] = byte(len(value))
	copy(rec[hdrValOffset:], value)
	tx, ok := NewDecoder([]string{"x-request-id"}).ParseRecord(rec)
	if !ok || len(tx.Headers) != 1 || tx.Headers[0].Value != "id traceparent: 00-x" {
		t.Fatalf("txn = %+v", tx)
	}
}
