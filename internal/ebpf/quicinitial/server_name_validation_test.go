package quicinitial

import (
	"encoding/binary"
	"strings"
	"testing"
)

func sniExtension(name string) []byte {
	entry := append([]byte{0x00, 0, 0}, name...)
	binary.BigEndian.PutUint16(entry[1:], uint16(len(name)))
	body := make([]byte, 2, 2+len(entry))
	binary.BigEndian.PutUint16(body, uint16(len(entry)))
	return append(body, entry...)
}

func alpnExtension(names ...string) []byte {
	var list []byte
	for _, n := range names {
		list = append(list, byte(len(n)))
		list = append(list, n...)
	}
	body := make([]byte, 2, 2+len(list))
	binary.BigEndian.PutUint16(body, uint16(len(list)))
	return append(body, list...)
}

func TestAHostNameIsKept(t *testing.T) {
	for _, name := range []string{"example.com", "API-1.internal_svc.example", strings.Repeat("a", maxHostNameLen)} {
		if got, ok := parseSNIExtension(sniExtension(name)); !ok || got != name {
			t.Errorf("parseSNIExtension(%q) = %q, %v", name, got, ok)
		}
	}
}

func TestAServerNameThatIsNotAHostNameCountsAsNone(t *testing.T) {
	for _, name := range []string{
		"evil.example\ntraceparent: 00-x",
		"a.example alpn: h3",
		"bad\x1b[31m.example",
		"caf\xc3\xa9.example",
		strings.Repeat("a", maxHostNameLen+1),
	} {
		if got, ok := parseSNIExtension(sniExtension(name)); ok || got != "" {
			t.Errorf("parseSNIExtension(%q) = %q, %v; want none", name, got, ok)
		}
	}
}

func TestALPNNamesThatCannotBeListedAreSkipped(t *testing.T) {
	got := parseALPNExtension(alpnExtension("h3", "h3,x", "a b", "line\nbreak", "\x7f", "h3-29"))
	if strings.Join(got, ",") != "h3,h3-29" {
		t.Fatalf("got %q, want only the listable names", got)
	}
}

func TestTheALPNListIsBounded(t *testing.T) {
	names := make([]string, 3*maxALPNProtocols)
	for i := range names {
		names[i] = "p" + strings.Repeat("x", i%5)
	}
	if got := parseALPNExtension(alpnExtension(names...)); len(got) != maxALPNProtocols {
		t.Fatalf("got %d names, want %d", len(got), maxALPNProtocols)
	}
}
