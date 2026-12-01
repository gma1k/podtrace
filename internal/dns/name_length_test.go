package dns

import (
	"encoding/binary"
	"strings"
	"testing"
)

func labels(sizes ...int) string {
	parts := make([]string, len(sizes))
	for i, n := range sizes {
		parts[i] = strings.Repeat(string(rune('a'+i)), n)
	}
	return strings.Join(parts, ".")
}

func TestParse_NameOfTheMaximumLengthIsKept(t *testing.T) {
	name := labels(63, 63, 63, 61)
	m := Parse(msg(1, 0x0100, name, TypeA, 0, nil))
	if m.Truncated || m.QName != name {
		t.Fatalf("a %d-octet name must parse, got truncated=%v", len(encodeName(name)), m.Truncated)
	}
}

func TestParse_NameLongerThan255OctetsIsRejected(t *testing.T) {
	m := Parse(msg(1, 0x0100, labels(63, 63, 63, 62), TypeA, 0, nil))
	if !m.Truncated || m.QName != "" {
		t.Fatalf("a 256-octet name must be rejected, got %d bytes", len(m.QName))
	}
}

func TestParse_CompressionLoopCannotBuildALongName(t *testing.T) {
	b := make([]byte, 12)
	binary.BigEndian.PutUint16(b[4:6], 1)
	b = append(b, 63)
	b = append(b, strings.Repeat("a", 63)...)
	b = append(b, 0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01)
	m := Parse(b)
	if !m.Truncated || m.QName != "" {
		t.Fatalf("a pointer loop over a label must be rejected, got %d bytes", len(m.QName))
	}
}

func TestParse_CompressionLoopInACNAMEIsDropped(t *testing.T) {
	answer := []byte{0xc0, 0x0c, 0x00, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x2c, 0x00, 0x42, 63}
	answer = append(answer, strings.Repeat("c", 63)...)
	answer = append(answer, 0xc0, 0x0c+byte(len(encodeName("x.example"))+4+12))
	m := Parse(msg(1, 0x8180, "x.example", TypeCNAME, 1, answer))
	if len(m.Answers) != 1 || m.Answers[0].CNAME != "" {
		t.Fatalf("answers = %+v, want the looping CNAME left out", m.Answers)
	}
}
