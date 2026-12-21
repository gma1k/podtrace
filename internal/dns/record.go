package dns

import (
	"bytes"
	"encoding/binary"
	"strings"
)

const (
	recordQueryNameOffset = 64
	recordQueryNameSize   = 128
	recordHeaderSize      = recordQueryNameOffset + recordQueryNameSize
)

// boundQueryNameMaxLen is the longest name the kernel records for a query.
const boundQueryNameMaxLen = recordQueryNameSize - 2

// Record is a decoded DNS payload ringbuf entry: the BPF-supplied metadata plus
// the fully parsed DNS message.
type Record struct {
	CgroupID  uint64
	Timestamp uint64
	LatencyNS uint64
	PID       uint32
	ServerIP  uint32
	ServerIP6 [16]byte
	TxID      uint16
	QType     uint16
	Transport uint8
	IsV6      bool
	RCode     uint8

	AggRecorded bool
	QueryName   string
	Msg         Message
}

// ParseRecord splits the fixed metadata header from the trailing raw DNS
// message and decodes the message with Parse.
func ParseRecord(data []byte) (Record, bool) {
	if len(data) < recordHeaderSize {
		return Record{}, false
	}
	payloadLen := int(binary.LittleEndian.Uint16(data[52:54]))
	end := recordHeaderSize + payloadLen
	if payloadLen < 0 || end > len(data) {
		return Record{}, false
	}

	var r Record
	r.CgroupID = binary.LittleEndian.Uint64(data[0:8])
	r.Timestamp = binary.LittleEndian.Uint64(data[8:16])
	r.LatencyNS = binary.LittleEndian.Uint64(data[16:24])
	r.PID = binary.LittleEndian.Uint32(data[24:28])
	r.ServerIP = binary.LittleEndian.Uint32(data[28:32])
	copy(r.ServerIP6[:], data[32:48])
	r.TxID = binary.LittleEndian.Uint16(data[48:50])
	r.QType = binary.LittleEndian.Uint16(data[50:52])
	r.Transport = data[54]
	r.IsV6 = data[55] != 0
	r.RCode = data[56]
	r.AggRecorded = data[57] != 0
	qname := data[recordQueryNameOffset:recordHeaderSize]
	if end := bytes.IndexByte(qname, 0); end >= 0 {
		qname = qname[:end]
	}
	r.QueryName = string(qname)
	r.Msg = Parse(data[recordHeaderSize:end])
	return r, true
}

// Name returns the name that was looked up: the response's spelling of it
// when the response's question is the query's, otherwise the query's name.
func (r Record) Name() string {
	if r.answersQuery() {
		return r.Msg.QName
	}
	return r.QueryName
}

// answersQuery reports whether the response's question is the name the
// query asked.
func (r Record) answersQuery() bool {
	if strings.EqualFold(r.Msg.QName, r.QueryName) {
		return true
	}
	return len(r.QueryName) >= boundQueryNameMaxLen && len(r.Msg.QName) > len(r.QueryName) &&
		strings.EqualFold(r.Msg.QName[:len(r.QueryName)], r.QueryName)
}

// Answers returns the answers that belong to the query: those owned by the
// asked name or by a name its CNAME chain leads to.
func (r Record) Answers() []Answer {
	if !r.answersQuery() {
		return nil
	}
	answers := r.Msg.Answers
	owners := make([]string, len(answers))
	aliases := make(map[string][]int)
	for i, a := range answers {
		owners[i] = foldName(a.Name)
		if a.Type == TypeCNAME && a.CNAME != "" {
			aliases[owners[i]] = append(aliases[owners[i]], i)
		}
	}
	asked := foldName(r.Msg.QName)
	reached := map[string]struct{}{asked: {}}
	queue := []string{asked}
	for len(queue) > 0 {
		owner := queue[0]
		queue = queue[1:]
		for _, i := range aliases[owner] {
			target := foldName(answers[i].CNAME)
			if _, ok := reached[target]; !ok {
				reached[target] = struct{}{}
				queue = append(queue, target)
			}
		}
	}
	var out []Answer
	for i, a := range answers {
		if _, ok := reached[owners[i]]; ok {
			out = append(out, a)
		}
	}
	return out
}

// foldName lower-cases the ASCII letters of a DNS name, the only letters
// DNS compares without case (RFC 4343 §3).
func foldName(name string) string {
	i := 0
	for i < len(name) && (name[i] < 'A' || name[i] > 'Z') {
		i++
	}
	if i == len(name) {
		return name
	}
	b := []byte(name)
	for ; i < len(b); i++ {
		if 'A' <= b[i] && b[i] <= 'Z' {
			b[i] += 'a' - 'A'
		}
	}
	return string(b)
}

// ResolvedIPs returns the unique A/AAAA addresses among the query's
// answers, in first-seen order. CNAME-only answers contribute no IPs.
func (r Record) ResolvedIPs() []string {
	return ResolvedIPs(r.Answers())
}

// ResolvedIPs returns the unique A/AAAA addresses among answers, in
// first-seen order.
func ResolvedIPs(answers []Answer) []string {
	seen := make(map[string]struct{}, len(answers))
	var ips []string
	for _, a := range answers {
		if a.IP == "" {
			continue
		}
		if _, dup := seen[a.IP]; dup {
			continue
		}
		seen[a.IP] = struct{}{}
		ips = append(ips, a.IP)
	}
	return ips
}
