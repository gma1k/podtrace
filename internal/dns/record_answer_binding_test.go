package dns

import (
	"strings"
	"testing"
)

func a(name, ip string) Answer { return Answer{Type: TypeA, Name: name, IP: ip} }

func cname(name, target string) Answer { return Answer{Type: TypeCNAME, Name: name, CNAME: target} }

func ipsOf(r Record) string { return strings.Join(r.ResolvedIPs(), ",") }

func TestAResponseToAnotherQuestionAnswersNothing(t *testing.T) {
	r := Record{QueryName: "api.internal", Msg: Message{QName: "bank.example", Answers: []Answer{a("bank.example", "10.0.0.66")}}}
	if r.Name() != "api.internal" {
		t.Errorf("Name = %q, want the name the pod asked", r.Name())
	}
	if got := r.Answers(); got != nil {
		t.Errorf("Answers = %v, want none from a response to another question", got)
	}
}

func TestAnAnswerOwnedByAnotherNameIsIgnored(t *testing.T) {
	r := Record{QueryName: "api.internal", Msg: Message{QName: "api.internal", Answers: []Answer{
		a("api.internal", "10.0.0.1"),
		a("bank.example", "10.0.0.66"),
	}}}
	if got := ipsOf(r); got != "10.0.0.1" {
		t.Errorf("ResolvedIPs = %s, want only the asked name's address", got)
	}
}

func TestACNAMEChainIsFollowedInAnyOrder(t *testing.T) {
	r := Record{QueryName: "www.shop.test", Msg: Message{QName: "www.shop.test", Answers: []Answer{
		a("edge.cdn.test", "192.0.2.10"),
		cname("shop.cdn.test", "edge.cdn.test"),
		cname("www.shop.test", "shop.cdn.test"),
		{Type: TypeAAAA, Name: "EDGE.cdn.test", IP: "2001:0db8:0000:0000:0000:0000:0000:0010"},
		a("unrelated.test", "192.0.2.99"),
	}}}
	if got := ipsOf(r); got != "192.0.2.10,2001:0db8:0000:0000:0000:0000:0000:0010" {
		t.Errorf("ResolvedIPs = %s, want both addresses the chain leads to", got)
	}
	if got := len(r.Answers()); got != 4 {
		t.Errorf("%d answers kept, want the chain's 4", got)
	}
}

func TestACNAMELoopEnds(t *testing.T) {
	r := Record{QueryName: "a.test", Msg: Message{QName: "a.test", Answers: []Answer{
		cname("a.test", "b.test"), cname("b.test", "a.test"), {Type: TypeCNAME, Name: "b.test"},
	}}}
	if got := len(r.Answers()); got != 3 {
		t.Errorf("%d answers, want 3", got)
	}
}

func TestTheNameMatchesWhateverItsCase(t *testing.T) {
	r := Record{QueryName: "ApI.InTeRnAl", Msg: Message{QName: "api.INTERNAL", Answers: []Answer{a("API.internal", "10.0.0.1")}}}
	if r.Name() != "api.INTERNAL" || ipsOf(r) != "10.0.0.1" {
		t.Errorf("Name = %q, ips %s", r.Name(), ipsOf(r))
	}
}

func TestANameTheKernelCutShortStillMatches(t *testing.T) {
	full := strings.Repeat("x", 60) + "." + strings.Repeat("y", 60) + "." + strings.Repeat("z", 40) + ".test"
	bound := full[:boundQueryNameMaxLen]
	r := Record{QueryName: bound, Msg: Message{QName: full, Answers: []Answer{a(full, "10.1.1.1")}}}
	if r.Name() != full || ipsOf(r) != "10.1.1.1" {
		t.Errorf("Name = %q, ips %s; want the full name the response spells", r.Name(), ipsOf(r))
	}

	other := Record{QueryName: bound, Msg: Message{QName: "q" + full[1:], Answers: []Answer{a("q"+full[1:], "10.1.1.1")}}}
	if other.Name() != bound || other.Answers() != nil {
		t.Error("a long name differing within the bound prefix matched")
	}
}

func TestAShortNameIsNotMatchedByPrefix(t *testing.T) {
	r := Record{QueryName: "api", Msg: Message{QName: "api.evil.test", Answers: []Answer{a("api.evil.test", "10.0.0.66")}}}
	if r.Name() != "api" || r.Answers() != nil {
		t.Errorf("Name = %q, answers %v; only a name the kernel cut may match by prefix", r.Name(), r.Answers())
	}
}

func TestARecordWithNoBoundNameKeepsTheEmptyQuestion(t *testing.T) {
	r := Record{Msg: Message{Answers: []Answer{a("", "10.0.0.1")}}}
	if r.Name() != "" || ipsOf(r) != "10.0.0.1" {
		t.Errorf("Name = %q, ips %s", r.Name(), ipsOf(r))
	}
	if (Record{QueryName: "a.test"}).Answers() != nil {
		t.Error("a response without a question answered a named query")
	}
}

func TestAFullWidthBoundNameIsParsed(t *testing.T) {
	data := make([]byte, recordHeaderSize)
	copy(data[recordQueryNameOffset:], strings.Repeat("n", recordQueryNameSize))
	r, ok := ParseRecord(data)
	if !ok || len(r.QueryName) != recordQueryNameSize {
		t.Errorf("QueryName is %d bytes, %v", len(r.QueryName), ok)
	}
}
