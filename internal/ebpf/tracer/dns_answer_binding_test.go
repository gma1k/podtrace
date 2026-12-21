package tracer

import (
	"net"
	"testing"

	"github.com/gma1k/podtrace/internal/dns"
)

func swappedQuestionRecord() dns.Record {
	return dns.Record{CgroupID: 42, QueryName: "api.internal", Msg: dns.Message{QName: "bank.example", Answers: []dns.Answer{
		{Type: dns.TypeA, Name: "bank.example", IP: "10.0.0.66"},
		{Type: dns.TypeCNAME, Name: "bank.example", CNAME: "evil.example"},
	}}}
}

func TestAResponseToAnotherQuestionIsReportedUnderTheAskedName(t *testing.T) {
	rec := swappedQuestionRecord()
	e := buildDNSEventFromRecord(rec, rec.Answers())
	if e.Target != "api.internal" {
		t.Errorf("Target = %q, want the name the pod asked", e.Target)
	}
	if e.Details != "" {
		t.Errorf("Details = %q, want no answers from a response to another question", e.Details)
	}
}

func TestAResponseToAnotherQuestionNamesNoAddress(t *testing.T) {
	m := newNameCacheMaps()
	tr := &Tracer{dnsNames: m.cache}
	rec := swappedQuestionRecord()
	tr.populateDNSResolved(rec, rec.Answers())
	if name, ok := m.nameV4(t, 42, net.ParseIP("10.0.0.66").To4()); ok {
		t.Errorf("10.0.0.66 was named %q from a response to another question", name)
	}
}

func TestAnAddressAtTheEndOfACNAMEChainIsNamedAfterTheAskedName(t *testing.T) {
	m := newNameCacheMaps()
	tr := &Tracer{dnsNames: m.cache}
	rec := dns.Record{CgroupID: 42, QueryName: "www.shop.test", Msg: dns.Message{QName: "WWW.shop.test", Answers: []dns.Answer{
		{Type: dns.TypeCNAME, Name: "www.shop.test", CNAME: "edge.cdn.test"},
		{Type: dns.TypeA, Name: "edge.cdn.test", IP: "192.0.2.10"},
	}}}
	tr.populateDNSResolved(rec, rec.Answers())
	if name, ok := m.nameV4(t, 42, net.ParseIP("192.0.2.10").To4()); !ok || name != "WWW.shop.test" {
		t.Errorf("192.0.2.10 named %q (%v), want the asked name", name, ok)
	}
}
