package ebpf

import (
	"strings"
	"testing"
)

func TestSessionHandshakesKeepTheirFirstStart(t *testing.T) {
	network := bpfSource(t, "network.c")
	if !strings.Contains(functionBody(t, network, "tls_session_handshake_entry"), "ssl_hs_begin(session);") {
		t.Error("a GnuTLS or mbedTLS handshake must be tracked from its first call")
	}
	ret := functionBody(t, network, "tls_session_handshake_return")
	step, finish := strings.Index(ret, "if (!began || step)\n\t\treturn 0;"), strings.Index(ret, "tls_hs_finish(session, calc_latency(began))")
	if step < 0 || finish < step {
		t.Error("only the call that ends the handshake may take its start")
	}
	for fn, want := range map[string]string{
		"uprobe_SSL_free":                  "tls_hs_forget(ctx, (u64)PT_REGS_PARM1(ctx));",
		"uprobe_SSL_clear":                 "if (c && c->ssl == ssl && c->depth > 0)\n\t\treturn 0;",
		"uprobe_mbedtls_ssl_free":          "tls_hs_forget(ctx, (u64)PT_REGS_PARM1(ctx));",
		"uprobe_mbedtls_ssl_session_reset": "tls_hs_forget(ctx, (u64)PT_REGS_PARM1(ctx));",
	} {
		if !strings.Contains(functionBody(t, network, fn), want) {
			t.Errorf("%s lacks %q", fn, want)
		}
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "http.c"), "uprobe_gnutls_deinit"), "tls_hs_forget(ctx, (u64)PT_REGS_PARM1(ctx));") {
		t.Error("a freed GnuTLS session must not lend its start to the next one at its address")
	}
}

func TestQueryTypeIsReadAfterTheWholeName(t *testing.T) {
	dns := bpfSource(t, "dns.c")
	egress := functionBody(t, dns, "dns_egress_run")
	for _, want := range []string{"int qend = dns_skip_name(skb, dns_off + 12);", "if (qend >= 0 && bpf_skb_load_bytes(skb, qend, &qtype, sizeof(qtype)) == 0)"} {
		if !strings.Contains(egress, want) {
			t.Errorf("dns_egress_run lacks %q", want)
		}
	}
	if !strings.Contains(dns, "#define MAX_NAME_LABELS 128") {
		t.Error("a name holds up to 127 labels and its root")
	}
	if !strings.HasSuffix(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(functionBody(t, dns, "dns_skip_name")), "}")), "return -1;") {
		t.Error("a name without an end has no offset after it")
	}
}
