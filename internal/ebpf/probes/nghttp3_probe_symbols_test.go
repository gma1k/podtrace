package probes

import "testing"

func TestNghttp3StreamCloseIsHookedSoUnansweredRequestsEnd(t *testing.T) {
	for symbol, program := range map[string]string{
		"nghttp3_conn_read_stream":  "uprobe_nghttp3_read_stream",
		"nghttp3_conn_close_stream": "uprobe_nghttp3_close_stream",
		"nghttp3_conn_del":          "uprobe_nghttp3_conn_del",
	} {
		progs, ok := nghttp3ProbeSymbols[symbol]
		if !ok || progs[0] != program || progs[1] != "" {
			t.Errorf("%s attaches %v, want entry probe %s", symbol, progs, program)
		}
	}
}
