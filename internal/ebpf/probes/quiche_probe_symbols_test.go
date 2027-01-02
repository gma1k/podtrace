package probes

import "testing"

func TestQuicheConnectionFreeIsHookedSoAReusedPointerStartsClean(t *testing.T) {
	progs, ok := quicheProbeSymbols["quiche_h3_conn_free"]
	if !ok || progs != [2]string{"uprobe_quiche_h3_conn_free", ""} {
		t.Errorf("quiche_h3_conn_free attaches %v, want entry probe uprobe_quiche_h3_conn_free", progs)
	}
}
