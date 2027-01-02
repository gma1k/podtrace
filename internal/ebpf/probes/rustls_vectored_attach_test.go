//go:build linux

package probes

import "testing"

const rustlsVectoredSymbol = "_ZN67_$LT$rustls..conn..connection..Writer$u20$as$u20$std..io..Write$GT$14write_vectored17hb1c1660c35a6f240E"

const (
	rustlsFirstChunkSymbol = "_ZN6rustls4conn10connection6Reader16into_first_chunk17h5f73cf7e4e3ee946E"
	rustlsConsumeSymbol    = "_ZN69_$LT$rustls..conn..connection..Reader$u20$as$u20$std..io..BufRead$GT$7consume17hcc3e1014000b440aE"
)

var rustlsPrograms = []string{"uprobe_rustls_write", "uprobe_rustls_write_vectored", "uretprobe_rustls_write",
	"uprobe_rustls_read", "uretprobe_rustls_read",
	"uprobe_rustls_first_chunk", "uretprobe_rustls_first_chunk", "uprobe_rustls_consume"}

func TestRustlsBorrowedReadsMatchBothManglings(t *testing.T) {
	for sym, pattern := range map[string][]string{
		rustlsFirstChunkSymbol: rustlsFirstChunkSymbolPattern,
		rustlsConsumeSymbol:    rustlsConsumeSymbolPattern,
		"_RNvMs1_NtNtCshHGE8aycRe0_6rustls4conn10connectionNtB5_6Reader16into_first_chunk":                                     rustlsFirstChunkSymbolPattern,
		"_RNvXs3_NtNtCshHGE8aycRe0_6rustls4conn10connectionNtB5_6ReaderNtNtNtCshFfFXSTVTi9_5alloc2io8buf_read7BufRead7consume": rustlsConsumeSymbolPattern,
	} {
		if !nameContainsAll([]byte(sym), pattern...) {
			t.Errorf("no match for %s", sym)
		}
	}
	if nameContainsAll([]byte("_ZN6rustls6vecbuf14ChunkVecBuffer19consume_first_chunk17hbba5109d6c046d30E"), rustlsConsumeSymbolPattern...) {
		t.Error("consume_first_chunk takes the buffer itself and must not get the Reader probe")
	}
}

func TestRustlsVectoredWritesMatchOnlyTheirOwnPattern(t *testing.T) {
	if nameContainsAll([]byte(rustlsVectoredSymbol), rustlsWriteSymbolPattern...) {
		t.Error("write_vectored takes slices and must not get the plain write probe")
	}
	v0 := "_RNvXs5_NtNtCs7J8aaykGygQ_6rustls4conn10connectionNtB5_6WriterNtNtCs94HoCtyTi6t_3std2io5Write14write_vectored"
	for _, sym := range []string{rustlsVectoredSymbol, v0} {
		if !nameContainsAll([]byte(sym), rustlsWriteVectoredSymbolPattern...) {
			t.Errorf("no match for %s", sym)
		}
	}
}

func TestRustlsReadsTellTheKernelWhenWritesAreOutOfSight(t *testing.T) {
	for i, tc := range []struct {
		name      string
		symbols   []string
		programs  []string
		wantCalls int
		unseen    bool
	}{
		{"both writes", []string{rustlsWriteSymbol, rustlsVectoredSymbol, rustlsReadSymbol}, rustlsPrograms, 6, false},
		{"no vectored write", []string{rustlsWriteSymbol, rustlsReadSymbol}, rustlsPrograms, 4, true},
		{"no write", []string{rustlsReadSymbol}, rustlsPrograms, 2, true},
		{"no vectored program", []string{rustlsWriteSymbol, rustlsVectoredSymbol, rustlsReadSymbol},
			[]string{"uprobe_rustls_write", "uretprobe_rustls_write", "uprobe_rustls_read", "uretprobe_rustls_read"}, 4, true},
		{"borrowed reads", []string{rustlsWriteSymbol, rustlsVectoredSymbol, rustlsFirstChunkSymbol, rustlsConsumeSymbol}, rustlsPrograms, 7, false},
		{"borrowed reads only", []string{rustlsFirstChunkSymbol, rustlsConsumeSymbol}, rustlsPrograms, 3, true},
		{"borrow without consume", []string{rustlsWriteSymbol, rustlsFirstChunkSymbol}, rustlsPrograms, 2, false},
		{"both ways to read", []string{rustlsWriteSymbol, rustlsVectoredSymbol, rustlsReadSymbol, rustlsFirstChunkSymbol, rustlsConsumeSymbol},
			rustlsPrograms, 9, false},
		{"borrowed reads without their programs", []string{rustlsWriteSymbol, rustlsFirstChunkSymbol, rustlsConsumeSymbol},
			[]string{"uprobe_rustls_write", "uretprobe_rustls_write", "uprobe_rustls_read", "uretprobe_rustls_read"}, 2, false},
		{"no reads", []string{rustlsWriteSymbol, rustlsVectoredSymbol}, rustlsPrograms, 2, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pid := uint32(52400 + i)
			syntheticProc(t, pid, loadableRustSections(tc.symbols...))
			f := installFakeAttacher(t, nil)
			coll := placeholderPrograms(tc.programs...)
			AttachRustlsProbes(coll, pid)
			if len(f.calls) != tc.wantCalls {
				t.Fatalf("%d attaches, want %d", len(f.calls), tc.wantCalls)
			}
			for _, c := range f.calls {
				isRead := c.prog != coll.Programs["uprobe_rustls_write"] && c.prog != coll.Programs["uprobe_rustls_write_vectored"] &&
					c.prog != coll.Programs["uretprobe_rustls_write"]
				if want := isRead && tc.unseen; (c.cookie == rustlsReadEgressUnseen) != want {
					t.Errorf("cookie %d on a probe (read %v), want the unseen mark %v", c.cookie, isRead, want)
				}
			}
		})
	}
}
