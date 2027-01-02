package probes

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/link"

	"github.com/gma1k/podtrace/internal/config"
)

type closeTarget struct {
	refuseSymbol bool
	refuseAll    bool
	symbols      []string
	addresses    []uint64
}

func (c *closeTarget) Uprobe(symbol string, _ *ebpf.Program, opts *link.UprobeOptions) (link.Link, error) {
	c.symbols = append(c.symbols, symbol)
	if opts != nil {
		c.addresses = append(c.addresses, opts.Address)
	}
	if c.refuseAll || (c.refuseSymbol && symbol != "") {
		return nil, errors.New("refused")
	}
	return &fakeLink{}, nil
}

func (c *closeTarget) Uretprobe(string, *ebpf.Program, *link.UprobeOptions) (link.Link, error) {
	return nil, errors.New("Close needs no return probe")
}

func TestGoTLSCloseProbeAttachesBySymbol(t *testing.T) {
	coll := placeholderPrograms("uprobe_go_tls_close")
	target := &closeTarget{}

	got := attachGoTLSCloseProbe(coll, target, "/bin/app", 1)

	if len(got) != 1 {
		t.Fatalf("links = %d, want 1", len(got))
	}
	if len(target.symbols) != 1 || target.symbols[0] != "crypto/tls.(*Conn).Close" {
		t.Errorf("attached symbols = %v, want crypto/tls.(*Conn).Close", target.symbols)
	}
}

func TestGoTLSCloseProbeFallsBackToThePclntabOffset(t *testing.T) {
	if _, ok := goSymbolFileOffset(os.Args[0], "crypto/tls.(*Conn).Close"); !ok {
		t.Skip("test binary does not link crypto/tls")
	}
	coll := placeholderPrograms("uprobe_go_tls_close")
	target := &closeTarget{refuseSymbol: true}

	got := attachGoTLSCloseProbe(coll, target, os.Args[0], 1)

	if len(got) != 1 {
		t.Fatalf("links = %d, want 1 from the pclntab offset", len(got))
	}
	if len(target.addresses) != 1 || target.addresses[0] == 0 {
		t.Errorf("fallback addresses = %v, want one non-zero offset", target.addresses)
	}
}

func TestGoTLSCloseProbeIsOptional(t *testing.T) {
	if got := attachGoTLSCloseProbe(placeholderPrograms(), &closeTarget{}, "/bin/app", 1); got != nil {
		t.Errorf("attached %d links without the program", len(got))
	}
	if got := attachGoTLSCloseProbe(placeholderPrograms("uprobe_go_tls_close"), &closeTarget{refuseAll: true}, "/nonexistent", 1); got != nil {
		t.Errorf("kept %d links after every attach failed", len(got))
	}
}

func TestGnuTLSDeinitAttachesAsAnEntryOnlyProbe(t *testing.T) {
	const pid = 4402
	syntheticProc(t, pid, rustLikeSections("f"))
	writeTestELF(t, filepath.Join(config.ProcBasePath, "4402", "root", "usr/lib/libgnutls.so.30"), rustLikeSections("gnutls_record_send", "gnutls_deinit"))
	coll := placeholderPrograms("uprobe_gnutls_record_send", "uretprobe_gnutls_record_send", "uprobe_gnutls_deinit")
	f := installFakeAttacher(t, func(attachCall) error { return nil })

	AttachTLSProbesWithPID(coll, "", pid, nil)

	var entry, ret bool
	for _, c := range f.calls {
		if c.symbol == "gnutls_deinit" {
			if c.ret {
				ret = true
			} else {
				entry = true
			}
		}
	}
	if !entry || ret {
		t.Errorf("gnutls_deinit entry=%v ret=%v, want entry only", entry, ret)
	}
}

func TestEveryEndOfATLSConnectionAttachesAsAnEntryOnlyProbe(t *testing.T) {
	const pid = 4403
	syntheticProc(t, pid, rustLikeSections("f"))
	root := filepath.Join(config.ProcBasePath, "4403", "root", "usr/lib")
	writeTestELF(t, filepath.Join(root, "libssl.so.3"), rustLikeSections("SSL_write", "SSL_free", "SSL_clear"))
	writeTestELF(t, filepath.Join(root, "libmbedtls.so.21"), rustLikeSections("mbedtls_ssl_handshake", "mbedtls_ssl_free", "mbedtls_ssl_session_reset"))
	ends := []string{"SSL_free", "SSL_clear", "mbedtls_ssl_free", "mbedtls_ssl_session_reset"}
	programs := []string{"uprobe_SSL_write", "uretprobe_SSL_write", "uprobe_mbedtls_ssl_handshake", "uretprobe_mbedtls_ssl_handshake"}
	for _, symbol := range ends {
		programs = append(programs, "uprobe_"+symbol)
	}
	coll := placeholderPrograms(programs...)
	f := installFakeAttacher(t, func(attachCall) error { return nil })

	AttachTLSProbesWithPID(coll, "", pid, nil)

	entries, returns := map[string]int{}, map[string]int{}
	for _, c := range f.calls {
		if c.ret {
			returns[c.symbol]++
		} else {
			entries[c.symbol]++
		}
	}
	for _, symbol := range ends {
		if entries[symbol] == 0 || returns[symbol] != 0 {
			t.Errorf("%s: %d entry and %d return probes, want entries only", symbol, entries[symbol], returns[symbol])
		}
	}
}

func TestTLSConnectionTeardownProbesAreTLSGroup(t *testing.T) {
	for _, prog := range []string{"uprobe_go_tls_close", "uprobe_gnutls_deinit"} {
		if got := GroupForProbe(prog); got != GroupTLS {
			t.Errorf("GroupForProbe(%q) = %q, want %q", prog, got, GroupTLS)
		}
	}
}
