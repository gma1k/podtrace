package logger

import (
	"net/netip"
	"strings"
	"testing"

	"go.uber.org/zap"
	"go.uber.org/zap/zapcore"
	"go.uber.org/zap/zaptest/observer"
)

func TestNAT64PrefixChangesAreLogged(t *testing.T) {
	core, logs := observer.New(zapcore.InfoLevel)
	prevLog := log
	log = zap.New(core)
	t.Cleanup(func() { log = prevLog })

	NAT64PrefixesChanged([]netip.Prefix{netip.MustParsePrefix("2001:db8:64::/48")})
	NAT64PrefixesChanged(nil)

	entries := logs.All()
	if len(entries) != 2 {
		t.Fatalf("logged %d entries, want 2", len(entries))
	}
	if !strings.Contains(entries[0].Message, "NAT64 prefixes discovered") || !strings.Contains(entries[0].ContextMap()["prefixes"].([]any)[0].(string), "2001:db8:64::/48") {
		t.Errorf("first entry = %q %v", entries[0].Message, entries[0].ContextMap())
	}
	if !strings.Contains(entries[1].Message, "are gone") {
		t.Errorf("second entry = %q", entries[1].Message)
	}
}
