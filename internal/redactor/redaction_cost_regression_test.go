package redactor

import (
	"strings"
	"testing"
	"time"
)

const costRuns = 3

func timeRun(transform func(string) string, in string) time.Duration {
	start := time.Now()
	transform(in)
	return time.Since(start)
}

func fastestRun(transform func(string) string, in string) time.Duration {
	best := timeRun(transform, in)
	for i := 1; i < costRuns; i++ {
		best = min(best, timeRun(transform, in))
	}
	return best
}

func fastestRunUnlessWithin(limit time.Duration, transform func(string) string, in string) time.Duration {
	best := timeRun(transform, in)
	for i := 1; i < costRuns && best > limit; i++ {
		best = min(best, timeRun(transform, in))
	}
	return best
}

func TestCredentialScannersStayLinearOnHostileText(t *testing.T) {
	const (
		growth                     = 16
		midwayLinearAndQuadratic   = 4 * growth
		shortestMeasurableDuration = 500 * time.Microsecond
	)
	for _, c := range []struct {
		name      string
		transform func(string) string
		unit      string
		small     int
	}{
		{"json unclosed containers", redactJSONCredentials, `{"auth":{`, 64 << 10},
		{"json unclosed credential", redactJSONCredentials, `{"token":[`, 64 << 10},
		{"json keys", redactJSONCredentials, `"token":`, 16 << 10},
		{"json colons after quotes", redactJSONCredentials, `a":`, 16 << 10},
		{"assignments", redactCredentialAssignments, `token=`, 16 << 10},
		{"bare separators", redactCredentialAssignments, `a=b%3D`, 16 << 10},
		{"yaml keys", redactYAMLCredentials, "token:\n", 16 << 10},
		{"escaped json keys", redactEscapedJSONCredentials, `\"token\":`, 16 << 10},
		{"xml tags", redactXMLCredentials, `<token>`, 16 << 10},
		{"flags", redactFlagCredentials, ` --token`, 16 << 10},
		{"json container arrays", redactJSONCredentials, `{"auth":["a",{`, 16 << 10},
		{"escaped json unclosed containers", redactEscapedJSONCredentials, `{\"auth\":[\"a\",{`, 16 << 10},
		{"escaped json unclosed credential", redactEscapedJSONCredentials, `{\"token\":[`, 16 << 10},
		{"escaped json strings in arrays", redactEscapedJSONCredentials, `\"auth\":[\"a`, 16 << 10},
		{"xml cdata", redactXMLCredentials, `<token><![CDATA[`, 16 << 10},
		{"yaml block indicators on one line", redactYAMLCredentials, "token: | ", 16 << 10},
		{"yaml block indicator comments", redactYAMLCredentials, "token: | #", 16 << 10},
		{"yaml block indicators", redactYAMLCredentials, "token: |\n", 16 << 10},
		{"card digit groups", redactCardNumbers, "1 ", 16 << 10},
		{"card-shaped groups", redactCardNumbers, "4111 1111 1111 1112 ", 16 << 10},
	} {
		short := fastestRun(c.transform, strings.Repeat(c.unit, c.small/len(c.unit))+" token")
		limit := midwayLinearAndQuadratic * max(short, shortestMeasurableDuration)
		long := fastestRunUnlessWithin(limit, c.transform, strings.Repeat(c.unit, growth*c.small/len(c.unit))+" token")
		if long > limit {
			t.Errorf("%s: %dx the text took %v against %v for the short text, want at most %v for linear growth", c.name, growth, long, short, limit)
		}
	}
}

func TestPrefiltersSkipTextWithoutTheirTrigger(t *testing.T) {
	ran := 0
	r := New([]Rule{{
		Name:      "counting",
		Transform: func(s string) string { ran++; return s },
		prefilter: anyOf("needle"),
	}})
	r.RedactText("haystack")
	if ran != 0 {
		t.Fatal("a rule whose trigger is absent must not run")
	}
	r.RedactText("hay NEEDLE stack")
	if ran != 1 {
		t.Fatal("a rule must run on its trigger in any case")
	}
}

func TestPrefiltersSeeWhatEarlierRulesWrote(t *testing.T) {
	r := New([]Rule{
		{Name: "writer", Transform: func(s string) string { return s + " marker" }, prefilter: anyOf("x")},
		{Name: "reader", Transform: func(s string) string { return strings.ReplaceAll(s, "marker", "seen") }, prefilter: anyOf("marker")},
	})
	if got := r.RedactText("x"); got != "x seen" {
		t.Fatalf("RedactText = %q, want the second rule to see the first rule's output", got)
	}
}

func TestCustomRulesAlwaysRun(t *testing.T) {
	rules, err := ParseRules(`[{"name":"internal-id","pattern":"ID-[0-9]+","replace":"ID-***"}]`)
	if err != nil {
		t.Fatal(err)
	}
	if got := New(rules).RedactText("call ID-42"); got != "call ID-***" {
		t.Fatalf("RedactText = %q", got)
	}
}

func TestFoldCaseFoldsLikeCaseInsensitiveMatching(t *testing.T) {
	if got := foldCase("ToKEN"); got != "token" {
		t.Fatalf("foldCase = %q", got)
	}
	if got := foldCase("PASS\u212a\u017f"); got != "passks" {
		t.Fatalf("foldCase = %q, want the Kelvin sign and long s folded", got)
	}
}

func TestHoldsCardDigits(t *testing.T) {
	if holdsCardDigits("4111 1111 1111") || !holdsCardDigits("4111 1111 1111 1") {
		t.Fatal("holdsCardDigits must pass text from 13 digits on")
	}
}
