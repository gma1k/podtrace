package redactor

import (
	"strings"
	"testing"
	"time"
)

func TestRedactionCostStaysLinearOnHostileText(t *testing.T) {
	r := Default()
	const size = 1 << 20
	for name, unit := range map[string]string{
		"unclosed containers": `{"auth":{`,
		"unclosed credential": `{"token":[`,
		"assignments":         `token=`,
		"bare separators":     `a=b%3D`,
		"yaml keys":           "token:\n",
		"json keys":           `"token":`,
		"escaped json keys":   `\"token\":`,
		"xml tags":            `<token>`,
		"flags":               ` --token`,
		"colons after quotes": `a":`,
	} {
		in := strings.Repeat(unit, size/len(unit)) + " token"
		start := time.Now()
		r.RedactText(in)
		if took := time.Since(start); took > 5*time.Second {
			t.Errorf("%s: %d bytes took %v", name, len(in), took)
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
