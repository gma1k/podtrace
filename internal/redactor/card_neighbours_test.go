package redactor

import (
	"math/rand"
	"regexp"
	"strings"
	"testing"
)

func TestACardNextToOtherDigitsIsMasked(t *testing.T) {
	for in, want := range map[string]string{
		"4111111111111111 123":         "****-****-****-**** 123",
		"4111 1111 1111 1111 123":      "****-****-****-**** 123",
		"qty 1 4111111111111111":       "qty 1 ****-****-****-****",
		"4111-1111-1111-1111 12 25":    "****-****-****-**** 12 25",
		"1 2 3 4 4111 1111 1111 1111":  "1 2 3 4 ****-****-****-****",
		"3782 822463 10005 0425 123":   "****-****-****-**** 0425 123",
		"cvv 123 4111111111111111 exp": "cvv 123 ****-****-****-**** exp",
	} {
		if got := Default().RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDigitsTouchingWordsAreNotACard(t *testing.T) {
	for _, in := range []string{"id4111111111111111", "4111111111111111x", "_4111 1111 1111 1111", "41111111111111111234"} {
		if got := Default().RedactText(in); got != in {
			t.Errorf("RedactText(%q) = %q, want unchanged", in, got)
		}
	}
}

var previousCardPattern = regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`)

func TestEverySpanThePreviousCardPatternMaskedIsStillMasked(t *testing.T) {
	rng := rand.New(rand.NewSource(7))
	const alphabet = "0123456789 -a"
	for n := 0; n < 100000; n++ {
		b := make([]byte, 10+rng.Intn(40))
		for i := range b {
			if rng.Intn(4) == 0 {
				b[i] = alphabet[10+rng.Intn(3)]
			} else {
				b[i] = alphabet[rng.Intn(10)]
			}
		}
		in := string(b)
		got := redactCardNumbers(in)
		for _, m := range previousCardPattern.FindAllString(in, -1) {
			if luhnValid(m) && strings.Contains(got, m) {
				t.Fatalf("redactCardNumbers(%q) = %q kept %q", in, got, m)
			}
		}
	}
}
