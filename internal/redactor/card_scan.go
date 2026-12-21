package redactor

import "strings"

// cardMask replaces a card number.
const cardMask = "****-****-****-****"

// maxCardDigits is the most digits a card number has.
const maxCardDigits = 19

// Card numbers are printed in groups of three to six digits (4-4-4-4,
// 4-4-4-4-3, 4-6-5, 4-3-3-3).
const (
	minCardGroupDigits = 3
	maxCardGroupDigits = 6
)

// digitGroup is a run of consecutive digits, s[start:end].
type digitGroup struct{ start, end int }

func (g digitGroup) digits() int { return g.end - g.start }

// redactCardNumbers masks every Luhn-valid card number: 13 to 19 digits,
// written together or in groups joined by single spaces or hyphens, with no
// letter, digit or underscore touching its ends. A card is found even when
// other digits sit next to it (a CVV, an expiry, a quantity): each group of
// such a run is tried as the card's first, and each later one as its last.
//
// The spans the pattern \b\d(?:[ -]?\d){12,18}\b matches are tried too, in
// any grouping: the leftmost longest, then the next from where it ended.
func redactCardNumbers(s string) string {
	var b strings.Builder
	last := 0
	var run []digitGroup
	for i := 0; i < len(s); {
		run, i = nextDigitRun(s, i, run[:0])
		matchFrom := 0
		for a := 0; a < len(run); a++ {
			end, match := cardWindowEnd(s, run, a, a == matchFrom)
			if a == matchFrom {
				matchFrom = max(a, match) + 1
			}
			if end < 0 {
				continue
			}
			b.WriteString(s[last:run[a].start])
			b.WriteString(cardMask)
			last = run[end].end
			a = end
			matchFrom = max(matchFrom, end+1)
		}
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// nextDigitRun appends to run the digit groups of the first run of groups at
// or after i, groups that single spaces or hyphens join, and returns them
// with the index just past the run.
func nextDigitRun(s string, i int, run []digitGroup) ([]digitGroup, int) {
	for i < len(s) && !isDigit(s[i]) {
		i++
	}
	for i < len(s) {
		start := i
		for i < len(s) && isDigit(s[i]) {
			i++
		}
		run = append(run, digitGroup{start: start, end: i})
		if i+1 >= len(s) || (s[i] != ' ' && s[i] != '-') || !isDigit(s[i+1]) {
			break
		}
		i++
	}
	return run, i
}

// cardWindowEnd returns the index of the last group of the longest card
// that starts with group a of run, or -1 when none does, and the index of the
// last group of the longest span of 13 to 19 digits from a that the pattern
// would match, or -1.
func cardWindowEnd(s string, run []digitGroup, a int, anyGrouping bool) (card, match int) {
	card, match = -1, -1
	if start := run[a].start; start > 0 && isWordByte(s[start-1]) {
		return card, match
	}
	digits := 0
	grouped := true
	for b := a; b < len(run); b++ {
		g := run[b]
		digits += g.digits()
		if digits > maxCardDigits {
			break
		}
		grouped = grouped && g.digits() >= minCardGroupDigits && g.digits() <= maxCardGroupDigits
		if digits < minCardDigits || (g.end < len(s) && isWordByte(s[g.end])) {
			continue
		}
		match = b
		if (a == b || grouped) && luhnValid(s[run[a].start:g.end]) {
			card = b
		}
	}
	if anyGrouping && match > card && luhnValid(s[run[a].start:run[match].end]) {
		card = match
	}
	return card, match
}

func isDigit(c byte) bool {
	return '0' <= c && c <= '9'
}

// isWordByte reports whether c is a word character in the sense of the
// regular expression \b: a letter, a digit or an underscore.
func isWordByte(c byte) bool {
	return c == '_' || isDigit(c) || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}
