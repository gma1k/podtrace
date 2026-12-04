// Package sanitize scrubs attacker-influenced strings before they are
// rendered into human-facing text (diagnose reports) that an operator may
// view in a terminal.
package sanitize

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

const Replacement = '�'

// TerminalLine is Terminal for a single table cell or log line: runs of
// whitespace, newlines included, collapse to one space first, so a value
// cannot break the layout it is printed into.
func TerminalLine(s string) string {
	return Terminal(strings.Join(strings.Fields(s), " "))
}

// Terminal returns s with every terminal-unsafe rune, and every byte that is
// not valid UTF-8, replaced by Replacement.
func Terminal(s string) string {
	if clean(s) {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	prev := rune(-1)
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if unsafeRune(r) || (r == utf8.RuneError && size == 1) || strayVariationSelector(s[i+size:], r, prev) {
			b.WriteRune(Replacement)
			prev = Replacement
		} else {
			b.WriteRune(r)
			prev = r
		}
		i += size
	}
	return b.String()
}

// ValidUTF8 returns s with every byte sequence that is not valid UTF-8
// replaced by Replacement, leaving everything else untouched.
func ValidUTF8(s string) string {
	if utf8.ValidString(s) {
		return s
	}
	return strings.ToValidUTF8(s, string(Replacement))
}

// clean reports whether s needs no replacement.
func clean(s string) bool {
	prev := rune(-1)
	for i := 0; i < len(s); {
		if c := s[i]; c >= 0x20 && c < 0x7f {
			prev = rune(c)
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(s[i:])
		if unsafeRune(r) || (r == utf8.RuneError && size == 1) || strayVariationSelector(s[i+size:], r, prev) {
			return false
		}
		prev = r
		i += size
	}
	return true
}

// keycapMark is U+20E3 COMBINING ENCLOSING KEYCAP, which turns "1" plus
// U+FE0F into the 1️⃣ emoji.
const keycapMark = 0x20e3

// strayVariationSelector reports whether r is a variation selector that
// selects nothing: one at the start, after another selector, or after an
// ASCII character outside an emoji keycap.
func strayVariationSelector(rest string, r, prev rune) bool {
	if !variationSelector(r) {
		return false
	}
	switch {
	case prev < 0, prev == Replacement, variationSelector(prev):
		return true
	case prev < utf8.RuneSelf:
		next, _ := utf8.DecodeRuneInString(rest)
		return r != 0xfe0f || next != keycapMark || !keycapBase(prev)
	default:
		return false
	}
}

func variationSelector(r rune) bool {
	return (r >= 0xfe00 && r <= 0xfe0f) || (r >= 0xe0100 && r <= 0xe01ef)
}

func keycapBase(r rune) bool {
	return (r >= '0' && r <= '9') || r == '#' || r == '*'
}

// unsafeRune reports whether r can manipulate a terminal or forge report
// structure when printed:
//
//   - C0 controls (0x00–0x1f): includes ESC (starts ANSI sequences) and
//     TAB/CR/LF (would forge report columns and lines);
//   - DEL (0x7f) and the C1 controls (0x80–0x9f);
//   - the Unicode line/paragraph separators (U+2028/U+2029);
//   - the bidirectional override and isolate format characters
//     (U+202A–U+202E, U+2066–U+2069) and the implicit direction marks
//     (U+200E LRM, U+200F RLM, U+061C ALM) — the Trojan-Source spoofing
//     class;
//   - every other format character (Unicode category Cf: soft hyphen, word
//     joiner, invisible operators, interlinear annotation, the tag block,
//     U+200B, U+FEFF, ...), the combining grapheme joiner U+034F, the
//     Mongolian free variation selectors and the Hangul fillers: all render
//     as nothing or as blank space, so they make two visibly identical names
//     differ or smuggle hidden text.
//
// Every other rune, including normal printable Unicode, is preserved.
func unsafeRune(r rune) bool {
	switch {
	case r < 0x20, r == 0x7f:
		return true
	case r >= 0x80 && r <= 0x9f:
		return true
	case r == 0x2028, r == 0x2029:
		return true
	case r >= 0x202a && r <= 0x202e:
		return true
	case r >= 0x2066 && r <= 0x2069:
		return true
	case r == 0x061c, r == 0x200e, r == 0x200f:
		return true
	case r == 0x200c, r == 0x200d:
		return false
	case r == 0x034f, r >= 0x180b && r <= 0x180f:
		return true
	case r == 0x115f, r == 0x1160, r == 0x3164, r == 0xffa0:
		return true
	default:
		return r > 0x7f && unicode.Is(unicode.Cf, r)
	}
}

// responseBodyMarker is how the OTLP/HTTP exporters introduce the body of a
// non-2xx response in their errors.
const responseBodyMarker = "body: "

// WithholdResponseBody drops the remote response body from an export error.
func WithholdResponseBody(text string) string {
	i := strings.Index(text, responseBodyMarker)
	if i < 0 {
		return text
	}
	head := text[:i]
	out := head + "response body withheld"
	if strings.HasSuffix(head, "(") {
		out += ")"
	}
	return out
}

// Truncate cuts text to at most maxBytes on a rune boundary and marks the cut
// with "...". Remote error text (an OTLP partial-success message, a response
// status line) is chosen by the endpoint and can be megabytes long.
func Truncate(text string, maxBytes int) string {
	if maxBytes < 0 {
		maxBytes = 0
	}
	if len(text) <= maxBytes {
		return text
	}
	cut := maxBytes
	for cut > 0 && !utf8.RuneStart(text[cut]) {
		cut--
	}
	return text[:cut] + "..."
}

// exportErrorScanBytes bounds how much of a remote error is scanned before it
// is redacted and cut to its final size.
const exportErrorScanBytes = 16 << 10

// ExportErrorText is the form of an exporter error that may be logged, put
// on a status or raised as an alert: at most maxBytes of valid UTF-8, URLs
// passed through redact, the remote response body withheld.
func ExportErrorText(text string, redact func(string) string, maxBytes int) string {
	text = Truncate(text, exportErrorScanBytes)
	if redact != nil {
		text = redact(text)
	}
	return strings.ToValidUTF8(Truncate(WithholdResponseBody(text), maxBytes), "")
}
