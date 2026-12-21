package redactor

import (
	"regexp"
	"strings"
)

// maxCredentialNameSuffix bounds the text before a separator that is read
// for a credential name: the longest name, asp.net_sessionid, plus a plural s.
const maxCredentialNameSuffix = 32

// credentialNameSpellings is every spelling credentialKeyNames matches.
var credentialNameSpellings = expandNames(credentialKeyNames)

var (
	assignmentValue = regexp.MustCompile(`^(?:` + doubleQuotedValue + `|` + singleQuotedValue + `|[^\s&;,]+)`)
	yamlValue       = regexp.MustCompile(`^(?:` + doubleQuotedValue + `|` + singleQuotedValue + `|[^\s,}]+)`)
	flagValue       = regexp.MustCompile(`^(?:` + doubleQuotedValue + `|` + singleQuotedValue + `|[^\s"'\-][^\s"']*)`)
	escapedValue    = regexp.MustCompile(`^(?:` + escapedStringPattern + `|[^\s,}\]"\\{\[]+)`)
	escapedString   = regexp.MustCompile(`^` + escapedStringPattern)
)

// escapedStringPattern matches a \"-quoted string of escaped JSON, running
// to the end of the text when its closing quote was cut off.
const escapedStringPattern = `\\"(?:[^"\\]|\\\\\\\\|\\\\\\"|\\[^"\\])*(?:\\"|\\*$)`

// escapedStringEnd returns the index just past the \"-quoted string that
// opens at i, or just past its opening quote when it never closes.
func escapedStringEnd(s string, i int) int {
	if loc := escapedString.FindStringIndex(s[i:]); loc != nil {
		return i + loc[1]
	}
	return i + 2
}

// redactCredentialAssignments masks the value of every name=value or
// name%3Dvalue whose name ends in a credential name (password=, db_token=,
// tokens%3D), rewriting the separator to "=".
func redactCredentialAssignments(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		j := strings.IndexAny(s[i:], "=%")
		if j < 0 {
			break
		}
		sep := i + j
		sepLen := assignmentSeparator(s, sep)
		i = sep + 1
		if sepLen == 0 {
			continue
		}
		nameEnd := sep
		for nameEnd > last && (s[nameEnd-1] == ' ' || s[nameEnd-1] == '\t') {
			nameEnd--
		}
		kind := credentialNameSuffix(s[max(last, nameEnd-maxCredentialNameSuffix):nameEnd])
		if kind == notCredential {
			continue
		}
		valueStart := sep + sepLen
		for valueStart < len(s) && (s[valueStart] == ' ' || s[valueStart] == '\t') {
			valueStart++
		}
		loc := assignmentValue.FindStringIndex(s[valueStart:])
		if loc == nil {
			continue
		}
		valueEnd := valueStart + loc[1]
		if kind == pluralCredential && countValue(s[valueStart:valueEnd]) {
			continue
		}
		b.WriteString(s[last:nameEnd])
		b.WriteString("=***")
		last, i = valueEnd, valueEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// credentialNameSuffix reports whether, and how, text ends in a credential
// name: singularCredential for password or db_token, pluralCredential for
// passwords.
func credentialNameSuffix(text string) keyKind {
	if text == "" {
		return notCredential
	}
	folded := foldCase(text)
	if hasAnySuffix(folded, credentialNameSpellings) {
		return singularCredential
	}
	if strings.HasSuffix(folded, "s") && hasAnySuffix(folded[:len(folded)-1], credentialNameSpellings) {
		return pluralCredential
	}
	return lastWordKind(keyWords(trailingName(text)))
}

// trailingName returns the name text ends in: its trailing run of letters,
// digits, underscores, dots and hyphens.
func trailingName(text string) string {
	start := len(text)
	for start > 0 && isKeyByte(text[start-1]) {
		start--
	}
	return text[start:]
}

func hasAnySuffix(s string, suffixes []string) bool {
	for _, suffix := range suffixes {
		if strings.HasSuffix(s, suffix) {
			return true
		}
	}
	return false
}

// expandNames lists every spelling of an alternation of names written with
// the only regular expression syntax credentialKeyNames uses: an escaped
// character (\.), an optional character (s?) and an optional class
// ([_-]?).
func expandNames(alternation string) []string {
	var out []string
	for _, name := range strings.Split(alternation, "|") {
		out = append(out, expandName(name)...)
	}
	return out
}

func expandName(pattern string) []string {
	spellings := []string{""}
	for i := 0; i < len(pattern); i++ {
		var choices []string
		switch c := pattern[i]; c {
		case '\\':
			i++
			choices = []string{pattern[i : i+1]}
		case '[':
			end := strings.IndexByte(pattern[i:], ']') + i
			for _, r := range pattern[i+1 : end] {
				choices = append(choices, string(r))
			}
			i = end
		default:
			choices = []string{string(c)}
		}
		if i+1 < len(pattern) && pattern[i+1] == '?' {
			choices = append(choices, "")
			i++
		}
		var next []string
		for _, spelling := range spellings {
			for _, choice := range choices {
				next = append(next, spelling+choice)
			}
		}
		spellings = next
	}
	return spellings
}

// assignmentSeparator returns the length of the separator at i: 1 for "=",
// 3 for a percent-encoded "%3D", 0 for anything else.
func assignmentSeparator(s string, i int) int {
	if s[i] == '=' {
		return 1
	}
	if i+2 < len(s) && s[i+1] == '3' && (s[i+2]|0x20) == 'd' {
		return 3
	}
	return 0
}

// redactYAMLCredentials masks the value of every "name: value" and
// "'name': value" whose name is a credential key, reading the text once: from
// each colon it looks back for the name, and it resumes after each value it
// masks.
func redactYAMLCredentials(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], ':')
		if j < 0 {
			break
		}
		colon := i + j
		i = colon + 1
		keyStart, keyEnd, quoted := yamlKeyBefore(s, colon, last)
		if keyStart == keyEnd {
			continue
		}
		valueStart := colon + 1
		for valueStart < len(s) && isSpace(s[valueStart]) {
			valueStart++
		}
		loc := yamlValue.FindStringIndex(s[valueStart:])
		if loc == nil {
			continue
		}
		valueEnd := valueStart + loc[1]
		if keepsValue(s[keyStart:keyEnd], strings.Trim(s[valueStart:valueEnd], `"'`)) {
			continue
		}
		valueEnd = yamlBlockScalarEnd(s, valueStart, valueEnd, keyStart, quoted)
		b.WriteString(s[last:keyEnd])
		if quoted {
			b.WriteString("'")
		}
		b.WriteString(": ***")
		last, i = valueEnd, valueEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// yamlBlockScalarEnd returns the end of a value whose text, s[start:end],
// may be a block scalar indicator (|, >-, |2+): then the value runs through
// the rest of the indicator's line and the lines after it that are indented
// deeper than its key, which starts at keyStart, with the blank lines among
// them. Any other value keeps its end.
func yamlBlockScalarEnd(s string, start, end, keyStart int, quoted bool) int {
	if !yamlBlockIndicator(s[start:end]) {
		return end
	}
	lineEnd := end
	for lineEnd < len(s) && (s[lineEnd] == ' ' || s[lineEnd] == '\t' || s[lineEnd] == '\r') {
		lineEnd++
	}
	if lineEnd < len(s) && s[lineEnd] == '#' {
		k := strings.IndexByte(s[lineEnd:], '\n')
		if k < 0 {
			return len(s)
		}
		lineEnd += k
	}
	if lineEnd >= len(s) || s[lineEnd] != '\n' {
		return end
	}
	keyColumn := keyStart - (strings.LastIndexByte(s[:keyStart], '\n') + 1)
	if quoted {
		keyColumn--
	}
	blockEnd := lineEnd
	for next := lineEnd + 1; next < len(s); {
		lineEnd = strings.IndexByte(s[next:], '\n')
		if lineEnd < 0 {
			lineEnd = len(s)
		} else {
			lineEnd += next
		}
		line := s[next:lineEnd]
		indent := len(line) - len(strings.TrimLeft(line, " "))
		if strings.TrimSpace(line) != "" {
			if indent <= keyColumn {
				break
			}
			blockEnd = lineEnd
		}
		next = lineEnd + 1
	}
	return blockEnd
}

// yamlBlockIndicator reports whether v is a block scalar header: | or >,
// then at most a chomping indicator and an indentation digit, in either order.
func yamlBlockIndicator(v string) bool {
	if v == "" || (v[0] != '|' && v[0] != '>') || len(v) > 3 {
		return false
	}
	signs, digits := 0, 0
	for i := 1; i < len(v); i++ {
		switch c := v[i]; {
		case c == '+' || c == '-':
			signs++
		case '1' <= c && c <= '9':
			digits++
		default:
			return false
		}
	}
	return signs <= 1 && digits <= 1
}

// yamlKeyBefore finds the name that ends before the colon at colon, looking
// no further back than floor: a run of word characters, dots and dashes,
// optionally single-quoted, with any whitespace before the colon.
func yamlKeyBefore(s string, colon, floor int) (start, end int, quoted bool) {
	end = colon
	for end > floor && isSpace(s[end-1]) {
		end--
	}
	closing := end > floor && s[end-1] == '\''
	if closing {
		end--
	}
	start = end
	for start > floor && end-start < maxCredentialName && isKeyByte(s[start-1]) {
		start--
	}
	quoted = closing && start > floor && s[start-1] == '\''
	for start < end && (s[start] == '-' || s[start] == '.') {
		start++
	}
	return start, end, quoted
}

func isKeyByte(c byte) bool {
	return c == '_' || c == '.' || c == '-' || ('0' <= c && c <= '9') || ('a' <= c && c <= 'z') || ('A' <= c && c <= 'Z')
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f'
}

// redactEscapedJSONCredentials is redactJSONCredentials for JSON embedded in
// a JSON string, whose quotes are escaped: \"password\":\"hunter2\".
func redactEscapedJSONCredentials(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], ':')
		if j < 0 {
			break
		}
		colon := i + j
		i = colon + 1
		keyStart, keyEnd, ok := escapedKeyBefore(s, colon, last)
		if !ok {
			continue
		}
		key := s[keyStart:keyEnd]
		valueStart := skipJSONSpace(s, colon+1)
		if valueStart >= len(s) {
			continue
		}
		var valueEnd int
		if s[valueStart] == '[' || s[valueStart] == '{' {
			if !credentialKey(key) {
				continue
			}
			end, masked := structuredValueEnd(s, valueStart, key, true)
			if !masked {
				continue
			}
			valueEnd = end
		} else {
			loc := escapedValue.FindStringIndex(s[valueStart:])
			if loc == nil {
				continue
			}
			valueEnd = valueStart + loc[1]
		}
		if keepsValue(key, strings.Trim(s[valueStart:valueEnd], `\"`)) {
			continue
		}
		b.WriteString(s[last : keyStart-2])
		b.WriteString(`\"`)
		b.WriteString(s[keyStart:keyEnd])
		b.WriteString(`\":\"***\"`)
		last, i = valueEnd, valueEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// escapedKeyBefore finds the escaped-quoted name, \"name\", that ends
// before the colon at colon, looking no further back than floor.
func escapedKeyBefore(s string, colon, floor int) (start, end int, ok bool) {
	q := colon - 1
	for q >= floor && colon-q <= maxJSONKeyGap && isJSONSpace(s[q]) {
		q--
	}
	if q-1 < floor || s[q] != '"' || s[q-1] != '\\' {
		return 0, 0, false
	}
	end = q - 1
	start = end
	for start > floor && end-start < maxCredentialName && isKeyByte(s[start-1]) {
		start--
	}
	if start == end || start-2 < floor || s[start-1] != '"' || s[start-2] != '\\' {
		return 0, 0, false
	}
	return start, end, true
}

// redactXMLCredentials masks the text of every element whose local name is a
// credential key: <password>hunter2</password>, <ns:apiKey id="1">k</ns:apiKey>.
func redactXMLCredentials(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '<')
		if j < 0 {
			break
		}
		open := i + j
		i = open + 1
		nameEnd := open + 1
		for nameEnd < len(s) && nameEnd-open <= maxCredentialName && (isKeyByte(s[nameEnd]) || s[nameEnd] == ':') {
			nameEnd++
		}
		local := s[open+1 : nameEnd]
		if k := strings.LastIndexByte(local, ':'); k >= 0 {
			local = local[k+1:]
		}
		if local == "" || nameEnd >= len(s) || credentialKeyKind(local) == notCredential {
			continue
		}
		close := nameEnd
		if s[close] != '>' {
			if !isSpace(s[close]) {
				continue
			}
			k := strings.IndexAny(s[close:], "<>")
			if k < 0 || s[close+k] != '>' {
				continue
			}
			close += k
		}
		valueStart := close + 1
		valueEnd := xmlTextEnd(s, valueStart)
		if valueEnd == valueStart || keepsValue(local, s[valueStart:valueEnd]) {
			continue
		}
		b.WriteString(s[last:valueStart])
		b.WriteString("***")
		last, i = valueEnd, valueEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

const (
	cdataOpen  = "<![CDATA["
	cdataClose = "]]>"
)

// xmlTextEnd returns the end of the element text that starts at i: the next
// tag, read past CDATA sections, whose text is the element's too, or the end
// of the text.
func xmlTextEnd(s string, i int) int {
	for {
		k := strings.IndexByte(s[i:], '<')
		if k < 0 {
			return len(s)
		}
		i += k
		if !strings.HasPrefix(s[i:], cdataOpen) {
			return i
		}
		k = strings.Index(s[i+len(cdataOpen):], cdataClose)
		if k < 0 {
			return len(s)
		}
		i += len(cdataOpen) + k + len(cdataClose)
	}
}

// redactFlagCredentials masks the value of every command-line flag whose
// name is a credential key: --password hunter2, -token 'abc'.
func redactFlagCredentials(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], '-')
		if j < 0 {
			break
		}
		dash := i + j
		i = dash + 1
		if dash > 0 && !isSpace(s[dash-1]) && s[dash-1] != '"' && s[dash-1] != '\'' {
			continue
		}
		keyStart := dash + 1
		if keyStart < len(s) && s[keyStart] == '-' {
			keyStart++
		}
		keyEnd := keyStart
		for keyEnd < len(s) && keyEnd-keyStart < maxCredentialName && isKeyByte(s[keyEnd]) {
			keyEnd++
		}
		valueStart := keyEnd
		for valueStart < len(s) && (s[valueStart] == ' ' || s[valueStart] == '\t') {
			valueStart++
		}
		if keyEnd == keyStart || valueStart == keyEnd {
			continue
		}
		loc := flagValue.FindStringIndex(s[valueStart:])
		if loc == nil {
			continue
		}
		valueEnd := valueStart + loc[1]
		if keepsValue(s[keyStart:keyEnd], strings.Trim(s[valueStart:valueEnd], `"'`)) {
			continue
		}
		b.WriteString(s[last:keyEnd])
		b.WriteString(" ***")
		last, i = valueEnd, valueEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}
