package redactor

import (
	"regexp"
	"strings"
	"unicode"
)

var (
	exactCredentialKey       = regexp.MustCompile(`(?i)^(?:` + credentialKeyNames + `)$`)
	exactPluralCredentialKey = regexp.MustCompile(`(?i)^(?:` + credentialKeyNames + `)s$`)
)

// credentialWords are the words that make a compound name a secret wherever
// they appear in it: dbPassword, client_secret, x-amz-security-token.
var credentialWords = map[string]bool{
	"password": true, "passwd": true, "pwd": true, "passphrase": true, "passcode": true,
	"secret": true, "token": true, "apikey": true, "credential": true, "credentials": true,
	"signature": true, "authorization": true, "cookie": true,
	"jsessionid": true, "phpsessid": true, "sessionid": true,
}

// shortCredentialWords are credential names short enough to sit inside
// other words (bypass, compass, footprint), so they name a secret only as the
// last word of a name: pass, db_pass, userPass, otp.
var shortCredentialWords = map[string]bool{
	"pass": true, "otp": true,
}

// credentialWordPairs are secrets spelled as two words: api_key, AccessKey,
// session-id.
var credentialWordPairs = map[string]bool{
	"apikey": true, "accesskey": true, "secretkey": true, "privatekey": true,
	"clientkey": true, "accountkey": true, "signingkey": true, "encryptionkey": true,
	"authkey": true, "sessionid": true, "sessionkey": true,
}

// keyMetadataWords, right after a credential word, turn the name into a
// description of the secret rather than the secret itself: secretName,
// token_type, password_policy, --token-file.
var keyMetadataWords = map[string]bool{
	"name": true, "names": true, "type": true, "types": true, "ref": true, "refs": true,
	"id": true, "ids": true, "url": true, "uri": true, "endpoint": true, "path": true,
	"file": true, "dir": true, "env": true, "stdin": true, "count": true, "length": true,
	"len": true, "expiry": true, "expires": true, "expiration": true, "ttl": true,
	"policy": true, "enabled": true, "required": true, "set": true, "present": true,
	"exists": true, "valid": true, "version": true, "prefix": true, "hint": true,
	"field": true, "header": true, "label": true, "kind": true, "mode": true,
	"format": true, "scope": true, "scopes": true, "provider": true, "issuer": true,
	"source": true, "location": true,
}

// credentialKey reports whether name names a secret. Every name the exact
// credential list covers does.
func credentialKey(name string) bool {
	return credentialKeyKind(name) != notCredential
}

// keyKind tells how a name names a secret.
type keyKind uint8

const (
	notCredential keyKind = iota
	singularCredential
	pluralCredential
)

// credentialKeyKind reports whether and how name names a secret.
func credentialKeyKind(name string) keyKind {
	if !mayNameCredential(name) {
		return notCredential
	}
	if exactCredentialKey.MatchString(name) {
		return singularCredential
	}
	kind := notCredential
	if exactPluralCredentialKey.MatchString(name) {
		kind = pluralCredential
	}
	words := keyWords(name)
	for i, w := range words {
		next := ""
		if i+1 < len(words) {
			next = words[i+1]
		}
		switch {
		case credentialWords[w] && !describesSecret(words, i+1),
			next != "" && credentialWordPairs[w+next] && !describesSecret(words, i+2):
			return singularCredential
		case credentialWords[singular(w)] && !describesSecret(words, i+1),
			next != "" && credentialWordPairs[w+singular(next)] && !describesSecret(words, i+2):
			kind = pluralCredential
		}
	}
	if last := lastWordKind(words); last == singularCredential || kind == notCredential {
		return last
	}
	return kind
}

// lastWordKind reports whether, and how, the last of a name's words is a
// short credential name.
func lastWordKind(words []string) keyKind {
	if len(words) == 0 {
		return notCredential
	}
	switch last := words[len(words)-1]; {
	case shortCredentialWords[last]:
		return singularCredential
	case shortCredentialWords[singular(last)]:
		return pluralCredential
	default:
		return notCredential
	}
}

// countValue reports whether a value is a bare number, which under a plural
// credential key is a count.
func countValue(v string) bool {
	if v == "" {
		return false
	}
	for i := 0; i < len(v); i++ {
		if c := v[i]; (c < '0' || c > '9') && c != '.' && c != '-' && c != '+' && c != 'e' && c != 'E' {
			return false
		}
	}
	return true
}

// keepsValue reports whether a member's value stays: its key names no
// secret, or names secrets only in the plural and holds a count.
func keepsValue(key, value string) bool {
	switch credentialKeyKind(key) {
	case notCredential:
		return true
	case pluralCredential:
		return countValue(value)
	default:
		return false
	}
}

// singular strips the plural s of a word.
func singular(w string) string {
	if len(w) > 1 && w[len(w)-1] == 's' {
		return w[:len(w)-1]
	}
	return w
}

// credentialStems are lower-case fragments every credential name contains.
var credentialStems = []string{
	"pass", "pwd", "token", "key", "secret", "auth", "bearer", "sess", "sid", "sign", "cred", "cookie",
	"otp",
}

// maxCredentialName bounds the part of a name that is read when looking for
// a credential word in it.
const maxCredentialName = 256

// mayNameCredential is a cheap test that rules out names holding no
// credential stem. A name with non-ASCII letters takes the full test, since
// case folding can turn one of them into an ASCII letter.
func mayNameCredential(name string) bool {
	if len(name) > maxCredentialName {
		return true
	}
	var buf [maxCredentialName]byte
	lower := buf[:len(name)]
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= utf8RuneSelf {
			return true
		}
		if 'A' <= c && c <= 'Z' {
			c += 'a' - 'A'
		}
		lower[i] = c
	}
	return containsAny(string(lower), credentialStems)
}

const utf8RuneSelf = 0x80

// containsAny reports whether s contains any of subs.
func containsAny(s string, subs []string) bool {
	for _, sub := range subs {
		if strings.Contains(s, sub) {
			return true
		}
	}
	return false
}

// containerKeyWords name a group of credentials rather than one secret:
// under {"credentials": {"user": .., "password": ..}} only the members that
// are themselves secrets are masked, so the rest of the context survives.
var containerKeyWords = map[string]bool{
	"credential": true, "credentials": true, "auth": true, "session": true,
}

func containerKey(name string) bool {
	words := keyWords(name)
	return len(words) > 0 && containerKeyWords[singular(words[len(words)-1])]
}

func describesSecret(words []string, next int) bool {
	return next < len(words) && keyMetadataWords[words[next]]
}

// keyWords splits a snake_case, kebab-case, dotted or camelCase name into
// lower-case words; an acronym ends where the next word begins (APIKey is
// api, key).
func keyWords(name string) []string {
	var words []string
	var current []rune
	flush := func() {
		if len(current) > 0 {
			words = append(words, strings.ToLower(string(current)))
			current = current[:0]
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsUpper(r) && len(current) > 0 {
			previous := current[len(current)-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if !unicode.IsUpper(previous) || nextLower {
				flush()
			}
		}
		current = append(current, r)
	}
	flush()
	return words
}

// maxJSONKeyGap bounds the whitespace read between a JSON key and its colon.
const maxJSONKeyGap = 16

// redactJSONCredentials replaces the value of every JSON member whose key is
// a credential with "***": strings, scalars, and whole arrays or objects,
// nesting included.
func redactJSONCredentials(s string) string {
	var b strings.Builder
	last := 0
	for i := 0; i < len(s); {
		j := strings.IndexByte(s[i:], ':')
		if j < 0 {
			break
		}
		colon := i + j
		i = colon + 1
		keyStart, keyEnd, ok := jsonKeyBefore(s, colon, last)
		if !ok {
			continue
		}
		key := s[keyStart:keyEnd]
		valueStart := skipJSONSpace(s, colon+1)
		if valueStart >= len(s) || !credentialKey(key) {
			continue
		}
		valueEnd, masked := 0, true
		if s[valueStart] == '{' || s[valueStart] == '[' {
			valueEnd, masked = structuredValueEnd(s, valueStart, key, false)
		} else {
			valueEnd = jsonScalarEnd(s, valueStart)
		}
		if !masked || valueEnd == valueStart || keepsValue(key, s[valueStart:valueEnd]) {
			continue
		}
		b.WriteString(s[last : keyStart-1])
		b.WriteString(`"`)
		b.WriteString(key)
		b.WriteString(`":"***"`)
		last, i = valueEnd, valueEnd
	}
	if last == 0 {
		return s
	}
	b.WriteString(s[last:])
	return b.String()
}

// jsonKeyBefore finds the quoted key that ends before the colon at colon,
// looking no further back than floor.
func jsonKeyBefore(s string, colon, floor int) (start, end int, ok bool) {
	q := colon - 1
	for q >= floor && colon-q <= maxJSONKeyGap && isJSONSpace(s[q]) {
		q--
	}
	if q < floor || s[q] != '"' || (q > 0 && s[q-1] == '\\') {
		return 0, 0, false
	}
	limit := q - maxCredentialName - 1
	if limit < floor {
		limit = floor
	}
	for open := q - 1; open >= limit; open-- {
		if s[open] == '"' && (open == 0 || s[open-1] != '\\') {
			return open + 1, q, open+1 < q
		}
	}
	return 0, 0, false
}

func skipJSONSpace(s string, i int) int {
	for i < len(s) && isJSONSpace(s[i]) {
		i++
	}
	return i
}

func isJSONSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

// jsonScalarEnd returns the index just past the JSON string, number or
// literal starting at i, or len(s) when it runs off the end of the text.
func jsonScalarEnd(s string, i int) int {
	switch s[i] {
	case '"':
		return jsonStringEnd(s, i)
	default:
		j := i
		for j < len(s) && !strings.ContainsRune(" \t\r\n,}]\"{[", rune(s[j])) {
			j++
		}
		return j
	}
}

// structuredValueEnd returns the end of the array or object that opens at
// i under the credential key key, and whether it is masked: a container
// key's object is not, nor an array holding objects, since the members of
// those are judged by their own keys; any other array or object is, whole.
func structuredValueEnd(s string, i int, key string, escaped bool) (int, bool) {
	if !containerKey(key) {
		return bracketedEnd(s, i, escaped, false)
	}
	if s[i] == '{' {
		return i, false
	}
	return bracketedEnd(s, i, escaped, true)
}

// bracketedEnd returns the index just past the array or object opening at
// i, or len(s) when the value runs off the end of the text. In escaped JSON
// strings are \"-quoted, and a bare quote closes the string the JSON sits
// in, so it ends the value too. With stopAtObject, an object inside the
// value stops the scan and ok is false.
func bracketedEnd(s string, i int, escaped, stopAtObject bool) (end int, ok bool) {
	depth := 0
	for j := i; j < len(s); j++ {
		switch c := s[j]; {
		case !escaped && c == '"':
			j = jsonStringEnd(s, j) - 1
		case escaped && c == '\\' && j+1 < len(s) && s[j+1] == '"':
			j = escapedStringEnd(s, j) - 1
		case escaped && c == '"':
			return j, true
		case c == '{' && stopAtObject:
			return j, false
		case c == '[' || c == '{':
			depth++
		case c == ']' || c == '}':
			depth--
			if depth == 0 {
				return j + 1, true
			}
		}
	}
	return len(s), true
}

// jsonStringEnd returns the index just past the string literal opening at i.
func jsonStringEnd(s string, i int) int {
	for j := i + 1; j < len(s); j++ {
		switch s[j] {
		case '\\':
			j++
		case '"':
			return j + 1
		}
	}
	return len(s)
}
