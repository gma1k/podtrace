package redactor

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/events"
)

// Rule describes one PII redaction pattern applied to event string fields.
type Rule struct {
	Name      string
	Pattern   *regexp.Regexp
	Replace   string
	Validate  func(match string) bool
	Transform func(s string) string

	prefilter func(folded string) bool
}

// ruleSpec is the JSON shape of a custom rule as carried in the
// PODTRACE_REDACT_CUSTOM_RULES env var.
type ruleSpec struct {
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
	Replace string `json:"replace"`
}

// Redactor applies a list of Rules to event Target and Details fields in-place.
type Redactor struct {
	rules          []Rule
	redactDNSNames bool
}

// Default returns a Redactor with built-in rules for common PII patterns.
func Default() *Redactor {
	return &Redactor{
		rules:          defaultRules(),
		redactDNSNames: config.RedactDNSNames(),
	}
}

// New creates a Redactor with the provided rules.
func New(rules []Rule) *Redactor {
	return &Redactor{rules: rules}
}

// DefaultWithCustomRules returns a Redactor with the built-in rules plus any
// custom rules parsed from jsonSpec (a JSON array of {name,pattern,replace}).
func DefaultWithCustomRules(jsonSpec string) (*Redactor, error) {
	r := Default()
	if jsonSpec == "" {
		return r, nil
	}
	extra, err := ParseRules(jsonSpec)
	r.rules = append(r.rules, extra...)
	return r, err
}

// ParseRules compiles a JSON array of custom rules into Rules.
func ParseRules(jsonSpec string) ([]Rule, error) {
	var specs []ruleSpec
	if err := json.Unmarshal([]byte(jsonSpec), &specs); err != nil {
		return nil, fmt.Errorf("redactor: parse custom rules: %w", err)
	}
	rules := make([]Rule, 0, len(specs))
	var firstErr error
	for i, s := range specs {
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			if firstErr == nil {
				name := s.Name
				if name == "" {
					name = fmt.Sprintf("#%d", i)
				}
				firstErr = fmt.Errorf("redactor: rule %q has invalid pattern: %w", name, err)
			}
			continue
		}
		rules = append(rules, Rule{Name: s.Name, Pattern: re, Replace: s.Replace})
	}
	return rules, firstErr
}

// Redact modifies e.Target and e.Details in-place, applying all rules.
func (r *Redactor) Redact(e *events.Event) {
	if e == nil {
		return
	}
	if r.redactDNSNames {
		switch e.Type {
		case events.EventDNS, events.EventDNSQuery:
			e.Target = "[redacted]"
			if e.Details != "" {
				e.Details = "[redacted]"
			}
		case events.EventConnect:
			if e.Details != "" {
				e.Details = "[redacted]"
			}
		case events.EventHTTP3:
			e.Details = redactSNI(e.Details)
		}
	}
	if e.Type == events.EventRedisCmd {
		e.Details = redactRedisAuth(e.Details)
	}
	e.Target = r.applyRules(e.Target)
	e.Details = r.applyRules(e.Details)
	e.TraceState = r.applyRules(e.TraceState)
}

func (r *Redactor) RedactText(s string) string {
	return r.applyRules(s)
}

// applyRules runs every rule over s. A rule without Validate uses a straight
// regex replace (with $-group expansion).
func (r *Redactor) applyRules(s string) string {
	folded, foldedValid := "", false
	for _, rule := range r.rules {
		if rule.prefilter != nil {
			if !foldedValid {
				folded, foldedValid = foldCase(s), true
			}
			if !rule.prefilter(folded) {
				continue
			}
		}
		if out := applyRule(rule, s); out != s {
			s, foldedValid = out, false
		}
	}
	return s
}

func applyRule(rule Rule, s string) string {
	if rule.Transform != nil {
		return rule.Transform(s)
	}
	if rule.Validate == nil {
		return rule.Pattern.ReplaceAllString(s, rule.Replace)
	}
	return rule.Pattern.ReplaceAllStringFunc(s, func(m string) string {
		if !rule.Validate(m) {
			return m
		}
		idx := rule.Pattern.FindStringSubmatchIndex(m)
		return string(rule.Pattern.ExpandString(nil, rule.Replace, m, idx))
	})
}

// foldCase lower-cases s the way the rules' case-insensitive matching
// folds it, so a prefilter never rules out text a rule would match.
func foldCase(s string) string {
	for i := 0; i < len(s); i++ {
		if s[i] >= utf8RuneSelf {
			return strings.ReplaceAll(strings.ToLower(s), "\u017f", "s")
		}
	}
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}

// anyOf returns a prefilter that passes text holding any of subs.
func anyOf(subs ...string) func(string) bool {
	return func(folded string) bool { return containsAny(folded, subs) }
}

// allOf returns a prefilter that passes text every one of filters passes.
func allOf(filters ...func(string) bool) func(string) bool {
	return func(folded string) bool {
		for _, f := range filters {
			if !f(folded) {
				return false
			}
		}
		return true
	}
}

// namesCredential passes text holding a credential stem.
var namesCredential = anyOf(credentialStems...)

// minCardDigits is the fewest digits a card number has.
const minCardDigits = 13

// holdsCardDigits passes text with at least as many digits as a card number.
func holdsCardDigits(folded string) bool {
	n := 0
	for i := 0; i < len(folded); i++ {
		if c := folded[i]; c >= '0' && c <= '9' {
			if n++; n >= minCardDigits {
				return true
			}
		}
	}
	return false
}

// luhnValid reports whether the digits in s form a Luhn-valid sequence of a
// plausible card length (13–19 digits).
func luhnValid(s string) bool {
	digits := make([]int, 0, len(s))
	for _, c := range s {
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	sum := 0
	double := false
	for i := len(digits) - 1; i >= 0; i-- {
		d := digits[i]
		if double {
			if d *= 2; d > 9 {
				d -= 9
			}
		}
		sum += d
		double = !double
	}
	return sum%10 == 0
}

// credentialKeyNames is the single source of truth for the key names whose
// values are treated as secrets, shared by the key=value, JSON, and YAML
// rules so coverage cannot drift between formats.
const credentialKeyNames = `password|passwd|pwd|passcode|token|api[_-]?key|apikey|secret|access[_-]?key|` +
	`authorization|auth|bearer|session[_-]?id|jsessionid|phpsessid|asp\.net_sessionid|session|sid|` +
	`csrf[_-]?token|xsrf[_-]?token|refresh[_-]?token|id[_-]?token|` +
	`private[_-]?key|client[_-]?key|passphrase|signature|credentials?`

// sensitiveHeaderNames are HTTP header names whose entire value is a
// credential (or a cookie jar of them).
const sensitiveHeaderNames = `cookie|set-cookie|authorization|proxy-authorization|` +
	`www-authenticate|proxy-authenticate|` +
	`x-auth-token|x-api-key|x-csrf-token|x-xsrf-token`

// Captured payloads are prefixes BPF cut at a fixed size, so a secret's
// closing quote may never have been captured. Each quoted-value alternative
// therefore runs to its closing quote or, failing that, to the end of the
// text: a cut-off secret is masked whole, never left behind.
const (
	doubleQuotedValue = `"(?:[^"\\]|\\.)*(?:"|\\?$)`
	singleQuotedValue = `'[^']*(?:'|$)`
)

var (
	redisAuthCommand = regexp.MustCompile(`(?im)^([ \t]*(?:AUTH|HELLO[ \t]+\S+[ \t]+AUTH|CONFIG[ \t]+SET[ \t]+(?:requirepass|masterauth)))[ \t]+\S.*$`)
)

// redactRedisAuth masks the arguments of the Redis commands that carry a
// password.
func redactRedisAuth(s string) string {
	return redisAuthCommand.ReplaceAllString(s, "${1} ***")
}

func defaultRules() []Rule {
	return []Rule{
		{
			Name:      "private_key_block",
			Pattern:   regexp.MustCompile(`-----BEGIN ([A-Z0-9 ]*)PRIVATE KEY-----(?s:.*?)(?:-----END [A-Z0-9 ]*PRIVATE KEY-----|$)`),
			Replace:   "-----BEGIN ${1}PRIVATE KEY-----***-----END ${1}PRIVATE KEY-----",
			prefilter: anyOf("-----begin "),
		},
		{
			Name:      "sensitive_headers",
			Pattern:   regexp.MustCompile(`(?im)^(` + sensitiveHeaderNames + `)[ \t]*:[ \t]*.+$`),
			Replace:   "${1}: ***",
			prefilter: allOf(anyOf(":"), anyOf("cookie", "authoriz", "authentic", "x-auth-token", "x-api-key", "x-csrf-token", "x-xsrf-token")),
		},
		{
			Name:      "bearer_token",
			Pattern:   regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._~+/\-]+=*`),
			Replace:   "Bearer ***",
			prefilter: anyOf("bearer"),
		},
		{
			Name:      "basic_auth",
			Pattern:   regexp.MustCompile(`(?i)Basic\s+[A-Za-z0-9+/]+=*`),
			Replace:   "Basic ***",
			prefilter: anyOf("basic"),
		},
		{
			Name:      "credential_kv",
			Transform: redactCredentialAssignments,
			prefilter: allOf(anyOf("=", "%3d"), namesCredential),
		},
		{
			Name:      "credential_query_param",
			Pattern:   regexp.MustCompile(`(?i)((?:[?&]|%3F|%26)(?:sig|key|code))(=|%3D)[^\s&#;,"'<>]+`),
			Replace:   "${1}${2}***",
			prefilter: anyOf("sig", "key", "code"),
		},
		{
			Name:      "google_api_key",
			Pattern:   regexp.MustCompile(`AIza[0-9A-Za-z_\-]{35}`),
			Replace:   "AIza***",
			prefilter: anyOf("aiza"),
		},
		{
			Name:      "url_userinfo",
			Pattern:   regexp.MustCompile(`(?i)([a-z][a-z0-9+.\-]*://)[^/@\s]+@`),
			Replace:   "${1}***@",
			prefilter: allOf(anyOf("://"), anyOf("@")),
		},
		{
			Name:      "jwt",
			Pattern:   regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*`),
			Replace:   "eyJ***",
			prefilter: anyOf("eyj"),
		},
		{
			Name:      "aws_access_key_id",
			Pattern:   regexp.MustCompile(`\b(AKIA|ASIA)[0-9A-Z]{12,124}\b`),
			Replace:   "${1}***",
			prefilter: anyOf("akia", "asia"),
		},
		{
			Name:      "github_token",
			Pattern:   regexp.MustCompile(`\b(gh[pousr]_|github_pat_)[A-Za-z0-9_]{22,255}\b`),
			Replace:   "${1}***",
			prefilter: anyOf("ghp_", "gho_", "ghu_", "ghs_", "ghr_", "github_pat_"),
		},
		{
			Name:      "slack_token",
			Pattern:   regexp.MustCompile(`\b(xox[abposr]-)[A-Za-z0-9-]{10,}`),
			Replace:   "${1}***",
			prefilter: anyOf("xox"),
		},
		{
			Name:      "stripe_key",
			Pattern:   regexp.MustCompile(`\b([rs]k_(?:live|test)_)[A-Za-z0-9]{10,}`),
			Replace:   "${1}***",
			prefilter: anyOf("k_live_", "k_test_"),
		},
		{
			Name:      "credential_json",
			Transform: redactJSONCredentials,
			prefilter: allOf(anyOf(`"`), anyOf(":"), namesCredential),
		},
		{
			Name:      "credential_escaped_json",
			Transform: redactEscapedJSONCredentials,
			prefilter: allOf(anyOf(`\"`), namesCredential),
		},
		{
			Name:      "credential_yaml",
			Transform: redactYAMLCredentials,
			prefilter: allOf(anyOf(":"), namesCredential),
		},
		{
			Name:      "credential_xml",
			Transform: redactXMLCredentials,
			prefilter: allOf(anyOf("<"), namesCredential),
		},
		{
			Name:      "credential_flag",
			Transform: redactFlagCredentials,
			prefilter: allOf(anyOf("-"), namesCredential),
		},
		{
			Name:      "email",
			Pattern:   regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`),
			Replace:   "***@***",
			prefilter: anyOf("@"),
		},
		{
			Name:      "credit_card",
			Pattern:   regexp.MustCompile(`\b\d(?:[ -]?\d){12,18}\b`),
			Replace:   "****-****-****-****",
			Validate:  luhnValid,
			prefilter: holdsCardDigits,
		},
	}
}

// redactSNI blanks the server name of a QUIC connection event ("sni: <host>
// alpn: <protocols>"), keeping the ALPN, which names no host.
func redactSNI(details string) string {
	const sniPrefix, alpnMarker = "sni: ", " alpn: "
	if !strings.HasPrefix(details, sniPrefix) {
		return details
	}
	redacted := sniPrefix + "[redacted]"
	if i := strings.Index(details, alpnMarker); i >= 0 {
		redacted += details[i:]
	}
	return redacted
}
