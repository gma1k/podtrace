package redactor

import (
	"strings"
	"testing"
)

func TestShortCredentialNamesAreMasked(t *testing.T) {
	r := Default()
	for in, want := range map[string]string{
		`{"pass":"hunter2"}`:              `{"pass":"***"}`,
		`pass=hunter2`:                    `pass=***`,
		`{"user":"bob","pass":"hunter2"}`: `{"user":"bob","pass":"***"}`,
		`GET /login?user=bob&db_pass=h2`:  `GET /login?user=bob&db_pass=***`,
		`PASS%3Dhunter2`:                  `PASS=***`,
		`{"userPass":"hunter2"}`:          `{"userPass":"***"}`,
		`pass: hunter2`:                   `pass: ***`,
		`<pass>hunter2</pass>`:            `<pass>***</pass>`,
		`app --pass hunter2`:              `app --pass ***`,
		`{"otp":"123456"}`:                `{"otp":"***"}`,
		`otp=123456`:                      `otp=***`,
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestWordsThatOnlyContainAShortCredentialNameAreKept(t *testing.T) {
	r := Default()
	for _, in := range []string{
		`bypass=1`,
		`compass=north`,
		`{"passthrough":"yes"}`,
		`pass_through: true`,
		`{"footprint":"small"}`,
		`{"passes": 3}`,
		`otp_enabled=true`,
	} {
		if got := r.RedactText(in); got != in {
			t.Errorf("RedactText(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestLastWordKind(t *testing.T) {
	for name, want := range map[string]keyKind{
		"pass": singularCredential, "dbPass": singularCredential, "otps": pluralCredential,
		"bypass": notCredential, "pass_through": notCredential, "": notCredential,
	} {
		if got := lastWordKind(keyWords(name)); got != want {
			t.Errorf("lastWordKind(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestASingularShortNameOutranksAPluralWord(t *testing.T) {
	if got := credentialKeyKind("tokens_pass"); got != singularCredential {
		t.Fatalf("credentialKeyKind = %v, want singular", got)
	}
	if got := credentialKeyKind("token_otps"); got != singularCredential {
		t.Fatalf("credentialKeyKind = %v, want singular", got)
	}
	if got := credentialKeyKind("tokens_otps"); got != pluralCredential {
		t.Fatalf("credentialKeyKind = %v, want plural", got)
	}
	if !strings.Contains(Default().RedactText(`{"tokens_pass":3}`), `"***"`) {
		t.Fatal("a singular short name must mask a number")
	}
}
