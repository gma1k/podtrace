package redactor

import (
	"strings"
	"testing"
)

func TestDefaultRules_PluralCredentialKeys(t *testing.T) {
	cases := []struct {
		name     string
		in       string
		survives string
	}{
		{"json plural string", `{"passwords":"hunter2"}`, `"passwords":"***"`},
		{"json plural array", `{"tokens":["ghx_hunter2"]}`, `"tokens":"***"`},
		{"json plural object", `{"secrets":{"db":"hunter2"}}`, `"secrets":"***"`},
		{"json plural pair", `{"apiKeys":["hunter2"]}`, `"apiKeys":"***"`},
		{"json plural compound", `{"db_passwords":"hunter2"}`, `"db_passwords":"***"`},
		{"kv plural", `tokens=hunter2`, `tokens=***`},
		{"kv plural encoded", `api_keys%3Dhunter2`, `api_keys=***`},
		{"flag plural", `app --passwords hunter2`, `--passwords ***`},
		{"xml plural", `<passwords>hunter2</passwords>`, `<passwords>***</passwords>`},
		{"yaml plural", `secrets: hunter2`, `secrets: ***`},
		{"escaped json plural", `"{\"tokens\":\"hunter2\"}"`, `\"tokens\":\"***\"`},
		{"json key with a space", `{"db password":"hunter2"}`, `"db password":"***"`},
		{"json long prefix", `{"` + strings.Repeat("a", 80) + `_password":"hunter2"}`, `_password":"***"`},
		{"xml long prefix", `<` + strings.Repeat("a", 80) + `_password>hunter2</x>`, `_password>***`},
		{"yaml long prefix", strings.Repeat("a", 80) + `_password: hunter2`, `_password: ***`},
		{"flag long prefix", `--` + strings.Repeat("a", 80) + `-password hunter2`, `-password ***`},
		{"yaml dash prefix", ` -auth: hunter2`, `-auth: ***`},
		{"yaml quoted", `'password': hunter2`, `'password': ***`},
		{"cookie mid-line", `x; Cookie: sid=hunter2`, `Cookie: ***`},
	}
	r := Default()
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := r.RedactText(c.in)
			if strings.Contains(got, "hunter") {
				t.Errorf("still leaks: %q", got)
			}
			if !strings.Contains(got, c.survives) {
				t.Errorf("got %q, want it to contain %q", got, c.survives)
			}
		})
	}
}

func TestDefaultRules_PluralKeysHoldingACountAreKept(t *testing.T) {
	r := Default()
	for _, in := range []string{
		`{"prompt_tokens":12,"completion_tokens":7,"total_tokens":19}`,
		`{"max_tokens": 1024}`,
		`tokens=12`,
		`passwords: 3`,
		`<tokens>12</tokens>`,
		`--tokens 1e3`,
		`"{\"tokens\":12}"`,
	} {
		if got := r.RedactText(in); got != in {
			t.Errorf("RedactText(%q) = %q, want unchanged", in, got)
		}
	}
	for in, want := range map[string]string{
		`{"password":1234}`: `{"password":"***"}`,
		`password=1234`:     `password=***`,
		`pin: 1234`:         `pin: 1234`,
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestDefaultRules_TokenFormatsInsideAssignmentsAreMaskedWhole(t *testing.T) {
	r := Default()
	for in, want := range map[string]string{
		`auth=Bearer hunter2`:   `auth=*** ***`,
		`token=Basic aHVudGVy`:  `token=*** ***`,
		`?sig=Bearer hunter2`:   `?sig=*** ***`,
		`password=Bearer x.y.z`: `password=*** ***`,
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCredentialKeyKind(t *testing.T) {
	for name, want := range map[string]keyKind{
		"password":         singularCredential,
		"credentials":      singularCredential,
		"passwords":        pluralCredential,
		"apiKeys":          pluralCredential,
		"db_passwords":     pluralCredential,
		"passwordsAndKeys": pluralCredential,
		"dbPassword":       singularCredential,
		"secretNames":      notCredential,
		"tokenizer":        notCredential,
		"author":           notCredential,
		"":                 notCredential,
		"x":                notCredential,
		"to\u212aen":       singularCredential,
		strings.Repeat("a", maxCredentialName) + "_password": singularCredential,
	} {
		if got := credentialKeyKind(name); got != want {
			t.Errorf("credentialKeyKind(%q) = %d, want %d", name, got, want)
		}
	}
}

func TestContainerKeysIncludeTheirPlurals(t *testing.T) {
	r := Default()
	in := `{"sessions":[{"user":"bob","token":"hunter2"}]}`
	got := r.RedactText(in)
	if strings.Contains(got, "hunter2") || !strings.Contains(got, `"user":"bob"`) {
		t.Fatalf("RedactText(%q) = %q, want the members masked and the context kept", in, got)
	}
}

func TestCredentialNameSuffix(t *testing.T) {
	for text, want := range map[string]keyKind{
		"password":      singularCredential,
		"db_TOKEN":      singularCredential,
		"x.api-key":     singularCredential,
		"apikeys":       pluralCredential,
		"credentials":   singularCredential,
		"keys":          notCredential,
		"s":             notCredential,
		"":              notCredential,
		"pa\u017fsword": singularCredential,
	} {
		if got := credentialNameSuffix(text); got != want {
			t.Errorf("credentialNameSuffix(%q) = %d, want %d", text, got, want)
		}
	}
}

func TestExpandNamesListsEverySpelling(t *testing.T) {
	got := strings.Join(expandNames(`a\.b|c[_-]?d|es?`), ",")
	if got != "a.b,c_d,c-d,cd,es,e" {
		t.Fatalf("expandNames = %s", got)
	}
}
