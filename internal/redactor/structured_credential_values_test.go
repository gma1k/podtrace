package redactor

import (
	"strings"
	"testing"
)

func TestScalarArraysUnderContainerKeysAreMasked(t *testing.T) {
	r := Default()
	for in, want := range map[string]string{
		`{"credentials":["hunter2"]}`:             `{"credentials":"***"}`,
		`{"session":["abcdef0123456789"]}`:        `{"session":"***"}`,
		`{"auth":["bob","hunter2"],"user":"bob"}`: `{"auth":"***","user":"bob"}`,
		`{"auth": [["a"],["b"]]}`:                 `{"auth":"***"}`,
		`{"auth":["cut off`:                       `{"auth":"***"`,
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestContainerArraysOfObjectsAreJudgedMemberByMember(t *testing.T) {
	got := Default().RedactText(`{"credentials":[{"user":"bob","password":"hunter2"}],"sessions":[{"id":"s1"}]}`)
	if strings.Contains(got, "hunter2") {
		t.Fatalf("still leaks: %q", got)
	}
	for _, keep := range []string{`"user":"bob"`, `"password":"***"`, `"sessions":[{`} {
		if !strings.Contains(got, keep) {
			t.Fatalf("got %q, want it to contain %q", got, keep)
		}
	}
}

func TestStructuredValuesInEscapedJSONAreMasked(t *testing.T) {
	r := Default()
	for in, want := range map[string]string{
		`{\"tokens\":[\"ghx_abc\"]}`:                   `{\"tokens\":\"***\"}`,
		`{\"password\":[\"hunter2\"]}`:                 `{\"password\":\"***\"}`,
		`{\"secret\":{\"v\":\"hunter2\"}}`:             `{\"secret\":\"***\"}`,
		`{\"credentials\":[\"hunter2\"]}`:              `{\"credentials\":\"***\"}`,
		`{\"secret\":{\"v\":\"a]}\\\"b\"},\"n\":1}`:    `{\"secret\":\"***\",\"n\":1}`,
		`"msg":"{\"secret\":[\"a\"", "level":"info"`:   `"msg":"{\"secret\":\"***\"", "level":"info"`,
		`{\"secret\":[\"cut off`:                       `{\"secret\":\"***\"`,
		`{\"secret\":[\"never closed`:                  `{\"secret\":\"***\"`,
		`{\"auth\":{\"user\":\"bob\",\"pass\":\"x\"}}`: `{\"auth\":{\"user\":\"bob\",\"pass\":\"***\"}}`,
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestEscapedContainerArraysOfObjectsAreJudgedMemberByMember(t *testing.T) {
	in := `{\"auth\":[{\"user\":\"bob\",\"password\":\"hunter2\"}]}`
	got := Default().RedactText(in)
	if strings.Contains(got, "hunter2") || !strings.Contains(got, `\"user\":\"bob\"`) {
		t.Fatalf("got %q", got)
	}
}

func TestStructuredValuesUnderOtherKeysAreKept(t *testing.T) {
	r := Default()
	for _, in := range []string{
		`{"roles":["admin"],"meta":{"k":"v"}}`,
		`{\"roles\":[\"admin\"],\"meta\":{\"k\":\"v\"}}`,
		`{\"tokens\": 12,\"roles\":[\"admin\"]}`,
	} {
		if got := r.RedactText(in); got != in {
			t.Errorf("RedactText(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestEscapedStringEndOfAnUnquotedOpening(t *testing.T) {
	if got := escapedStringEnd(`\"abc"x`, 0); got != 2 {
		t.Fatalf("escapedStringEnd = %d, want just past the opening quote", got)
	}
}
