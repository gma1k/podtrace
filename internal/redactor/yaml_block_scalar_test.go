package redactor

import "testing"

func TestYAMLBlockScalarsUnderCredentialKeysAreMasked(t *testing.T) {
	r := Default()
	for in, want := range map[string]string{
		"password: |\n  hunter2":                                        "password: ***",
		"password: >-\n  hunter2\n  more\nuser: bob":                    "password: ***\nuser: bob",
		"db:\n  password: |2+  # note\n    l1\n\n    l2\n  user: bob\n": "db:\n  password: ***\n  user: bob\n",
		"- password: |\n    x\n  user: bob":                             "- password: ***\n  user: bob",
		"'password': >\n   s1\n":                                        "'password': ***\n",
		"password: |\r\n  hunter2\r\nuser: bob":                         "password: ***\nuser: bob",
		"password: |\nuser: bob":                                        "password: ***\nuser: bob",
		"password: | # note to the end":                                 "password: ***",
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestYAMLBlockScalarsUnderOtherKeysAreKept(t *testing.T) {
	for _, in := range []string{"script: |\n  echo password\n", "password_policy: |\n  min 8\n"} {
		if got := Default().RedactText(in); got != in {
			t.Errorf("RedactText(%q) = %q, want unchanged", in, got)
		}
	}
}

func TestYAMLBlockIndicator(t *testing.T) {
	for v, want := range map[string]bool{
		"|": true, ">": true, "|-": true, ">+": true, "|2": true, "|2-": true, ">-9": true,
		"": false, "x": false, "|x": false, "|0": false, "|--": false, "|22": false, "|2-+": false,
	} {
		if got := yamlBlockIndicator(v); got != want {
			t.Errorf("yamlBlockIndicator(%q) = %v, want %v", v, got, want)
		}
	}
}
