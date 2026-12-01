package redactor

import "testing"

func TestScannersHandleSpacingAndMalformedShapes(t *testing.T) {
	r := Default()
	for in, want := range map[string]string{
		`{"password" : "hunter2"}`:           `{"password":"***"}`,
		`password : hunter2`:                 `password: ***`,
		`password: ,next`:                    `password: ,next`,
		`"{\"password\" : \"hunter2\"}"`:     `"{\"password\":\"***\"}"`,
		`"{\"password\":,}"`:                 `"{\"password\":,}"`,
		` password\":\"hunter2\"`:            ` password\":\"hunter2\"`,
		`<password!x>hunter2</password>`:     `<password!x>hunter2</password>`,
		`<password a <b>hunter2</b>`:         `<password a <b>hunter2</b>`,
		`<password a="1">hunter2</password>`: `<password a="1">***</password>`,
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCountValue(t *testing.T) {
	for v, want := range map[string]bool{"": false, "12": true, "-1.5e3": true, "12a": false} {
		if got := countValue(v); got != want {
			t.Errorf("countValue(%q) = %v, want %v", v, got, want)
		}
	}
}
