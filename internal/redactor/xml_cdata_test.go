package redactor

import "testing"

func TestCDATAIsTheTextOfACredentialElement(t *testing.T) {
	r := Default()
	for in, want := range map[string]string{
		`<password><![CDATA[hunter2]]></password>`:                `<password>***</password>`,
		"<password>\n  <![CDATA[hunter2]]>\n</password>":          `<password>***</password>`,
		`<pwd><![CDATA[a]]><![CDATA[b]]></pwd><user>bob</user>`:   `<pwd>***</pwd><user>bob</user>`,
		`<soap:apiKey><![CDATA[k]]]]><![CDATA[>]]></soap:apiKey>`: `<soap:apiKey>***</soap:apiKey>`,
		`<token><![CDATA[cut off`:                                 `<token>***`,
		`<user><![CDATA[bob]]></user>`:                            `<user><![CDATA[bob]]></user>`,
		`<password><child>x</child></password>`:                   `<password><child>x</child></password>`,
	} {
		if got := r.RedactText(in); got != want {
			t.Errorf("RedactText(%q) = %q, want %q", in, got, want)
		}
	}
}
