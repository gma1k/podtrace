package context

import "testing"

func TestB3SamplingDecision(t *testing.T) {
	cases := []struct {
		name    string
		headers map[string]string
		sampled bool
	}{
		{"deferred", map[string]string{}, true},
		{"sampled", map[string]string{"x-b3-sampled": "1"}, true},
		{"sampled true", map[string]string{"x-b3-sampled": "true"}, true},
		{"declined", map[string]string{"x-b3-sampled": "0"}, false},
		{"declined false", map[string]string{"x-b3-sampled": "false"}, false},
		{"declined upper case", map[string]string{"x-b3-sampled": "FALSE"}, false},
		{"debug overrides decline", map[string]string{"x-b3-sampled": "0", "x-b3-flags": "1"}, true},
		{"unknown value defers", map[string]string{"x-b3-sampled": "maybe"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			headers := map[string]string{"x-b3-traceid": "463ac35c9f6413ad48485a3953bb6124", "x-b3-spanid": "a2fb4a1d1a96d312"}
			for k, v := range c.headers {
				headers[k] = v
			}
			tc := ParseB3TraceContext(headers)
			if tc == nil {
				t.Fatal("no trace context parsed")
			}
			if tc.IsSampled() != c.sampled {
				t.Fatalf("IsSampled() = %v, want %v", tc.IsSampled(), c.sampled)
			}
		})
	}
}
