package bpftest

import (
	"fmt"
	"testing"
)

type recorder struct {
	testing.TB
	skipped, failed string
}

func (r *recorder) Helper() {}

func (r *recorder) Skipf(format string, args ...any) { r.skipped = fmt.Sprintf(format, args...) }

func (r *recorder) Fatalf(format string, args ...any) {
	r.failed = fmt.Sprintf(format, args...)
	panic(r)
}

func run(r *recorder) {
	defer func() {
		if p := recover(); p != nil && p != any(r) {
			panic(p)
		}
	}()
	SkipUnlessRequired(r, "no object at %s", "path")
}

func TestAMissingPrerequisiteSkipsByDefault(t *testing.T) {
	for _, value := range []string{"", "0"} {
		t.Setenv(RequireEnv, value)
		r := &recorder{}
		run(r)
		if r.skipped != "no object at path" || r.failed != "" {
			t.Errorf("%s=%q: skipped %q, failed %q; want a skip", RequireEnv, value, r.skipped, r.failed)
		}
	}
}

func TestAMissingPrerequisiteFailsWhenRequired(t *testing.T) {
	t.Setenv(RequireEnv, "1")
	r := &recorder{}
	run(r)
	if r.failed != RequireEnv+" is set: no object at path" || r.skipped != "" {
		t.Errorf("skipped %q, failed %q; want a failure", r.skipped, r.failed)
	}
}
