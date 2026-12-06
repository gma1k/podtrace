package config

import (
	"testing"
)

func TestFloatKnobsRefuseNaNAndInfinities(t *testing.T) {
	for _, value := range []string{"NaN", "nan", "Inf", "+Inf", "-Inf", "infinity"} {
		t.Setenv("PODTRACE_TEST_FLOAT", value)
		if got := getFloatEnvInRange("PODTRACE_TEST_FLOAT", 0.5, 0, 1); got != 0.5 {
			t.Errorf("%s: ranged knob = %v, want the default", value, got)
		}
		if got := getPositiveFloatEnvOrDefault("PODTRACE_TEST_FLOAT", 7); got != 7 {
			t.Errorf("%s: positive knob = %v, want the default", value, got)
		}
		if got := getFloatEnvOrDefault("PODTRACE_TEST_FLOAT", 5); got != 5 {
			t.Errorf("%s: non-negative knob = %v, want the default", value, got)
		}
		if _, ok := ParseNonNegativeFloat(value); ok {
			t.Errorf("%s: ParseNonNegativeFloat accepted it", value)
		}
	}
}

func TestFiniteFloatKnobsAreStillAccepted(t *testing.T) {
	t.Setenv("PODTRACE_TEST_FLOAT", "0.25")
	if got := getFloatEnvInRange("PODTRACE_TEST_FLOAT", 0.5, 0, 1); got != 0.25 {
		t.Errorf("ranged knob = %v, want 0.25", got)
	}
	if got := getPositiveFloatEnvOrDefault("PODTRACE_TEST_FLOAT", 7); got != 0.25 {
		t.Errorf("positive knob = %v, want 0.25", got)
	}
	if got := getFloatEnvOrDefault("PODTRACE_TEST_FLOAT", 5); got != 0.25 {
		t.Errorf("non-negative knob = %v, want 0.25", got)
	}
	if _, err := parseFiniteFloat("1e400"); err == nil {
		t.Error("an overflowing value was accepted")
	}
}
