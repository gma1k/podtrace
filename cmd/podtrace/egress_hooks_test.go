package main

import (
	"errors"
	"testing"

	"go.opentelemetry.io/otel"
)

type countingOTelHandler struct{ calls int }

func (h *countingOTelHandler) Handle(error) { h.calls++ }

func TestEgressHooksReplaceTheOTelErrorHandler(t *testing.T) {
	stand := &countingOTelHandler{}
	otel.SetErrorHandler(stand)
	installEgressHooks()
	otel.Handle(errors.New("traces export: connection refused"))
	if stand.calls != 0 {
		t.Fatal("the OpenTelemetry SDK still reports through the handler set before the hooks")
	}
}
