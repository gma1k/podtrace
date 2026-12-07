package exporter

import (
	"errors"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// grpcStatusError is an OTLP/gRPC answer that, like an HTTP 500, may be
// caused by one payload rather than by the collector as a whole.
type grpcStatusError struct {
	code codes.Code
	err  error
}

func (e *grpcStatusError) Error() string { return e.err.Error() }

func (e *grpcStatusError) Unwrap() error { return e.err }

// classifyGRPCError sorts a gRPC status the way statusError sorts HTTP
// statuses: requests the collector will refuse again are permanent,
// Internal and Unknown may be caused by one payload and are isolated, and
// the rest (Unavailable, ResourceExhausted, DeadlineExceeded, ...) are
// retried as a whole.
func classifyGRPCError(err error) error {
	st, ok := status.FromError(err)
	if !ok {
		return err
	}
	switch st.Code() {
	case codes.InvalidArgument, codes.NotFound, codes.AlreadyExists, codes.PermissionDenied,
		codes.FailedPrecondition, codes.Unimplemented, codes.Unauthenticated:
		return permanent(err)
	case codes.Internal, codes.Unknown:
		return &grpcStatusError{code: st.Code(), err: err}
	}
	return err
}

func isGRPCServerError(err error) bool {
	var g *grpcStatusError
	return errors.As(err, &g)
}
