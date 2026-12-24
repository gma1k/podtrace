package agent

import (
	"context"
	"errors"
	"net/http"
	"sync/atomic"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/log"
)

// ProbeServer exposes /healthz and /readyz on a dedicated port so a
// Kubernetes kubelet can monitor the agent without having to read the
// shared /metrics surface.
//
//   - /healthz is a tripwire: "the agent process is up and its
//     reconcile loop has not stalled". Returns 200 while the writer
//     updates a liveness timestamp within the grace window.
//   - /readyz is stricter: "the agent is ready to route events". This
//     flips true only after the initial informer sync, the first published
//     rule set (a node with no PodTrace publishes an empty one at startup)
//     and the engine's first applied target set; returns 503 before then.
//
// The two are wired separately so slow initial sync does not get the
// DaemonSet pod killed by the liveness probe.
type ProbeServer struct {
	Addr string

	lastHeartbeat atomic.Int64 // UnixNano; updated by Heartbeat()
	readyFlag     atomic.Bool  // set by MarkReady()
	degraded      atomic.Pointer[string]
	stall         time.Duration
}

const minimumStallWindow = 90 * time.Second

// StallWindowFor is how old the heartbeat may get before /healthz reports a
// stall.
func StallWindowFor(reportInterval time.Duration) time.Duration {
	if reportInterval <= 0 {
		reportInterval = DefaultStatusReportInterval
	}
	if w := 3 * reportInterval; w > minimumStallWindow {
		return w
	}
	return minimumStallWindow
}

// NewProbeServer returns a ProbeServer ready to serve /healthz and
// /readyz at addr.
func NewProbeServer(addr string, stallWindow time.Duration) *ProbeServer {
	if stallWindow <= 0 {
		stallWindow = minimumStallWindow
	}
	s := &ProbeServer{Addr: addr, stall: stallWindow}
	s.Heartbeat()
	return s
}

// Heartbeat records a liveness tick.
func (s *ProbeServer) Heartbeat() {
	s.lastHeartbeat.Store(time.Now().UnixNano())
}

// MarkReady toggles /readyz to 200.
func (s *ProbeServer) MarkReady() { s.readyFlag.Store(true) }

// MarkDegraded records that the agent cannot capture, and why.
func (s *ProbeServer) MarkDegraded(reason string) {
	if reason == "" {
		reason = "unknown"
	}
	s.degraded.Store(&reason)
}

// DegradedReason reports why the agent cannot capture, or "" when it can.
func (s *ProbeServer) DegradedReason() string {
	if r := s.degraded.Load(); r != nil {
		return *r
	}
	return ""
}

// MarkUnready is used during shutdown to drain traffic before the pod
// terminates.
func (s *ProbeServer) MarkUnready() { s.readyFlag.Store(false) }

// IsReady is exported so other goroutines (e.g. the status writer
// Ready callback) share the same truth.
func (s *ProbeServer) IsReady() bool {
	return s.readyFlag.Load() && s.degraded.Load() == nil
}

// httpServer builds the probe listener with the same timeouts as the
// metrics server, so idle keep-alive connections are reaped.
func (s *ProbeServer) httpServer() *http.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", s.handleHealthz)
	mux.HandleFunc("/readyz", s.handleReadyz)
	srv := newMetricsServer(mux)
	srv.Addr = s.Addr
	return srv
}

// Run serves the probe endpoints until ctx is done. Returns nil on
// graceful shutdown, otherwise the terminal error from http.ListenAndServe.
func (s *ProbeServer) Run(ctx context.Context) error {
	logger := log.FromContext(ctx).WithName("probes").WithValues("addr", s.Addr)

	srv := s.httpServer()

	shutdownDone := make(chan struct{})
	go func() {
		defer close(shutdownDone)
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()

	logger.Info("starting probe server")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	<-shutdownDone
	return nil
}

func (s *ProbeServer) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	last := time.Unix(0, s.lastHeartbeat.Load())
	if time.Since(last) > s.stall {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("stalled"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

func (s *ProbeServer) handleReadyz(w http.ResponseWriter, _ *http.Request) {
	if reason := s.DegradedReason(); reason != "" {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("degraded: " + reason))
		return
	}
	if !s.readyFlag.Load() {
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("not ready"))
		return
	}
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ready"))
}
