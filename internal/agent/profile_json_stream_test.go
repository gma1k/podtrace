package agent

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/gma1k/podtrace/internal/profiling"
)

func encodeProfileDocument(t *testing.T, source profiling.ProfileSource, profiles []profiling.WorkloadProfile, dropped, unjoined uint64) string {
	t.Helper()
	var want bytes.Buffer
	if err := json.NewEncoder(&want).Encode(struct {
		Source   profiling.ProfileSource     `json:"source"`
		Profiles []profiling.WorkloadProfile `json:"profiles"`
		Dropped  uint64                      `json:"droppedSamples"`
		Unjoined uint64                      `json:"unjoinedRequestSamples"`
	}{source, profiles, dropped, unjoined}); err != nil {
		t.Fatal(err)
	}
	return want.String()
}

func TestTheStreamedProfileJSONMatchesOneShotEncoding(t *testing.T) {
	profiles := []profiling.WorkloadProfile{
		{Namespace: "shop", Workload: "checkout", Source: profiling.SourceOnCPU, Samples: 4,
			Frames:       []profiling.FrameCount{{Frame: "main.<handler>&co", Count: 4}},
			SlowRequests: &profiling.RequestProfile{Quantile: 0.99, ThresholdMilliseconds: 2.5, Samples: 4}},
		{Namespace: "shop", Workload: "cart", Source: profiling.SourceOnCPU, Samples: 1},
	}
	for _, tc := range []struct {
		source   profiling.ProfileSource
		profiles []profiling.WorkloadProfile
	}{
		{profiling.SourceOnCPU, profiles},
		{profiling.SourceSchedSwitch, profiles[:1]},
		{profiling.SourceOnCPU, []profiling.WorkloadProfile{}},
	} {
		var got bytes.Buffer
		if err := writeProfileJSON(&got, tc.source, tc.profiles, 3, 7); err != nil {
			t.Fatalf("writeProfileJSON: %v", err)
		}
		if want := encodeProfileDocument(t, tc.source, tc.profiles, 3, 7); got.String() != want {
			t.Errorf("streamed = %s\nwant      %s", got.String(), want)
		}
	}
}

func TestTheProfileEndpointStillServesOneJSONDocument(t *testing.T) {
	p := formatsProfiler()
	rec := getProfile(t, p, "")
	want := encodeProfileDocument(t, p.Source(), p.Snapshot(t.Context()), p.Dropped(), p.Unjoined())
	if rec.Body.String() != want {
		t.Errorf("served = %s\nwant     %s", rec.Body.String(), want)
	}
}

func TestTheStreamedProfileJSONReportsAnUnencodableProfile(t *testing.T) {
	profiles := []profiling.WorkloadProfile{{Namespace: "shop", Workload: "checkout",
		SlowRequests: &profiling.RequestProfile{Quantile: math.NaN()}}}
	var got bytes.Buffer
	if err := writeProfileJSON(&got, profiling.SourceOnCPU, profiles, 0, 0); err == nil {
		t.Fatal("writeProfileJSON accepted a NaN quantile")
	}
}

type failingWriter struct{}

var errProfileSink = errors.New("client went away")

func (failingWriter) Write([]byte) (int, error) { return 0, errProfileSink }

func TestTheStreamedProfileJSONReportsAFailedWrite(t *testing.T) {
	profiles := []profiling.WorkloadProfile{{Namespace: "shop", Workload: strings.Repeat("w", 8<<10)}}
	if err := writeProfileJSON(failingWriter{}, profiling.SourceOnCPU, profiles, 0, 0); !errors.Is(err, errProfileSink) {
		t.Fatalf("writeProfileJSON = %v, want the write error", err)
	}
}
