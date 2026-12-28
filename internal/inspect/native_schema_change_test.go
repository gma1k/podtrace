package inspect

import (
	"math"
	"testing"

	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/proto"
)

func atSchema(schema int32, first int32, counts ...int64) *dto.Metric {
	deltas := make([]int64, len(counts))
	var total, previous int64
	for i, c := range counts {
		deltas[i] = c - previous
		previous = c
		total += c
	}
	m := nativeHistogram(uint64(total), 1, 0, []nativeSpan{{first, uint32(len(counts))}}, deltas)
	m.Histogram.Schema = proto.Int32(schema)
	return m
}

func TestABoundarySharedByTwoSchemasIsOneNumber(t *testing.T) {
	for schema := int32(-4); schema < 8; schema++ {
		for index := int32(-60); index <= 60; index++ {
			if fine, coarse := nativeBoundary(2*index, schema+1), nativeBoundary(index, schema); fine != coarse {
				t.Fatalf("schema %d index %d: %v != %v", schema, index, fine, coarse)
			}
		}
	}
}

func TestAWindowAcrossASchemaChangeKeepsItsBuckets(t *testing.T) {
	for first := int32(-40); first < 40; first++ {
		const pairs = 6
		fine := make([]int64, 2*pairs)
		coarse := make([]int64, pairs)
		for i := range coarse {
			fine[2*i], fine[2*i+1] = 5, 5
			coarse[i] = 11
		}
		before := nativeBuckets(atSchema(3, 2*first-1, fine...).GetHistogram())
		after := nativeBuckets(atSchema(2, first, coarse...).GetHistogram())
		got := bucketDelta(before, after)
		if len(got) != pairs {
			t.Fatalf("first %d: buckets = %v", first, got)
		}
		for i, b := range got {
			if b.Count != uint64(i+1) {
				t.Fatalf("first %d: buckets = %v, want one new observation in each", first, got)
			}
		}
	}
}

func TestABoundComputedSlightlyDifferentlyStillMatches(t *testing.T) {
	before := []Bucket{{UpperBound: math.Nextafter(2, 3), Count: 10}}
	got := bucketDelta(before, []Bucket{{UpperBound: 2, Count: 12}, {UpperBound: 4, Count: 13}})
	if len(got) != 2 || got[0].Count != 2 || got[1].Count != 3 {
		t.Fatalf("buckets = %v, want 2 and 3 new observations", got)
	}
}

func TestAHistogramThatStartedOverIsNotReadAsAWindow(t *testing.T) {
	before := []Bucket{{UpperBound: 1, Count: 10}, {UpperBound: 2, Count: 20}, {UpperBound: 4, Count: 30}}
	after := []Bucket{{UpperBound: 1, Count: 15}, {UpperBound: 2, Count: 20}, {UpperBound: 4, Count: 40}}
	if got := bucketDelta(before, after); got != nil {
		t.Fatalf("buckets = %v; cumulative counts that fall come from no window", got)
	}
}

func TestADeltaWithoutBucketsDoesNotMoveTheMergedQuantile(t *testing.T) {
	good := Delta{Count: 100, Buckets: []Bucket{{UpperBound: 0.1, Count: 100}, {UpperBound: 5, Count: 100}}}
	merged := MergeDeltas([]Delta{good, {Count: 1000}})
	if q, ok := merged.Quantile(0.95); !ok || q > 0.1 || merged.Count != 100 {
		t.Fatalf("p95 = %v of %d, want within the 100ms bucket every counted request is in", q, merged.Count)
	}
}
