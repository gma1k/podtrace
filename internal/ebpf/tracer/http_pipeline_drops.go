package tracer

import (
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/logger"
)

const (
	httpPipelineDropMapName    = "http_pipeline_drops"
	httpPipelineFullReason     = "http1_pipeline_full"
	httpPipelineCapReason      = "http1_pipeline_cap"
	httpPipelineUnframedReason = "http1_pipeline_unframed"
)

// httpPipelineDropReasons are indexed as the BPF HTTP_PIPELINE_DROP_* keys:
// a pipelined HTTP/1 request that found its connection's queue full, a
// message left in a buffer after the per-buffer framing cap, and a pipelined
// message that did not start where the previous message was known to end.
var httpPipelineDropReasons = [...]string{httpPipelineFullReason, httpPipelineCapReason, httpPipelineUnframedReason}

type perCPUCounterMap interface {
	Lookup(key, valueOut interface{}) error
}

func readHTTPPipelineDrops(m perCPUCounterMap) ([len(httpPipelineDropReasons)]uint64, error) {
	var totals [len(httpPipelineDropReasons)]uint64
	for i := range httpPipelineDropReasons {
		var perCPU []uint64
		if err := m.Lookup(uint32(i), &perCPU); err != nil {
			return totals, err
		}
		for _, v := range perCPU {
			totals[i] += v
		}
	}
	return totals, nil
}

// pollHTTPPipelineDrops reports the pipelined HTTP/1 messages the kernel
// could not pair since the previous poll as kernel event loss.
func (t *Tracer) pollHTTPPipelineDrops() {
	if t.collection == nil {
		return
	}
	m := t.collection.Maps[httpPipelineDropMapName]
	if m == nil {
		return
	}
	t.recordHTTPPipelineDrops(m)
}

func (t *Tracer) recordHTTPPipelineDrops(m perCPUCounterMap) {
	totals, err := readHTTPPipelineDrops(m)
	if err != nil {
		logger.Debug("Reading the HTTP/1 pipeline drop counter failed", zap.Error(err))
		return
	}
	for i, total := range totals {
		previous := t.httpPipelineDrops[i].Swap(total)
		if total <= previous {
			continue
		}
		t.reportDrop(httpPipelineDropReasons[i], int(min(total-previous, uint64(1<<31-1))))
	}
}
