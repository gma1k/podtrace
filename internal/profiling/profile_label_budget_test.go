package profiling

import (
	"errors"
	"runtime"
	"strconv"
	"testing"

	"github.com/google/pprof/profile"
	"google.golang.org/protobuf/encoding/protowire"
)

type wireLabel struct {
	key, str, num, unit uint64
}

func labelledProfile(samples int, labels []wireLabel) []byte {
	var plain []byte
	for i := 0; i < 600; i++ {
		plain = protowire.AppendTag(plain, fieldProfileString, protowire.BytesType)
		if i == 0 {
			plain = protowire.AppendBytes(plain, nil)
			continue
		}
		plain = protowire.AppendBytes(plain, []byte("k"+strconv.Itoa(i)))
	}
	var sampleType []byte
	sampleType = protowire.AppendTag(sampleType, 1, protowire.VarintType)
	sampleType = protowire.AppendVarint(sampleType, 1)
	sampleType = protowire.AppendTag(sampleType, 2, protowire.VarintType)
	sampleType = protowire.AppendVarint(sampleType, 2)
	plain = protowire.AppendTag(plain, fieldProfileSampleType, protowire.BytesType)
	plain = protowire.AppendBytes(plain, sampleType)

	var sample []byte
	sample = protowire.AppendTag(sample, fieldSampleValue, protowire.VarintType)
	sample = protowire.AppendVarint(sample, 1)
	for _, l := range labels {
		var label []byte
		for field, value := range map[protowire.Number]uint64{1: l.key, fieldLabelString: l.str, fieldLabelNumber: l.num, fieldLabelNumUnit: l.unit} {
			if value != 0 {
				label = protowire.AppendTag(label, field, protowire.VarintType)
				label = protowire.AppendVarint(label, value)
			}
		}
		sample = protowire.AppendTag(sample, fieldSampleLabel, protowire.BytesType)
		sample = protowire.AppendBytes(sample, label)
	}
	for i := 0; i < samples; i++ {
		plain = protowire.AppendTag(plain, fieldProfileSample, protowire.BytesType)
		plain = protowire.AppendBytes(plain, sample)
	}
	return plain
}

func repeatedLabels(n int, label func(i int) wireLabel) []wireLabel {
	out := make([]wireLabel, n)
	for i := range out {
		out[i] = label(i)
	}
	return out
}

func liveHeapBytes() uint64 {
	runtime.GC()
	runtime.GC()
	var stats runtime.MemStats
	runtime.ReadMemStats(&stats)
	return stats.HeapAlloc
}

func TestDecodeBudgetPricesLabelsAtLeastAtTheirMeasuredHeap(t *testing.T) {
	shapes := map[string][]wireLabel{
		"one numeric label with a unit":   {{key: 1, num: 5, unit: 2}},
		"one numeric label":               {{key: 1, num: 5}},
		"one string label":                {{key: 1, str: 2}},
		"string and numeric labels":       {{key: 1, str: 2}, {key: 2, num: 5}},
		"string, numeric and unit labels": {{key: 1, str: 2}, {key: 2, num: 5, unit: 3}},
		"nine string labels":              repeatedLabels(9, func(i int) wireLabel { return wireLabel{key: uint64(i + 1), str: 2} }),
		"sixty-four numeric unit labels":  repeatedLabels(64, func(i int) wireLabel { return wireLabel{key: uint64(i + 1), num: 1, unit: 2} }),
		"sixty-four labels on one key":    repeatedLabels(64, func(int) wireLabel { return wireLabel{key: 1, num: 1, unit: 2} }),
		"five hundred mixed labels": repeatedLabels(500, func(i int) wireLabel {
			if i%2 == 0 {
				return wireLabel{key: uint64(i + 1), str: 2}
			}
			return wireLabel{key: uint64(i + 1), num: 1, unit: 2}
		}),
	}
	for name, labels := range shapes {
		samples := 20_000 / len(labels)
		plain := labelledProfile(samples, labels)
		var budget profileDecodeBudget
		if err := budget.scanProfile(plain); err != nil {
			t.Fatalf("%s: scanProfile = %v", name, err)
		}
		before := liveHeapBytes()
		decoded, err := profile.ParseData(plain)
		after := liveHeapBytes()
		runtime.KeepAlive(decoded)
		if err != nil {
			t.Fatalf("%s: ParseData = %v", name, err)
		}
		if live := after - before; budget.cost < live {
			t.Errorf("%s: budget prices %d bytes, decoding holds %d", name, budget.cost, live)
		}
	}
}

func TestLabelBombOfNumericUnitLabelsIsRefusedBeforeDecoding(t *testing.T) {
	plain := labelledProfile(760_000, []wireLabel{{key: 1, num: 5, unit: 2}})
	bomb := gzipped(t, plain)
	if len(bomb) > 64*1024 {
		t.Fatalf("bomb is %d bytes compressed, the fixture should be small", len(bomb))
	}
	if _, err := parseCPUProfile(bomb); !errors.Is(err, errProfileOverBudget) {
		t.Fatalf("parseCPUProfile = %v, want the decoded-cost cap", err)
	}
}

func TestLabelsWithoutAValueBuildNoLabelMap(t *testing.T) {
	var keyOnly, numeric profileDecodeBudget
	if err := keyOnly.scanProfile(labelledProfile(1, []wireLabel{{key: 1}})); err != nil {
		t.Fatal(err)
	}
	if err := numeric.scanProfile(labelledProfile(1, []wireLabel{{key: 1, num: 5}})); err != nil {
		t.Fatal(err)
	}
	if got := numeric.cost - keyOnly.cost; got != costLabelMap+costLabelMapEntry {
		t.Fatalf("a numeric label adds %d bytes over a key-only one, want one map entry", got)
	}
}

func TestLengthDelimitedLabelValuesArePricedAsPresent(t *testing.T) {
	var label []byte
	label = protowire.AppendTag(label, fieldLabelString, protowire.BytesType)
	label = protowire.AppendBytes(label, []byte{1})
	var maps sampleLabelMaps
	if err := maps.add(label); err != nil {
		t.Fatal(err)
	}
	if maps.strings != 1 {
		t.Fatalf("strings = %d, want a length-delimited string value counted", maps.strings)
	}
	if err := maps.add([]byte{0x80}); err == nil {
		t.Fatal("a malformed label was accepted")
	}
}

func TestAMalformedLabelStopsTheSampleScan(t *testing.T) {
	var sample []byte
	sample = protowire.AppendTag(sample, fieldSampleLabel, protowire.BytesType)
	sample = protowire.AppendBytes(sample, []byte{0x80})
	var budget profileDecodeBudget
	if err := scanSample(sample, &budget); err == nil {
		t.Fatal("scanSample accepted a malformed label")
	}
}
