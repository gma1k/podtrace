package tracer

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"

	"github.com/gma1k/podtrace/internal/ebpf/kernelagg"
)

type fakeAggConfig struct {
	cfg       kernelagg.Config
	lookupErr error
}

func (f *fakeAggConfig) Lookup(_, valueOut any) error {
	if f.lookupErr != nil {
		return f.lookupErr
	}
	*(valueOut.(*kernelagg.Config)) = f.cfg
	return nil
}

func (f *fakeAggConfig) Update(_, value any, _ ebpf.MapUpdateFlags) error {
	f.cfg = *(value.(*kernelagg.Config))
	return nil
}

func TestTheRowLimitsFollowTheBudgetAndTheMapSize(t *testing.T) {
	m := &fakeAggConfig{cfg: kernelagg.Config{Generation: 3}}
	applyKernelAggRowLimits(m, 65536, 4096)
	want := kernelagg.Config{CgroupRowBudget: 4096, Generation: 3, RowsPressure: 49152, CgroupRowFloor: 512}
	if m.cfg != want {
		t.Errorf("config = %+v, want %+v", m.cfg, want)
	}
	applyKernelAggRowLimits(m, 65536, 0)
	if m.cfg.CgroupRowBudget != 0 || m.cfg.RowsPressure != 0 || m.cfg.CgroupRowFloor != 0 {
		t.Errorf("a zero budget must turn the node-wide limit off too, got %+v", m.cfg)
	}
}

func TestRowLimitFailuresOnlyWarn(t *testing.T) {
	m := &fakeAggConfig{lookupErr: errors.New("gone")}
	applyKernelAggRowLimits(m, 65536, 4096)
	if m.cfg != (kernelagg.Config{}) {
		t.Errorf("a failed read still wrote %+v", m.cfg)
	}
}
