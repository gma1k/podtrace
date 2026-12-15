package kernelagg

import (
	"errors"
	"testing"
)

func TestSettingTheRowPressureKeepsTheBudgetAndGeneration(t *testing.T) {
	m := &fakeConfigMap{cfg: Config{CgroupRowBudget: 4096, Generation: 7}}

	if err := SetRowPressure(m, 49152, 512); err != nil {
		t.Fatal(err)
	}
	want := Config{CgroupRowBudget: 4096, Generation: 7, RowsPressure: 49152, CgroupRowFloor: 512}
	if m.cfg != want {
		t.Errorf("config = %+v, want %+v", m.cfg, want)
	}
}

func TestRowPressureFailuresAreReported(t *testing.T) {
	if err := SetRowPressure(nil, 1, 1); err == nil {
		t.Error("SetRowPressure(nil) returned no error")
	}
	for name, m := range map[string]*fakeConfigMap{
		"lookup": {lookupErr: errors.New("lookup exploded")},
		"update": {updateErr: errors.New("update exploded")},
	} {
		if err := SetRowPressure(m, 1, 1); err == nil {
			t.Errorf("SetRowPressure swallowed a %s failure", name)
		}
		if m.updates != 0 {
			t.Errorf("%s failure: the config was still written", name)
		}
	}
}

func TestRowPressureStartsAtThreeQuartersOfTheMapAndAnEighthOfTheBudget(t *testing.T) {
	for _, tc := range []struct {
		capacity, budget, pressure, floor uint32
	}{
		{65536, 4096, 49152, 512},
		{65536, 4, 49152, 1},
		{0, 4096, 0, 0},
		{65536, 0, 0, 0},
		{0xFFFFFFFF, 8, 0xC0000000, 1},
		{7, 8, 6, 1},
	} {
		pressure, floor := RowPressureFor(tc.capacity, tc.budget)
		if pressure != tc.pressure || floor != tc.floor {
			t.Errorf("RowPressureFor(%d, %d) = (%d, %d), want (%d, %d)",
				tc.capacity, tc.budget, pressure, floor, tc.pressure, tc.floor)
		}
	}
}

func TestReadStatsCountsCoarsenedBuckets(t *testing.T) {
	m := &fakeStatsMap{slots: map[uint32][]uint64{
		statRowsCreated:     {1},
		statPeerCollapsed:   {2},
		statBucketCoarsened: {3, 4},
	}}
	got, err := ReadStats(m)
	if err != nil {
		t.Fatal(err)
	}
	if got != (Stats{RowsCreated: 1, PeerCollapsed: 2, BucketCoarsened: 7}) {
		t.Errorf("ReadStats = %+v", got)
	}
	m.err = map[uint32]error{statBucketCoarsened: errors.New("lookup exploded")}
	if _, err := ReadStats(m); err == nil {
		t.Error("a failed read of the coarsened-bucket count was swallowed")
	}
}

func TestPressureKeepsTheHighestCoarsenedCount(t *testing.T) {
	var p PressureTracker
	if got := p.Observe(Stats{BucketCoarsened: 5}, 0); got.BucketCoarsened != 5 {
		t.Fatalf("bucket coarsened = %d, want 5", got.BucketCoarsened)
	}
	if got := p.Observe(Stats{BucketCoarsened: 2}, 0); got.BucketCoarsened != 5 {
		t.Errorf("bucket coarsened fell to %d", got.BucketCoarsened)
	}
}
