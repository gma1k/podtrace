package safeelf

import (
	"debug/dwarf"
	"sync/atomic"

	"github.com/gma1k/podtrace/internal/safeconv"
)

// DWARFData is debug information opened by DWARF.
type DWARFData struct {
	data   *dwarf.Data
	budget *dwarfBudget
}

// dwarfBudget is what the readers of one DWARFData may still decode: entries
// and fields, and bytes of string fields.
type dwarfBudget struct {
	work        atomic.Int64
	stringBytes atomic.Int64
}

// walkBudgetFor returns the budget of a DWARFData whose .debug_info is info
// bytes long and whose string-bearing sections hold strs bytes.
func walkBudgetFor(info, strs uint64) (work, stringBytes int64) {
	return 2*safeconv.Uint64ToInt64(info) + 1<<20, 4*safeconv.Uint64ToInt64(strs) + 16<<20
}

// BudgetedDWARF returns d with readers that may decode work entries and
// fields, and copy stringBytes bytes of string fields, between them.
func BudgetedDWARF(d *dwarf.Data, work, stringBytes int64) *DWARFData {
	b := &dwarfBudget{}
	b.work.Store(work)
	b.stringBytes.Store(stringBytes)
	return &DWARFData{data: d, budget: b}
}

// Reader returns a new reader positioned at the start of the data.
func (d *DWARFData) Reader() *DWARFReader {
	return &DWARFReader{r: d.data.Reader(), budget: d.budget}
}

// DWARFReader is a dwarf.Reader that stops once its data's budget is spent.
type DWARFReader struct {
	r      *dwarf.Reader
	budget *dwarfBudget
}

// Seek positions the reader at off, as dwarf.Reader.Seek does.
func (r *DWARFReader) Seek(off dwarf.Offset) { r.r.Seek(off) }

// Next returns the next entry, as dwarf.Reader.Next does, or an error once
// the budget is spent. A single entry costs at most MaxDWARFAbbrevAttributes
// fields, and its strings at most MaxDWARFInfoRun or MaxDWARFStringRun bytes
// each, so a walk overruns the budget by no more than one entry.
func (r *DWARFReader) Next() (*dwarf.Entry, error) {
	if r.budget.work.Load() <= 0 || r.budget.stringBytes.Load() <= 0 {
		return nil, errDWARFBudgetSpent
	}
	e, err := r.r.Next()
	if e == nil {
		return e, err
	}
	r.budget.work.Add(-1 - int64(len(e.Field)))
	var copied int64
	for _, f := range e.Field {
		if s, ok := f.Val.(string); ok {
			copied += int64(len(s))
		}
	}
	r.budget.stringBytes.Add(-copied)
	return e, err
}
