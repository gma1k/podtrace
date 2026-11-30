package events

import "testing"

func TestDBLockOutcomeDecodesTheBPFCodes(t *testing.T) {
	for code, want := range map[uint32]string{
		0: DBLockAcquired,
		1: DBLockBusy,
		2: DBLockLocked,
		7: DBLockAcquired,
	} {
		if got := DBLockOutcomeOf(code); got != want {
			t.Errorf("DBLockOutcomeOf(%d) = %q, want %q", code, got, want)
		}
	}
}

func TestDBLockSystemNamesSQLiteOnly(t *testing.T) {
	if got := DBLockSystemOf(1); got != DBLockSystemSQLite {
		t.Errorf("DBLockSystemOf(1) = %q, want sqlite", got)
	}
	if got := DBLockSystemOf(0); got != "other" {
		t.Errorf("DBLockSystemOf(0) = %q, want other", got)
	}
}

func TestADBLockWaitEventCarriesOutcomeAndSystem(t *testing.T) {
	e := &Event{Type: EventDBLockWait, TCPState: 1<<8 | 1}
	if e.DBLockOutcome() != DBLockBusy || e.DBLockSystem() != DBLockSystemSQLite {
		t.Fatalf("outcome %q system %q, want busy on sqlite", e.DBLockOutcome(), e.DBLockSystem())
	}
	if e.TypeString() != "DB" {
		t.Errorf("TypeString = %q, want DB", e.TypeString())
	}
	if got := FilterCategoryOf(EventDBLockWait); got != FilterCategoryNet {
		t.Errorf("category = %q, want net beside the other database events", got)
	}
}
