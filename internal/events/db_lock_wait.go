package events

// Outcomes of a database lock wait, as the db_lock_wait_seconds families
// label them: the call got its lock, or it gave up with SQLITE_BUSY (the
// busy timeout ran out, or no busy handler was set) or SQLITE_LOCKED.
const (
	DBLockAcquired = "acquired"
	DBLockBusy     = "busy"
	DBLockLocked   = "locked"
)

// DBLockSystemSQLite is the only database whose lock waits podtrace measures.
const DBLockSystemSQLite = "sqlite"

// DBLockOutcomeOf names the outcome code bpf/sqlite_rules.h writes in the low
// byte of an EventDBLockWait's TCPState and in a kernel row's protocol slot.
func DBLockOutcomeOf(code uint32) string {
	switch code {
	case 1:
		return DBLockBusy
	case 2:
		return DBLockLocked
	default:
		return DBLockAcquired
	}
}

// DBLockSystemOf names the database system code carried next to the outcome.
func DBLockSystemOf(code uint32) string {
	if code == 1 {
		return DBLockSystemSQLite
	}
	return "other"
}

// DBLockOutcome is the outcome of an EventDBLockWait.
func (e *Event) DBLockOutcome() string {
	return DBLockOutcomeOf(e.TCPState & 0xff)
}

// DBLockSystem is the database system of an EventDBLockWait.
func (e *Event) DBLockSystem() string {
	return DBLockSystemOf((e.TCPState >> 8) & 0xff)
}
