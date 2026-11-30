// SPDX-License-Identifier: GPL-2.0

#ifndef PODTRACE_SQLITE_RULES_H
#define PODTRACE_SQLITE_RULES_H

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define SQLITE_RC_BUSY   5
#define SQLITE_RC_LOCKED 6

#define SQLITE_LOCK_ACQUIRED 0
#define SQLITE_LOCK_BUSY     1
#define SQLITE_LOCK_LOCKED   2

#define DB_LOCK_SYSTEM_SQLITE 1

#define SQLITE_CALL_MAX_DEPTH 16

static __always_inline unsigned int sqlite_lock_outcome(long long rc)
{
	unsigned int primary = (unsigned int)rc & 0xff;

	if (primary == SQLITE_RC_BUSY)
		return SQLITE_LOCK_BUSY;
	if (primary == SQLITE_RC_LOCKED)
		return SQLITE_LOCK_LOCKED;
	return SQLITE_LOCK_ACQUIRED;
}

static __always_inline int sqlite_lock_wait_seen(unsigned long long slept_ns, unsigned int outcome)
{
	return slept_ns > 0 || outcome != SQLITE_LOCK_ACQUIRED;
}

static __always_inline int sqlite_call_is_nested(unsigned long long outer_sp, unsigned long long sp,
						 unsigned int depth)
{
	return depth > 0 && depth < SQLITE_CALL_MAX_DEPTH && sp < outer_sp;
}

#endif
