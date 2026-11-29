// SPDX-License-Identifier: GPL-2.0

#ifndef PODTRACE_POOL_RULES_H
#define PODTRACE_POOL_RULES_H

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

static __always_inline int go_pool_would_queue(long long num_open, long long max_open, long long idle)
{
	return max_open > 0 && idle == 0 && num_open >= max_open;
}

#endif
