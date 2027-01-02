// SPDX-License-Identifier: GPL-2.0

#ifndef PODTRACE_L7_RULES_H
#define PODTRACE_L7_RULES_H

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define HTTP_REQ_STALE_NS (10ULL * 1000000000ULL)

static __always_inline int http_req_holds_conn_state(unsigned char held_inbound, unsigned char answered,
						     unsigned long long touched_ns,
						     unsigned char inbound, unsigned long long now)
{
	if (now - touched_ns > HTTP_REQ_STALE_NS)
		return 0;
	if (held_inbound != inbound)
		return 1;
	return !answered;
}

static __always_inline int http_response_matches(unsigned char answered, unsigned char req_inbound,
						 unsigned char inbound)
{
	return !answered && req_inbound != inbound;
}

#define FCGI_PAIR_HEAD_MAX 8

static __always_inline unsigned int fcgi_pair_length(const unsigned char *at, unsigned int *length)
{
	if (!(at[0] & 0x80)) {
		*length = at[0];
		return 1;
	}
	*length = ((unsigned int)(at[0] & 0x7f) << 24) | ((unsigned int)at[1] << 16) |
		  ((unsigned int)at[2] << 8) | (unsigned int)at[3];
	return 4;
}

static __always_inline unsigned int fcgi_pair_head(const unsigned char *head, unsigned int *name_len,
						   unsigned int *value_len)
{
	if (fcgi_pair_length(head, name_len) == 1)
		return 1 + fcgi_pair_length(head + 1, value_len);
	return 4 + fcgi_pair_length(head + 4, value_len);
}

#define MEMCACHED_OP_GET    1
#define MEMCACHED_OP_SET    2
#define MEMCACHED_OP_DELETE 3

#define MEMCACHED_SUCCESS  0
#define MEMCACHED_STORED   15
#define MEMCACHED_NOTFOUND 16
#define MEMCACHED_END      21
#define MEMCACHED_DELETED  22
#define MEMCACHED_BUFFERED 32

#define MEMCACHED_RESULT_MISS 0x1

static __always_inline int mc_is_miss(unsigned char op, int rc)
{
	return op != MEMCACHED_OP_SET && rc == MEMCACHED_NOTFOUND;
}

static __always_inline int mc_status_error(unsigned char op, int rc)
{
	switch (rc) {
	case MEMCACHED_SUCCESS:
	case MEMCACHED_STORED:
	case MEMCACHED_END:
	case MEMCACHED_DELETED:
	case MEMCACHED_BUFFERED:
		return 0;
	case MEMCACHED_NOTFOUND:
		return op == MEMCACHED_OP_SET ? rc : 0;
	default:
		return rc;
	}
}

#endif
