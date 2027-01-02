// SPDX-License-Identifier: GPL-2.0

#ifndef PODTRACE_H2_FRAME_H
#define PODTRACE_H2_FRAME_H

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#define HTTP2_FRAME_HDR      9

#define HTTP2_DATA           0x0
#define HTTP2_HEADERS        0x1
#define HTTP2_PRIORITY       0x2
#define HTTP2_RST_STREAM     0x3
#define HTTP2_SETTINGS       0x4
#define HTTP2_PUSH_PROMISE   0x5
#define HTTP2_PING           0x6
#define HTTP2_GOAWAY         0x7
#define HTTP2_WINDOW_UPDATE  0x8
#define HTTP2_CONTINUATION   0x9

/* === HTTP/2 frame flags (HEADERS / CONTINUATION) === */
#define HTTP2_FLAG_END_STREAM  0x01
#define HTTP2_FLAG_END_HEADERS 0x04
#define HTTP2_FLAG_PADDED      0x08
#define HTTP2_FLAG_PRIORITY    0x20
#define HTTP2_FLAG_ACK         0x01 /* SETTINGS / PING */

#define H2_DEFAULT_MAX_FRAME 16384
#define HTTP2_PRIORITY_LEN        5
#define HTTP2_PROMISED_STREAM_LEN 4

static __always_inline int h2_frame_header_valid(const unsigned char *fh)
{
	unsigned int flen = ((unsigned int)fh[0] << 16) | ((unsigned int)fh[1] << 8) | (unsigned int)fh[2];
	unsigned char type = fh[3];
	unsigned char flags = fh[4];
	if (fh[5] & 0x80)
		return 0;
	unsigned int sid = ((unsigned int)fh[5] << 24) | ((unsigned int)fh[6] << 16) |
			   ((unsigned int)fh[7] << 8) | (unsigned int)fh[8];
	if (flen > H2_DEFAULT_MAX_FRAME)
		return 0;

	switch (type) {
	case HTTP2_DATA:
		return sid != 0 && !(flags & ~(HTTP2_FLAG_END_STREAM | HTTP2_FLAG_PADDED));
	case HTTP2_HEADERS:
		return sid != 0 && !(flags & ~(HTTP2_FLAG_END_STREAM | HTTP2_FLAG_END_HEADERS |
					       HTTP2_FLAG_PADDED | HTTP2_FLAG_PRIORITY));
	case HTTP2_PRIORITY:
		return sid != 0 && flen == 5 && flags == 0;
	case HTTP2_RST_STREAM:
		return sid != 0 && flen == 4 && flags == 0;
	case HTTP2_SETTINGS:
		if (sid != 0 || (flags & ~HTTP2_FLAG_ACK))
			return 0;
		return (flags & HTTP2_FLAG_ACK) ? flen == 0 : flen % 6 == 0;
	case HTTP2_PUSH_PROMISE:
		return sid != 0 && flen >= 4 &&
		       !(flags & ~(HTTP2_FLAG_END_HEADERS | HTTP2_FLAG_PADDED));
	case HTTP2_PING:
		return sid == 0 && flen == 8 && !(flags & ~HTTP2_FLAG_ACK);
	case HTTP2_GOAWAY:
		return sid == 0 && flen >= 8 && flags == 0;
	case HTTP2_WINDOW_UPDATE:
		return flen == 4 && flags == 0;
	case HTTP2_CONTINUATION:
		return sid != 0 && !(flags & ~HTTP2_FLAG_END_HEADERS);
	}
	return 0;
}

static __always_inline int h2_frame_header_plausible(const unsigned char *fh)
{
	unsigned int flen = ((unsigned int)fh[0] << 16) | ((unsigned int)fh[1] << 8) | (unsigned int)fh[2];
	unsigned char type = fh[3];
	unsigned char flags = fh[4];
	if (fh[5] & 0x80)
		return 0;
	unsigned int sid = ((unsigned int)fh[5] << 24) | ((unsigned int)fh[6] << 16) |
			   ((unsigned int)fh[7] << 8) | (unsigned int)fh[8];

	switch (type) {
	case HTTP2_DATA:
		return sid != 0 && !(flags & ~(HTTP2_FLAG_END_STREAM | HTTP2_FLAG_PADDED));
	case HTTP2_HEADERS:
		return sid != 0 && !(flags & ~(HTTP2_FLAG_END_STREAM | HTTP2_FLAG_END_HEADERS |
					       HTTP2_FLAG_PADDED | HTTP2_FLAG_PRIORITY));
	case HTTP2_PUSH_PROMISE:
		return sid != 0 && flen >= 4 &&
		       !(flags & ~(HTTP2_FLAG_END_HEADERS | HTTP2_FLAG_PADDED));
	case HTTP2_CONTINUATION:
		return sid != 0 && !(flags & ~HTTP2_FLAG_END_HEADERS);
	case HTTP2_PRIORITY:
	case HTTP2_RST_STREAM:
	case HTTP2_SETTINGS:
	case HTTP2_PING:
	case HTTP2_GOAWAY:
	case HTTP2_WINDOW_UPDATE:
		return h2_frame_header_valid(fh);
	}
	return flen <= H2_DEFAULT_MAX_FRAME;
}

#define HPACK_PATH_SCAN_FIELDS 8

static __always_inline int hpack_literal_path(const unsigned char *blk, unsigned int mask,
					      unsigned int start, unsigned int end,
					      unsigned int *vstart, unsigned int *vlen)
{
	unsigned int i = start;
	for (int f = 0; f < HPACK_PATH_SCAN_FIELDS; f++) {
		if (i >= end)
			return 0;
		unsigned char b = blk[i & mask];
		if (b & 0x80) {
			if ((b & 0x7f) == 0x7f)
				return 0;
			i += 1;
			continue;
		}
		if ((b & 0xe0) == 0x20) {
			if ((b & 0x1f) == 0x1f)
				return 0;
			i += 1;
			continue;
		}
		unsigned int name_idx;
		if ((b & 0xc0) == 0x40) {
			name_idx = b & 0x3f;
			if (name_idx == 0x3f)
				return 0;
		} else {
			name_idx = b & 0x0f;
			if (name_idx == 0x0f)
				return 0;
		}
		i += 1;
		if (name_idx == 0) {
			if (i >= end)
				return 0;
			unsigned char nl = blk[i & mask];
			if ((nl & 0x7f) == 0x7f)
				return 0;
			i += 1 + (nl & 0x7f);
		}
		if (i >= end)
			return 0;
		unsigned char vl = blk[i & mask];
		unsigned int n = vl & 0x7f;
		if (n == 0x7f)
			return 0;
		i += 1;
		if (name_idx == 4) {
			if ((vl & 0x80) || n == 0 || i + n > end)
				return 0;
			*vstart = i;
			*vlen = n;
			return 1;
		}
		i += n;
	}
	return 0;
}

static __always_inline int h2_preface_allowed_state(unsigned int remaining, unsigned char hdr_have,
						    unsigned char pad, unsigned char pad_len_pending,
						    unsigned char desync, unsigned char walked)
{
	if (remaining || hdr_have || pad || pad_len_pending)
		return 0;
	return !desync || !walked;
}

static __always_inline int h2_carries_header_block(unsigned char type)
{
	return type == HTTP2_HEADERS || type == HTTP2_CONTINUATION || type == HTTP2_PUSH_PROMISE;
}

static __always_inline unsigned char h2_block_prefix_len(unsigned char type, unsigned char flags)
{
	if (type == HTTP2_PUSH_PROMISE)
		return HTTP2_PROMISED_STREAM_LEN;
	return type == HTTP2_HEADERS && (flags & HTTP2_FLAG_PRIORITY) ? HTTP2_PRIORITY_LEN : 0;
}

static __always_inline int h2_payload_consumed_with_header(unsigned char type, unsigned int flen,
							   unsigned int left)
{
	return !h2_carries_header_block(type) && flen <= left;
}

#define H2_HDR_BLOCK_MAX (64 * 1024)

#define H2_CONN_SEEN        1
#define H2_CONN_PEER_CLIENT 2
#define H2_CONN_SELF_CLIENT 3
#define H2_CONN_UNCONFIRMED 4
#define H2_CONN_REFUSED     5
#define H2_CONN_UPGRADED    6

#define H2_SIDE_UNKNOWN  0
#define H2_SIDE_REQUEST  1
#define H2_SIDE_RESPONSE 2

static __always_inline int h2_adopt_allowed(int prefaced, int egress, int looks_h2, int http1_seen)
{
	if (http1_seen)
		return 0;
	return prefaced || (egress && looks_h2);
}

static __always_inline int h2_awaits_preface(unsigned char conn_state)
{
	return conn_state == H2_CONN_REFUSED || conn_state == H2_CONN_UPGRADED;
}

static __always_inline unsigned char h2_prefaced_state(unsigned char conn_state, int egress,
						       int egress_unseen)
{
	if (egress)
		return H2_CONN_SELF_CLIENT;
	return conn_state == H2_CONN_SEEN || egress_unseen ? H2_CONN_PEER_CLIENT : H2_CONN_UNCONFIRMED;
}

static __always_inline int h2_conn_side(unsigned char conn_state, int egress)
{
	if (conn_state == H2_CONN_PEER_CLIENT || conn_state == H2_CONN_UNCONFIRMED)
		return egress ? H2_SIDE_RESPONSE : H2_SIDE_REQUEST;
	if (conn_state == H2_CONN_SELF_CLIENT)
		return egress ? H2_SIDE_REQUEST : H2_SIDE_RESPONSE;
	return H2_SIDE_UNKNOWN;
}

static __always_inline int h2_block_fits(unsigned int block_bytes, unsigned int frag)
{
	return block_bytes + frag <= H2_HDR_BLOCK_MAX;
}

static __always_inline int h2_cgroup_admits(unsigned long long used, unsigned long long fair,
					    unsigned long long ring_used, unsigned long long pressure)
{
	return used <= fair || ring_used < pressure;
}

#endif
