// SPDX-License-Identifier: GPL-2.0

#ifndef PODTRACE_HTTP1_FRAMING_H
#define PODTRACE_HTTP1_FRAMING_H

#ifndef __always_inline
#define __always_inline inline __attribute__((always_inline))
#endif

#if defined(__clang__)
#define H1_UNROLL _Pragma("unroll")
#else
#define H1_UNROLL
#endif

#define H1_MAX_MESSAGES     4
#define H1_PIPELINE_DEPTH   8
#define H1_CL_MAX_DIGITS    12

#define H1_FLAG_CL  1
#define H1_FLAG_TE  2
#define H1_FLAG_BAD 4

#define H1_CAND_CL 1
#define H1_CAND_TE 2

#define H1_VALUE_NAME   0
#define H1_VALUE_LEAD   1
#define H1_VALUE_DIGITS 2
#define H1_VALUE_TRAIL  3
#define H1_VALUE_SKIP   4

#define H1_NAME_CL_LEN 14
#define H1_NAME_TE_LEN 17
#define H1_NAME_MAX    32

struct h1_scan {
	unsigned long long content_length;
	unsigned int hdr_end;
	unsigned char crlf;
	unsigned char header_line;
	unsigned char name_pos;
	unsigned char cand;
	unsigned char value;
	unsigned char digits;
	unsigned char flags;
	unsigned char pad;
};

static __always_inline unsigned char h1_packed_char(unsigned long long a, unsigned long long b,
						    unsigned long long c, unsigned int pos)
{
	unsigned long long w = pos < 8 ? a : (pos < 16 ? b : c);
	return (unsigned char)(w >> ((pos & 7) * 8));
}

static __always_inline unsigned char h1_cl_char(unsigned int pos)
{
	return h1_packed_char(0x2d746e65746e6f63ULL, 0x6874676e656cULL, 0, pos);
}

static __always_inline unsigned char h1_te_char(unsigned int pos)
{
	return h1_packed_char(0x726566736e617274ULL, 0x6e69646f636e652dULL, 0x67ULL, pos);
}

static __always_inline int h1_is_ws(unsigned char c)
{
	return c == ' ' || c == '\t';
}

static __always_inline int h1_bad(struct h1_scan *s)
{
	s->flags |= H1_FLAG_BAD;
	return 1;
}

static __always_inline int h1_end_line(struct h1_scan *s)
{
	if (s->header_line && (s->value == H1_VALUE_LEAD))
		return h1_bad(s);
	s->header_line = 1;
	s->name_pos = 0;
	s->cand = H1_CAND_CL | H1_CAND_TE;
	s->value = H1_VALUE_NAME;
	return 0;
}

static __always_inline int h1_name_byte(struct h1_scan *s, unsigned char c)
{
	if (c == ':') {
		if ((s->cand & H1_CAND_CL) && s->name_pos == H1_NAME_CL_LEN) {
			if (s->flags & H1_FLAG_CL)
				return h1_bad(s);
			s->flags |= H1_FLAG_CL;
			s->value = H1_VALUE_LEAD;
			return 0;
		}
		if ((s->cand & H1_CAND_TE) && s->name_pos == H1_NAME_TE_LEN)
			s->flags |= H1_FLAG_TE;
		s->value = H1_VALUE_SKIP;
		return 0;
	}
	if (s->name_pos == 0 && h1_is_ws(c))
		return h1_bad(s);
	if (s->name_pos >= H1_NAME_MAX) {
		s->cand = 0;
		return 0;
	}
	unsigned char lc = c | 0x20;
	if (s->name_pos >= H1_NAME_CL_LEN || lc != h1_cl_char(s->name_pos))
		s->cand &= ~H1_CAND_CL;
	if (s->name_pos >= H1_NAME_TE_LEN || lc != h1_te_char(s->name_pos))
		s->cand &= ~H1_CAND_TE;
	s->name_pos++;
	return 0;
}

static __always_inline int h1_value_byte(struct h1_scan *s, unsigned char c)
{
	int digit = c >= '0' && c <= '9';
	switch (s->value) {
	case H1_VALUE_LEAD:
		if (h1_is_ws(c))
			return 0;
		if (!digit)
			return h1_bad(s);
		s->content_length = c - '0';
		s->digits = 1;
		s->value = H1_VALUE_DIGITS;
		return 0;
	case H1_VALUE_DIGITS:
		if (digit) {
			if (s->digits >= H1_CL_MAX_DIGITS)
				return h1_bad(s);
			s->content_length = s->content_length * 10 + (c - '0');
			s->digits++;
			return 0;
		}
		if (!h1_is_ws(c))
			return h1_bad(s);
		s->value = H1_VALUE_TRAIL;
		return 0;
	case H1_VALUE_TRAIL:
		return h1_is_ws(c) ? 0 : h1_bad(s);
	}
	return 0;
}

static __always_inline int h1_scan_byte(struct h1_scan *s, unsigned char c, unsigned int i)
{
	if (s->hdr_end || (s->flags & H1_FLAG_BAD))
		return 1;
	if (c == 0)
		return h1_bad(s);
	if (c == '\r') {
		if (s->crlf == 1 || s->crlf == 3)
			return h1_bad(s);
		s->crlf = s->crlf == 2 ? 3 : 1;
		return 0;
	}
	if (c == '\n') {
		if (s->crlf == 3) {
			s->hdr_end = i + 1;
			return 1;
		}
		if (s->crlf != 1)
			return h1_bad(s);
		s->crlf = 2;
		return h1_end_line(s);
	}
	if (s->crlf == 1)
		return h1_bad(s);
	s->crlf = 0;
	if (!s->header_line)
		return 0;
	if (s->value == H1_VALUE_NAME)
		return h1_name_byte(s, c);
	return h1_value_byte(s, c);
}

static __always_inline int h1_response_has_no_body(unsigned int status, int head_request)
{
	return (status >= 100 && status < 200) || status == 204 || status == 304 || head_request;
}

static __always_inline unsigned long long h1_message_len(const struct h1_scan *s, int response,
							 unsigned int status, int head_request)
{
	if (!s->hdr_end || (s->flags & H1_FLAG_BAD))
		return 0;
	if (response) {
		if (status == 101)
			return 0;
		if (h1_response_has_no_body(status, head_request))
			return s->hdr_end;
	}
	if (s->flags & H1_FLAG_TE)
		return 0;
	if (s->flags & H1_FLAG_CL)
		return s->hdr_end + s->content_length;
	return response ? 0 : s->hdr_end;
}

static __always_inline unsigned long long h1_next_offset(unsigned long long off, unsigned long long len,
							 unsigned long long avail)
{
	if (!len || off + len >= avail)
		return 0;
	return off + len;
}

#define H1_INSIDE_BODY   0
#define H1_AT_BOUNDARY   1
#define H1_OUT_OF_SYNC  -1

static __always_inline int h1_boundary_state(int in_buffer, int seq_known, int boundary_known,
					     unsigned int boundary_seq, unsigned int start_seq)
{
	if (in_buffer)
		return H1_AT_BOUNDARY;
	if (!seq_known || !boundary_known)
		return H1_OUT_OF_SYNC;
	if (boundary_seq == start_seq)
		return H1_AT_BOUNDARY;
	return (int)(boundary_seq - start_seq) > 0 ? H1_INSIDE_BODY : H1_OUT_OF_SYNC;
}

static __always_inline unsigned long long h1_resume_offset(int boundary_known, unsigned int boundary_seq,
							   unsigned int start_seq, unsigned long long avail)
{
	unsigned int ahead = boundary_seq - start_seq;
	if (!boundary_known || (int)ahead <= 0 || ahead >= avail)
		return 0;
	return ahead;
}

static __always_inline int h1_can_follow(unsigned long long len, unsigned long long avail, int seq_known)
{
	if (!len)
		return 0;
	return seq_known || len <= avail;
}

static __always_inline int h1_is_method_char(unsigned char c)
{
	return c >= 'A' && c <= 'Z';
}

static __always_inline int h1_is_method_fragment(const unsigned char *b, unsigned int n)
{
	unsigned int j;
	if (n == 0 || n > 7)
		return 0;
	H1_UNROLL
	for (j = 0; j < 7; j++)
		if (j < n && !h1_is_method_char(b[j]))
			return 0;
	return 1;
}

static __always_inline unsigned int h1_method_tail_len(const unsigned char *b)
{
	unsigned int j;
	H1_UNROLL
	for (j = 0; j < 7; j++) {
		if (b[j] == ' ')
			return j;
		if (!h1_is_method_char(b[j]))
			return 0;
	}
	return 0;
}

#endif
