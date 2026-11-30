package ebpf

import (
	"encoding/hex"
	"fmt"
	"os/exec"
	"strings"
	"testing"
)

const http1FramingHarness = `#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "http1_framing.h"

static int unhex(const char *h, unsigned char *out)
{
	int n = 0;
	for (; h[0] && h[1]; h += 2) {
		char b[3] = {h[0], h[1], 0};
		out[n++] = (unsigned char)strtoul(b, NULL, 16);
	}
	return n;
}

static unsigned int status_of(const unsigned char *m, int n)
{
	if (n < 12 || memcmp(m, "HTTP/1.", 7) != 0)
		return 0;
	return (m[9] - '0') * 100 + (m[10] - '0') * 10 + (m[11] - '0');
}

static unsigned long long frame(const unsigned char *m, int n, int response, int head, struct h1_scan *s)
{
	memset(s, 0, sizeof(*s));
	for (int i = 0; i < n && i < 512; i++)
		if (h1_scan_byte(s, m[i], (unsigned int)i))
			break;
	return h1_message_len(s, response, status_of(m, n), head);
}

int main(int argc, char **argv)
{
	static unsigned char msg[8192];
	for (int a = 1; a < argc; a++) {
		char kind = argv[a][0];
		int head = argv[a][1] == 'h';
		int n = unhex(argv[a] + 3, msg);
		struct h1_scan s;
		if (kind == 'f') {
			printf("%d\n", h1_is_method_fragment(msg, (unsigned int)n));
			continue;
		}
		if (kind == 't') {
			memset(msg + n, 0, 8);
			printf("%u\n", h1_method_tail_len(msg));
			continue;
		}
		if (kind == 'b') {
			unsigned int in_buffer, seq_known, known, boundary, start;
			msg[n] = 0;
			if (sscanf((const char *)msg, "%u %u %u %u %u", &in_buffer, &seq_known, &known, &boundary, &start) != 5)
				return 2;
			printf("%d\n", h1_boundary_state(in_buffer, seq_known, known, boundary, start));
			continue;
		}
		if (kind == 'r') {
			unsigned int known, boundary, start;
			unsigned long long avail;
			msg[n] = 0;
			if (sscanf((const char *)msg, "%u %u %u %llu", &known, &boundary, &start, &avail) != 4)
				return 2;
			printf("%llu\n", h1_resume_offset(known, boundary, start, avail));
			continue;
		}
		if (kind == 'c') {
			unsigned long long len, avail;
			unsigned int seq_known;
			msg[n] = 0;
			if (sscanf((const char *)msg, "%llu %llu %u", &len, &avail, &seq_known) != 3)
				return 2;
			printf("%d\n", h1_can_follow(len, avail, seq_known));
			continue;
		}
		if (kind == 'q' || kind == 's') {
			unsigned long long len = frame(msg, n, kind == 's', head, &s);
			printf("%llu %u %u\n", len, s.hdr_end, s.flags);
			continue;
		}
		unsigned long long off = 0;
		int count = 0;
		for (int k = 0; k < H1_MAX_MESSAGES; k++) {
			count++;
			unsigned long long len = frame(msg + off, n - (int)off, kind == 'v', head, &s);
			unsigned long long next = h1_next_offset(off, len, (unsigned long long)n);
			if (!next)
				break;
			off = next;
		}
		printf("%d %llu\n", count, off);
	}
	return 0;
}
`

type framingCase struct {
	name string
	arg  string
	want string
}

func framingArg(kind byte, head bool, msg string) string {
	h := byte('-')
	if head {
		h = 'h'
	}
	return string([]byte{kind, h, ','}) + hex.EncodeToString([]byte(msg))
}

func runFraming(t *testing.T, cases []framingCase) {
	t.Helper()
	bin := buildNativeHarness(t, http1FramingHarness)
	args := make([]string, len(cases))
	for i, c := range cases {
		args[i] = c.arg
	}
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		t.Fatalf("run harness: %v", err)
	}
	lines := strings.Split(strings.TrimRight(string(out), "\n"), "\n")
	if len(lines) != len(cases) {
		t.Fatalf("harness returned %d lines for %d cases:\n%s", len(lines), len(cases), out)
	}
	for i, c := range cases {
		if lines[i] != c.want {
			t.Errorf("%s: got %q, want %q", c.name, lines[i], c.want)
		}
	}
}

func req(head string) string {
	return "GET /a HTTP/1.1\r\nHost: s\r\n" + head + "\r\n"
}

func TestHTTP1RequestFramingFindsTheEndOfEachMessage(t *testing.T) {
	get := req("")
	post := "POST /p HTTP/1.1\r\nHost: s\r\nContent-Length: 5\r\n\r\nhello"
	runFraming(t, []framingCase{
		{"a GET has no body", framingArg('q', false, get), fmt.Sprintf("%d %d 0", len(get), len(get))},
		{"a POST spans its Content-Length", framingArg('q', false, post), fmt.Sprintf("%d %d 1", len(post), len(post)-5)},
		{"header names are case-insensitive", framingArg('q', false, req("CONTENT-length:  3 \r\n")), fmt.Sprintf("%d %d 1", len(req("CONTENT-length:  3 \r\n"))+3, len(req("CONTENT-length:  3 \r\n")))},
		{"a longer name is not Content-Length", framingArg('q', false, req("Content-Lengthy: 9\r\n")), fmt.Sprintf("%d %d 0", len(req("Content-Lengthy: 9\r\n")), len(req("Content-Lengthy: 9\r\n")))},
		{"a shorter name is not Content-Length", framingArg('q', false, req("Content-Lengt: 9\r\n")), fmt.Sprintf("%d %d 0", len(req("Content-Lengt: 9\r\n")), len(req("Content-Lengt: 9\r\n")))},
		{"a header ending in content-length is not it", framingArg('q', false, req("X-Content-Length: 9\r\n")), fmt.Sprintf("%d %d 0", len(req("X-Content-Length: 9\r\n")), len(req("X-Content-Length: 9\r\n")))},
		{"leading zeros are a number", framingArg('q', false, req("Content-Length: 007\r\n")), fmt.Sprintf("%d %d 1", len(req("Content-Length: 007\r\n"))+7, len(req("Content-Length: 007\r\n")))},
	})
}

func TestHTTP1FramingStopsAtAnythingAmbiguous(t *testing.T) {
	runFraming(t, []framingCase{
		{"chunked request", framingArg('q', false, req("Transfer-Encoding: chunked\r\n")), fmt.Sprintf("0 %d 2", len(req("Transfer-Encoding: chunked\r\n")))},
		{"any Transfer-Encoding", framingArg('q', false, req("transfer-encoding: gzip\r\n")), fmt.Sprintf("0 %d 2", len(req("transfer-encoding: gzip\r\n")))},
		{"duplicate Content-Length", framingArg('q', false, req("Content-Length: 1\r\nContent-Length: 1\r\n")), "0 0 5"},
		{"a Content-Length list", framingArg('q', false, req("Content-Length: 1,1\r\n")), "0 0 5"},
		{"a negative Content-Length", framingArg('q', false, req("Content-Length: -1\r\n")), "0 0 5"},
		{"an empty Content-Length", framingArg('q', false, req("Content-Length:\r\n")), "0 0 5"},
		{"text after the number", framingArg('q', false, req("Content-Length: 1 2\r\n")), "0 0 5"},
		{"a 13-digit Content-Length", framingArg('q', false, req("Content-Length: 1234567890123\r\n")), "0 0 5"},
		{"a folded header line", framingArg('q', false, req("X-A: b\r\n c\r\n")), "0 0 4"},
		{"a bare LF line ending", framingArg('q', false, "GET / HTTP/1.1\nHost: s\n\n"), "0 0 4"},
		{"a bare CR", framingArg('q', false, "GET / HTTP/1.1\rHost: s\r\n\r\n"), "0 0 4"},
		{"a NUL byte", framingArg('q', false, "GET / HTTP/1.1\r\nHost: \x00\r\n\r\n"), "0 0 4"},
		{"headers that never end", framingArg('q', false, "GET / HTTP/1.1\r\nHost: s\r\n"), "0 0 0"},
		{"headers longer than the scan", framingArg('q', false, req("X-Big: "+strings.Repeat("a", 600)+"\r\n")), "0 0 0"},
		{"Transfer-Encoding with Content-Length", framingArg('q', false, req("Content-Length: 4\r\nTransfer-Encoding: chunked\r\n")), fmt.Sprintf("0 %d 3", len(req("Content-Length: 4\r\nTransfer-Encoding: chunked\r\n")))},
	})
}

func resp(status, head string) string {
	return "HTTP/1.1 " + status + "\r\n" + head + "\r\n"
}

func TestHTTP1ResponseFramingKnowsWhichResponsesHaveNoBody(t *testing.T) {
	ok := resp("200 OK", "Content-Length: 3\r\n")
	runFraming(t, []framingCase{
		{"a 200 spans its Content-Length", framingArg('s', false, ok+"ok\n"), fmt.Sprintf("%d %d 1", len(ok)+3, len(ok))},
		{"a 204 has no body", framingArg('s', false, resp("204 No Content", "Content-Length: 9\r\n")), fmt.Sprintf("%d %d 1", len(resp("204 No Content", "Content-Length: 9\r\n")), len(resp("204 No Content", "Content-Length: 9\r\n")))},
		{"a 304 has no body", framingArg('s', false, resp("304 Not Modified", "")), fmt.Sprintf("%d %d 0", len(resp("304 Not Modified", "")), len(resp("304 Not Modified", "")))},
		{"a 100 has no body", framingArg('s', false, resp("100 Continue", "")), fmt.Sprintf("%d %d 0", len(resp("100 Continue", "")), len(resp("100 Continue", "")))},
		{"the answer to HEAD has no body", framingArg('s', true, ok), fmt.Sprintf("%d %d 1", len(ok), len(ok))},
		{"101 hands the connection to another protocol", framingArg('s', false, resp("101 Switching Protocols", "")), fmt.Sprintf("0 %d 0", len(resp("101 Switching Protocols", "")))},
		{"a body read until close", framingArg('s', false, resp("200 OK", "")+"rest"), fmt.Sprintf("0 %d 0", len(resp("200 OK", "")))},
		{"a chunked response", framingArg('s', false, resp("200 OK", "Transfer-Encoding: chunked\r\n")+"3\r\nok\n\r\n0\r\n\r\n"), fmt.Sprintf("0 %d 2", len(resp("200 OK", "Transfer-Encoding: chunked\r\n")))},
	})
}

func TestHTTP1FramingWalksPipelinedMessagesInOneBuffer(t *testing.T) {
	get := req("")
	post := "POST /p HTTP/1.1\r\nHost: s\r\nContent-Length: 16\r\n\r\npayload-00000001"
	ok := resp("200 OK", "Content-Length: 3\r\n") + "ok\n"
	runFraming(t, []framingCase{
		{"one request", framingArg('w', false, get), "1 0"},
		{"four GETs", framingArg('w', false, strings.Repeat(get, 4)), fmt.Sprintf("4 %d", 3*len(get))},
		{"four POSTs with bodies", framingArg('w', false, strings.Repeat(post, 4)), fmt.Sprintf("4 %d", 3*len(post))},
		{"six GETs stop at the cap", framingArg('w', false, strings.Repeat(get, 6)), fmt.Sprintf("4 %d", 4*len(get))},
		{"a body that looks like a request is skipped", framingArg('w', false, "POST /p HTTP/1.1\r\nContent-Length: 18\r\n\r\nGET /evil HTTP/1.1"+get), fmt.Sprintf("2 %d", len("POST /p HTTP/1.1\r\nContent-Length: 18\r\n\r\nGET /evil HTTP/1.1"))},
		{"a body running past the buffer ends the walk", framingArg('w', false, get+"POST /p HTTP/1.1\r\nContent-Length: 99\r\n\r\nshort"), fmt.Sprintf("2 %d", len(get))},
		{"four responses", framingArg('v', false, strings.Repeat(ok, 4)), fmt.Sprintf("4 %d", 3*len(ok))},
		{"a response body forging a status line is skipped", framingArg('v', false, resp("200 OK", "Content-Length: 17\r\n")+"HTTP/1.1 503 Bad\n"+ok), fmt.Sprintf("2 %d", len(resp("200 OK", "Content-Length: 17\r\n"))+17)},
		{"a chunked response ends the walk", framingArg('v', false, resp("200 OK", "Transfer-Encoding: chunked\r\n")+"0\r\n\r\n"+ok), "1 0"},
	})
}

func TestHTTP1MethodFragmentsAreOnlyCapitalLetters(t *testing.T) {
	runFraming(t, []framingCase{
		{"the G of GET", framingArg('f', false, "G"), "1"},
		{"the start of OPTIONS", framingArg('f', false, "OPTIO"), "1"},
		{"seven letters", framingArg('f', false, "OPTIONS"), "1"},
		{"eight bytes is not a fragment", framingArg('f', false, "OPTIONSX"), "0"},
		{"nothing", framingArg('f', false, ""), "0"},
		{"lower case", framingArg('f', false, "g"), "0"},
		{"a space", framingArg('f', false, "GET "), "0"},
		{"binary", framingArg('f', false, "\x16\x03"), "0"},
	})
}

func TestHTTP1MethodTailEndsAtTheSpaceAfterTheMethod(t *testing.T) {
	runFraming(t, []framingCase{
		{"the rest of GET", framingArg('t', false, "ET /a HTTP/1.1"), "2"},
		{"the rest of OPTIONS", framingArg('t', false, "PTIONS * HTTP/1.1"), "6"},
		{"a whole method", framingArg('t', false, "GET /a HTTP/1.1"), "3"},
		{"a path", framingArg('t', false, "/a HTTP/1.1"), "0"},
		{"lower case", framingArg('t', false, "et /a"), "0"},
		{"no space within seven letters", framingArg('t', false, "ABCDEFGH /"), "0"},
		{"a leading space", framingArg('t', false, " GET /"), "0"},
	})
}

func TestHTTP1APipelinedMessageMustStartWhereThePreviousOneEnded(t *testing.T) {
	runFraming(t, []framingCase{
		{"framed inside the same buffer", framingArg('b', false, "1 0 0 0 0"), "1"},
		{"the stream position the previous message ends at", framingArg('b', false, "0 1 1 1000 1000"), "1"},
		{"the body of the previous message", framingArg('b', false, "0 1 1 1000 600"), "0"},
		{"past the end of the previous message", framingArg('b', false, "0 1 1 1000 1400"), "-1"},
		{"an unknown end", framingArg('b', false, "0 1 0 1000 1000"), "-1"},
		{"no stream position for this buffer", framingArg('b', false, "0 0 1 1000 1000"), "-1"},
		{"a body across the sequence wrap", framingArg('b', false, "0 1 1 16 4294967290"), "0"},
		{"past the end across the sequence wrap", framingArg('b', false, "0 1 1 4294967290 16"), "-1"},
	})
}

func TestHTTP1AReadResumesWhereTheBodyItHoldsEnds(t *testing.T) {
	runFraming(t, []framingCase{
		{"the next message starts inside the read", framingArg('r', false, "1 1300 1000 500"), "300"},
		{"the read is all body", framingArg('r', false, "1 1600 1000 500"), "0"},
		{"the body ends exactly at the read end", framingArg('r', false, "1 1500 1000 500"), "0"},
		{"the read starts at the boundary", framingArg('r', false, "1 1000 1000 500"), "0"},
		{"the boundary is behind the read", framingArg('r', false, "1 900 1000 500"), "0"},
		{"no boundary", framingArg('r', false, "0 1300 1000 500"), "0"},
		{"across the sequence wrap", framingArg('r', false, "1 10 4294967290 500"), "16"},
	})
}

func TestHTTP1AMessageCanBeFollowedOnlyWhenItsEndIsTracked(t *testing.T) {
	runFraming(t, []framingCase{
		{"an unframed message", framingArg('c', false, "0 100 1"), "0"},
		{"ends inside the buffer", framingArg('c', false, "60 100 0"), "1"},
		{"ends at the buffer end", framingArg('c', false, "100 100 0"), "1"},
		{"continues past the buffer without a stream position", framingArg('c', false, "500 100 0"), "0"},
		{"continues past the buffer with a stream position", framingArg('c', false, "500 100 1"), "1"},
	})
}
