package ebpf

import (
	"encoding/hex"
	"os/exec"
	"strings"
	"testing"
)

const fastCGIPairHarness = `#include <stdio.h>
#include <stdlib.h>
#include "l7_rules.h"

int main(int argc, char **argv)
{
	for (int i = 1; i < argc; i++) {
		unsigned char head[FCGI_PAIR_HEAD_MAX] = {0};
		for (unsigned int j = 0; j < FCGI_PAIR_HEAD_MAX && argv[i][2 * j]; j++) {
			char byte[3] = {argv[i][2 * j], argv[i][2 * j + 1], 0};
			head[j] = (unsigned char)strtoul(byte, NULL, 16);
		}
		unsigned int name = 0, value = 0;
		unsigned int size = fcgi_pair_head(head, &name, &value);
		printf("%u/%u/%u\n", size, name, value);
	}
	return 0;
}
`

func TestFastCGIPairLengthsFollowTheNameValueEncoding(t *testing.T) {
	cases := []struct {
		name, head, want string
	}{
		{"both short", "\x0b\x08REQUES", "2/11/8"},
		{"empty value", "\x0b\x00REQUES", "2/11/0"},
		{"largest short value", "\x0b\x7fREQUES", "2/11/127"},
		{"long value below 256", "\x0b\x80\x00\x00\xc8REQ", "5/11/200"},
		{"long value using every byte", "\x0b\x81\x02\x03\x04REQ", "5/11/16909060"},
		{"long name", "\x80\x00\x01\x00\x05HTT", "5/256/5"},
		{"both long", "\x80\x00\x01\x00\x80\x00\x02\x01", "8/256/513"},
	}
	bin := buildNativeHarness(t, fastCGIPairHarness)
	var args []string
	for _, tc := range cases {
		args = append(args, hex.EncodeToString([]byte(tc.head)))
	}
	out, err := exec.Command(bin, args...).Output()
	if err != nil {
		t.Fatal(err)
	}
	got := strings.Fields(string(out))
	if len(got) != len(cases) {
		t.Fatalf("%d results for %d cases", len(got), len(cases))
	}
	for i, tc := range cases {
		if got[i] != tc.want {
			t.Errorf("%s: head/name/value = %s, want %s", tc.name, got[i], tc.want)
		}
	}
}
