package ebpf

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestTransferSizesAreBoundedOnlyByTheKernelsOwnLimit(t *testing.T) {
	if !strings.Contains(bpfSource(t, "common.h"), "#define MAX_TRANSFER_BYTES 0x7fffffffULL") {
		t.Error("a transfer can be as large as the kernel's INT_MAX")
	}
	if !strings.Contains(functionBody(t, bpfSource(t, "helpers.h"), "transfer_bytes"), "return ret > 0 && (u64)ret <= MAX_TRANSFER_BYTES ? (u64)ret : 0;") {
		t.Error("every positive return value is a byte count")
	}
	files, err := filepath.Glob(filepath.Join(locateBPFDir(t), "*.[ch]"))
	if err != nil || len(files) == 0 {
		t.Fatalf("no BPF sources: %v", err)
	}
	for _, path := range files {
		if strings.Contains(bpfSource(t, filepath.Base(path)), "MAX_BYTES_THRESHOLD") {
			t.Errorf("%s drops large transfers; outliers are the report's business", filepath.Base(path))
		}
	}
	network := bpfSource(t, "network.c")
	for fn, want := range map[string]string{
		"tcp_sendmsg_return":      "transfer_bytes(ret)",
		"udp_sendmsg_return":      "transfer_bytes(ret)",
		"uretprobe_http_response": "transfer_bytes(ret)",
		"tcp_recvmsg_return":      "recv_bytes(ret, *start_ts)",
		"udp_recvmsg_return":      "recv_bytes(ret, *start_ts)",
	} {
		if !strings.Contains(functionBody(t, network, fn), "u64 bytes = "+want+";") {
			t.Errorf("%s must count %s", fn, want)
		}
	}
}

func TestReceivesThatLeaveTheirDataAreMarkedOnEveryRecvmsgSignature(t *testing.T) {
	network := bpfSource(t, "network.c")
	stamp := functionBody(t, network, "recv_start_stamp")
	for _, want := range []string{
		"u64 flags = PT_REGS_PARM4(ctx);",
		"if (LINUX_KERNEL_VERSION < KERNEL_VERSION(5, 19, 0) && !(fifth >> 32))\n\t\tflags |= fifth;",
		"flags & (MSG_PEEK | MSG_ERRQUEUE)",
	} {
		if !strings.Contains(stamp, want) {
			t.Errorf("recv_start_stamp lacks %q; the flags moved from the fifth to the fourth argument in 5.19, and later kernels have no fifth", want)
		}
	}
	for _, fn := range []string{"kprobe_tcp_recvmsg", "udp_recv_enter"} {
		if !strings.Contains(functionBody(t, network, fn), "u64 ts = recv_start_stamp(ctx);") {
			t.Errorf("%s must stamp whether the receive consumes its data", fn)
		}
	}
}

func TestAGRPCSendThatWouldBlockEmitsNoCall(t *testing.T) {
	body := functionBody(t, bpfSource(t, "network.c"), "tcp_sendmsg_return")
	if !strings.Contains(body, "struct event *eg = ret == -EAGAIN ? NULL : get_event_buf();") {
		t.Error("a send that would block is retried with the same HEADERS frame; reporting it counts the call twice, once as failed")
	}
}
