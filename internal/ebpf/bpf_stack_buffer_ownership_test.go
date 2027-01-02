package ebpf

import (
	"strings"
	"testing"
)

func TestTheStackCaptureOwnsItsPerCPUStackBuffer(t *testing.T) {
	maps := bpfSource(t, "maps.h")
	for _, want := range []string{
		"#define SCRATCH_OWNER_STACK_TASK    3",
		"#define SCRATCH_OWNER_STACK_SOFTIRQ 4",
		"#define SCRATCH_OWNER_STACK_SCHED   5",
		"#define SCRATCH_OWNER_SLOTS     6",
	} {
		if !strings.Contains(maps, want) {
			t.Errorf("maps.h lacks %q", want)
		}
	}
	helpers := bpfSource(t, "helpers.h")
	for _, want := range []string{
		"static const u32 stack_owner_task_key = SCRATCH_OWNER_STACK_TASK;",
		"static const u32 stack_owner_softirq_key = SCRATCH_OWNER_STACK_SOFTIRQ;",
		"static const u32 stack_owner_sched_key = SCRATCH_OWNER_STACK_SCHED;",
	} {
		if !strings.Contains(helpers, want) {
			t.Errorf("helpers.h lacks %q", want)
		}
	}
	owner := functionBody(t, helpers, "stack_buffer_owner")
	if !strings.Contains(owner, "if (slot == EVENT_BUF_SOFTIRQ)\n\t\treturn bpf_map_lookup_elem(&scratch_owner, &stack_owner_softirq_key);") ||
		!strings.Contains(owner, "if (slot == EVENT_BUF_SCHED)\n\t\treturn bpf_map_lookup_elem(&scratch_owner, &stack_owner_sched_key);") ||
		!strings.Contains(owner, "return bpf_map_lookup_elem(&scratch_owner, &stack_owner_task_key);") {
		t.Error("each event slot must own a stack buffer word of its own")
	}
	if !strings.Contains(functionBody(t, helpers, "stack_buffer_claim"), "*owner = bpf_get_current_pid_tgid();") {
		t.Error("claiming the stack buffer must record the current task")
	}
	if !strings.Contains(functionBody(t, helpers, "stack_buffer_held"), "return owner && *owner == bpf_get_current_pid_tgid();") {
		t.Error("the stack buffer is held only while the current task is still its owner")
	}
	body := functionBody(t, helpers, "capture_user_stack_slot")
	claim := strings.Index(body, "stack_buffer_claim(slot);")
	stack := strings.Index(body, "bpf_get_stack(ctx, trace->ips")
	store := strings.Index(body, "bpf_map_update_elem(&stack_traces, &key, trace, BPF_ANY);")
	check := strings.Index(body, "if (!stack_buffer_held(slot) || !event_buf_owned(e)) {")
	if claim < 0 || stack < claim || store < stack || check < store {
		t.Fatal("the capture must claim its stack buffer before bpf_get_stack and keep the stored stack only if it still owns both the buffer and the event")
	}
	if !strings.Contains(body[check:], "bpf_map_delete_elem(&stack_traces, &key);") {
		t.Error("a stack the capture lost its buffer for must be deleted, not filed under its event")
	}
}
