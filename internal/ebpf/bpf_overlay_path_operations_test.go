package ebpf

import (
	"strings"
	"testing"
)

func TestPathOperationsOfAStackedFilesystemAreNotCounted(t *testing.T) {
	text := bpfSource(t, "syscalls.c")
	internal := functionBody(t, text, "path_operation_is_internal")
	for _, want := range []string{
		"if (!cred)\n\t\treturn 0;",
		"path_operation_under_other_cred(PAIR_VFS_UNLINK, cred)",
		"path_operation_under_other_cred(PAIR_VFS_RENAME, cred)",
		"is_overlay_work_name(from) || is_overlay_work_name(to)",
	} {
		if !strings.Contains(internal, want) {
			t.Errorf("path_operation_is_internal lacks %q", want)
		}
	}
	for _, fn := range []string{"kprobe_vfs_unlink", "kprobe_vfs_rename"} {
		body := functionBody(t, text, fn)
		check, begin := strings.Index(body, "if (path_operation_is_internal("), strings.Index(body, "path_operation_begin(&key);")
		if check < 0 || begin < check || strings.Index(body, "bpf_map_update_elem(") < begin {
			t.Errorf("%s must leave an operation in progress untouched when overlayfs calls it", fn)
		}
	}
	for _, fn := range []string{"kretprobe_vfs_unlink", "kretprobe_vfs_rename"} {
		body := functionBody(t, text, fn)
		check := strings.Index(body, "if (!start_ts || !path_operation_ended(&key))\n\t\treturn 0;")
		if check < 0 || strings.Index(body, "bpf_map_delete_elem(") < check {
			t.Errorf("%s must not end the application's operation when an inner one returns", fn)
		}
	}
}
