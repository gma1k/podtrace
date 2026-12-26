//go:build !linux

package stacktrace

import "syscall"

// changeTimeNs is unavailable off Linux, where no process is profiled.
func changeTimeNs(_ *syscall.Stat_t) int64 { return 0 }
