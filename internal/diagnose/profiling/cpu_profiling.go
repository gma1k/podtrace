package profiling

import (
	"fmt"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gma1k/podtrace/internal/config"
	"github.com/gma1k/podtrace/internal/diagnose/tracker"
	"github.com/gma1k/podtrace/internal/ebpf/cache"
	"github.com/gma1k/podtrace/internal/events"
	"github.com/gma1k/podtrace/internal/processorigin"
	"github.com/gma1k/podtrace/internal/procfs"
)

func GenerateCPUUsageReport(allEvents []*events.Event, duration time.Duration) string {
	return GenerateProcessCPUReport(allEvents, duration, nil)
}

// GenerateProcessCPUReport reports CPU time per traced process. kernelNS is
// the kernel's on-CPU time per process ID, which also covers processes that
// exited before /proc could be read; /proc is the fallback for the rest, while
// the pid still belongs to the process the events came from.
func GenerateProcessCPUReport(allEvents []*events.Event, duration time.Duration, kernelNS map[uint32]uint64) string {
	pidActivity := tracker.AnalyzeProcessActivity(allEvents)
	if len(pidActivity) == 0 {
		return GenerateCPUUsageFromProc(duration)
	}

	report := "CPU Usage by Process:\n"

	durationSec := duration.Seconds()
	totalCPUPercent := 0.0

	var holders processorigin.Checker
	pidCPUTimes := make(map[uint32]cpuTimeInfo)
	for _, info := range pidActivity {
		deltaNS := kernelNS[info.Pid]
		held := holders.SameProcess(info.Origin)
		if deltaNS == 0 && held {
			deltaNS = procCPUDeltaNS(info.Pid, duration)
		}
		if deltaNS > 0 {
			cpuPercent := (float64(deltaNS) / 1e9) / durationSec * 100.0
			if maxPercent := 100.0 * float64(runtime.NumCPU()); cpuPercent > maxPercent {
				cpuPercent = maxPercent
			}
			pidCPUTimes[info.Pid] = cpuTimeInfo{
				cpuPercent: cpuPercent,
				cpuTimeSec: float64(deltaNS) / 1e9,
				name:       info.Name,
				held:       held,
			}
		}
	}

	if len(pidCPUTimes) == 0 {
		return report + "  " + cpuUnavailable(pidActivity, &holders) + "\n\n"
	}

	type cpuUsageInfo struct {
		pid        uint32
		name       string
		cpuPercent float64
		cpuTimeSec float64
	}

	var podProcesses []cpuUsageInfo
	var kernelProcesses []cpuUsageInfo

	for pid, cpuInfo := range pidCPUTimes {
		info := cpuUsageInfo{
			pid:        pid,
			name:       cpuInfo.name,
			cpuPercent: cpuInfo.cpuPercent,
			cpuTimeSec: cpuInfo.cpuTimeSec,
		}
		kernel := kernelThreadName(cpuInfo.name)
		if cpuInfo.held {
			kernel = IsKernelThread(pid, cpuInfo.name)
		}
		if kernel {
			kernelProcesses = append(kernelProcesses, info)
		} else {
			podProcesses = append(podProcesses, info)
		}
	}

	byCPU := func(rows []cpuUsageInfo) func(i, j int) bool {
		return func(i, j int) bool {
			if rows[i].cpuPercent != rows[j].cpuPercent {
				return rows[i].cpuPercent > rows[j].cpuPercent
			}
			if rows[i].name != rows[j].name {
				return rows[i].name < rows[j].name
			}
			return rows[i].pid < rows[j].pid
		}
	}
	sort.Slice(podProcesses, byCPU(podProcesses))
	sort.Slice(kernelProcesses, byCPU(kernelProcesses))

	podCPUPercent, kernelCPUPercent := 0.0, 0.0
	for _, info := range podProcesses {
		podCPUPercent += info.cpuPercent
	}
	for _, info := range kernelProcesses {
		kernelCPUPercent += info.cpuPercent
	}
	totalCPUPercent = podCPUPercent + kernelCPUPercent

	shownPod := podProcesses
	if len(shownPod) > config.TopProcessesLimit*2 {
		shownPod = shownPod[:config.TopProcessesLimit*2]
	}
	shownKernel := kernelProcesses
	if len(shownKernel) > config.TopProcessesLimit {
		shownKernel = shownKernel[:config.TopProcessesLimit]
	}
	labelWidth, percentWidth := 0, 0
	for _, rows := range [][]cpuUsageInfo{shownPod, shownKernel} {
		for _, info := range rows {
			labelWidth = max(labelWidth, len(processLabel(info.pid, info.name)))
			percentWidth = max(percentWidth, len(formatCPUPercent(info.cpuPercent)))
		}
	}
	row := func(info cpuUsageInfo) string {
		return fmt.Sprintf("    %-*s  %*s CPU (%s / %.2fs)\n",
			labelWidth, processLabel(info.pid, info.name),
			percentWidth, formatCPUPercent(info.cpuPercent),
			formatCPUTime(info.cpuTimeSec), durationSec)
	}

	if len(podProcesses) > 0 {
		report += "  Pod Processes:\n"
		for _, info := range shownPod {
			report += row(info)
		}
		if extra := len(podProcesses) - len(shownPod); extra > 0 {
			report += fmt.Sprintf("    ... and %d more pod processes\n", extra)
		}
		report += "\n"
	}

	if len(kernelProcesses) > 0 {
		report += "  System/Kernel Processes:\n"
		for _, info := range shownKernel {
			report += row(info)
		}
		if extra := len(kernelProcesses) - len(shownKernel); extra > 0 {
			report += fmt.Sprintf("    ... and %d more system processes\n", extra)
		}
		report += "\n"
	}

	idlePercent := 100.0 - totalCPUPercent
	if idlePercent < 0 {
		idlePercent = 0
	}
	report += fmt.Sprintf("\n  Total CPU usage: %s (%s / %.2fs)\n",
		formatCPUPercent(totalCPUPercent), formatCPUTime(totalCPUPercent*durationSec/100.0), durationSec)
	report += fmt.Sprintf("  Idle time: %s (%.2fs / %.2fs)\n\n",
		formatCPUPercent(idlePercent), idlePercent*durationSec/100.0, durationSec)

	return report
}

// processLabel is a report row's "PID n (name):" column.
func processLabel(pid uint32, name string) string {
	return fmt.Sprintf("PID %d (%s):", pid, name)
}

// formatCPUPercent keeps a small share of the window visible instead of
// rounding it to 0.0%: a short-lived process that ran for a few milliseconds
// of a 15s diagnose is a few hundredths of a percent, and one decimal hid
// every one of them.
func formatCPUPercent(p float64) string {
	switch {
	case p <= 0:
		return "0%"
	case p < 0.01:
		return "<0.01%"
	case p < 1:
		return fmt.Sprintf("%.2f%%", p)
	default:
		return fmt.Sprintf("%.1f%%", p)
	}
}

// formatCPUTime keeps a short-lived process's few milliseconds readable
// instead of rounding them to 0.00s.
func formatCPUTime(sec float64) string {
	if sec < 1 {
		return fmt.Sprintf("%.1fms", sec*1000)
	}
	return fmt.Sprintf("%.2fs", sec)
}

// procCPUDeltaNS is the CPU time /proc shows for pid since the tracer first
// sampled it.
func procCPUDeltaNS(pid uint32, duration time.Duration) uint64 {
	current := getProcessCPUTime(pid)
	totalNS := current.totalNS
	if cached, seen := cache.LookupCPUTime(pid); seen && sameProcessInstance(cached, current) && totalNS >= cached.BaselineNS {
		return totalNS - cached.BaselineNS
	}
	if startedWithin(pid, duration) {
		return totalNS
	}
	return 0
}

// sameProcessInstance reports whether the tracer's baseline was taken from
// the process that holds the pid now.
func sameProcessInstance(cached cache.ProcessCPUTime, current cpuTimeInfo) bool {
	return !current.startKnown || cached.StartTicks == current.startTicks
}

// startedWithin reports whether pid started no longer than window (plus a
// second of slack) ago.
func startedWithin(pid uint32, window time.Duration) bool {
	stat, err := procfs.ReadFile(fmt.Sprintf("%d/stat", pid))
	if err != nil {
		return false
	}
	raw := string(stat)
	rparen := strings.LastIndex(raw, ")")
	if rparen < 0 {
		return false
	}
	fields := strings.Fields(raw[rparen+1:])
	if len(fields) < 20 {
		return false
	}
	startTicks, err := strconv.ParseUint(fields[19], 10, 64)
	if err != nil {
		return false
	}
	uptimeRaw, err := procfs.ReadFile("uptime")
	if err != nil {
		return false
	}
	up := strings.Fields(string(uptimeRaw))
	if len(up) == 0 {
		return false
	}
	uptime, err := strconv.ParseFloat(up[0], 64)
	if err != nil {
		return false
	}
	age := uptime - float64(startTicks)/float64(clockTicksPerSecond())
	return age <= window.Seconds()+1
}

// cpuUnavailable says why no process got a CPU figure, instead of repeating
// the event ranking the Process Activity section already shows.
func cpuUnavailable(activity []tracker.PidInfo, holders *processorigin.Checker) string {
	exited := 0
	for _, a := range activity {
		if _, err := procfs.ReadFile(fmt.Sprintf("%d/stat", a.Pid)); err != nil || !holders.SameProcess(a.Origin) {
			exited++
		}
	}
	n := len(activity)
	noun := "processes"
	if n == 1 {
		noun = "process"
	}
	var why string
	switch {
	case exited == n && n == 1:
		why = "it exited before sampling"
	case exited == n:
		why = "all exited before sampling"
	case exited > 0:
		why = fmt.Sprintf("%d exited before sampling, the rest had no CPU samples", exited)
	default:
		why = "no CPU samples"
	}
	return fmt.Sprintf("CPU time unavailable for the %d traced %s (%s); see Process Activity for event counts.", n, noun, why)
}

type cpuTimeInfo struct {
	totalNS    uint64
	startTicks uint64
	startKnown bool
	cpuPercent float64
	cpuTimeSec float64
	name       string
	held       bool
}

func getProcessCPUTime(pid uint32) cpuTimeInfo {
	data, err := procfs.ReadFile(fmt.Sprintf("%d/stat", pid))
	if err != nil {
		if cached := cache.GetCPUTime(pid); cached.TotalNS > 0 {
			return cpuTimeInfo{totalNS: cached.TotalNS}
		}
		return cpuTimeInfo{}
	}

	raw := string(data)
	rparen := strings.LastIndex(raw, ")")
	if rparen < 0 || rparen+2 > len(raw) {
		return cpuTimeInfo{}
	}
	fields := strings.Fields(raw[rparen+1:])
	if len(fields) < 13 {
		return cpuTimeInfo{}
	}

	utime, _ := strconv.ParseUint(fields[11], 10, 64)
	stime, _ := strconv.ParseUint(fields[12], 10, 64)

	totalNS := (utime + stime) * (1e9 / clockTicksPerSecond())
	info := cpuTimeInfo{totalNS: totalNS}
	if len(fields) >= 20 {
		if start, err := strconv.ParseUint(fields[19], 10, 64); err == nil {
			info.startTicks, info.startKnown = start, true
		}
	}
	return info
}

// clockTicksPerSecond is the unit of /proc/<pid>/stat's times.
func clockTicksPerSecond() uint64 {
	return cache.ClockTicks()
}

// pfKernelThread is PF_KTHREAD in the flags field of /proc/<pid>/stat.
const pfKernelThread = 0x00200000

// IsKernelThread reports whether pid is a kernel thread. The kernel's own
// flag decides while /proc still has the process.
func IsKernelThread(pid uint32, name string) bool {
	if flags, ok := processFlags(pid); ok {
		return flags&pfKernelThread != 0
	}
	return kernelThreadName(name)
}

// processFlags reads the flags field of /proc/<pid>/stat.
func processFlags(pid uint32) (uint64, bool) {
	stat, err := procfs.ReadFile(fmt.Sprintf("%d/stat", pid))
	if err != nil {
		return 0, false
	}
	raw := string(stat)
	rparen := strings.LastIndex(raw, ")")
	if rparen < 0 {
		return 0, false
	}
	fields := strings.Fields(raw[rparen+1:])
	if len(fields) < 7 {
		return 0, false
	}
	flags, err := strconv.ParseUint(fields[6], 10, 64)
	if err != nil {
		return 0, false
	}
	return flags, true
}

// kernelThreadName reports whether name looks like a kernel thread's.
func kernelThreadName(name string) bool {
	kernelPrefixes := []string{
		"kworker",
		"irq/",
		"ksoftirqd",
		"migration",
		"rcu_",
		"rcu_sched",
		"rcu_bh",
		"watchdog",
		"khugepaged",
		"kswapd",
		"kthreadd",
		"jbd2",
		"dmcrypt",
		"kcryptd",
	}

	nameLower := strings.ToLower(name)
	for _, prefix := range kernelPrefixes {
		if strings.HasPrefix(nameLower, prefix) {
			return true
		}
	}

	return strings.HasPrefix(name, "[") && strings.HasSuffix(name, "]")
}

func GenerateCPUUsageFromProc(duration time.Duration) string {
	report := "CPU Usage by Process:\n"
	report += "  No CPU events collected during diagnostic period.\n"
	report += "  This may indicate:\n"
	report += "    - Pod is idle or sleeping\n"
	report += "    - eBPF probes not attached correctly\n"
	report += "    - No processes matching cgroup filter\n"
	report += "  Try:\n"
	report += "    - Longer duration: --diagnose 30s\n"
	report += "    - Check pod is active: kubectl logs <pod-name>\n"
	report += "    - Verify eBPF attachment (check stderr output)\n\n"
	return report
}
