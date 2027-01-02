package tracer

import (
	"errors"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
)

func returnSpec() *ebpf.CollectionSpec {
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"kretprobe_tcp_recvmsg": {AttachTo: "tcp_recvmsg"}}}
	targets := map[string]string{
		"fexit_tcp_recvmsg": "tcp_recvmsg", "fexit_tcp_sendmsg": "tcp_sendmsg",
		"fexit_udp_recvmsg": "udp_recvmsg", "fexit_udp_sendmsg": "udp_sendmsg",
		"fexit_udpv6_recvmsg": "udpv6_recvmsg", "fexit_udpv6_sendmsg": "udpv6_sendmsg",
		"fexit_http_tcp_recvmsg": "tcp_recvmsg", "fexit_h2_tcp_recvmsg": "tcp_recvmsg",
		"fexit_h2_tcp_sendmsg": "tcp_sendmsg", "fexit_unix_stream_recvmsg": "unix_stream_recvmsg",
		"fexit_do_futex": "do_futex",
	}
	for _, name := range probes.ReturnTracingPrograms() {
		spec.Programs[name] = &ebpf.ProgramSpec{AttachTo: targets[name]}
	}
	return spec
}

func withFuncRet(t *testing.T, available bool) {
	t.Helper()
	orig := funcRetAvailable
	t.Cleanup(func() { funcRetAvailable = orig })
	funcRetAvailable = func() bool { return available }
}

func fexitLeft(spec *ebpf.CollectionSpec) []string {
	var out []string
	for _, name := range probes.ReturnTracingPrograms() {
		if _, ok := spec.Programs[name]; ok {
			out = append(out, name)
		}
	}
	return out
}

var allReturnTargets = []string{"tcp_recvmsg", "tcp_sendmsg", "udp_recvmsg", "udp_sendmsg", "udpv6_recvmsg", "udpv6_sendmsg", "unix_stream_recvmsg", "do_futex"}

func TestTheFexitReturnsAreKeptWhereTheKernelCanLoadThem(t *testing.T) {
	withKernel(t, true, kernelWith(t, allReturnTargets...), nil)
	withFuncRet(t, true)
	spec := returnSpec()
	pruneReturnTracingIfUnsupported(spec, false)
	if got := fexitLeft(spec); len(got) != len(probes.ReturnTracingPrograms()) {
		t.Errorf("%d fexit returns left, want all", len(got))
	}
	if _, ok := spec.Programs["kretprobe_tcp_recvmsg"]; !ok {
		t.Error("the kretprobe was dropped; it is the fallback where an fexit cannot attach")
	}
}

func TestTheFexitReturnsAreDroppedWhereTheKernelCannotLoadThem(t *testing.T) {
	for name, c := range map[string]struct {
		fromFile, tracing, funcRet bool
		err                        error
	}{
		"btf from a file":       {fromFile: true, tracing: true, funcRet: true},
		"no tracing programs":   {tracing: false, funcRet: true},
		"kernel btf unreadable": {tracing: true, funcRet: true, err: errors.New("no /sys/kernel/btf/vmlinux")},
	} {
		t.Run(name, func(t *testing.T) {
			var kernel *btf.Spec
			if c.err == nil {
				kernel = kernelWith(t, allReturnTargets...)
			}
			withKernel(t, c.tracing, kernel, c.err)
			withFuncRet(t, c.funcRet)
			spec := returnSpec()
			pruneReturnTracingIfUnsupported(spec, c.fromFile)
			if got := fexitLeft(spec); len(got) != 0 {
				t.Errorf("left %v; loading them would fail the whole collection", got)
			}
		})
	}
}

func TestOnlyTheReturnWhoseFunctionIsMissingIsDropped(t *testing.T) {
	withKernel(t, true, kernelWith(t, "tcp_recvmsg", "tcp_sendmsg", "udp_recvmsg", "udp_sendmsg", "udpv6_recvmsg", "udpv6_sendmsg", "unix_stream_recvmsg"), nil)
	withFuncRet(t, true)
	spec := returnSpec()
	pruneReturnTracingIfUnsupported(spec, false)
	if _, ok := spec.Programs["fexit_do_futex"]; ok {
		t.Error("fexit_do_futex kept though the kernel has no do_futex")
	}
	if got := len(fexitLeft(spec)); got != len(probes.ReturnTracingPrograms())-1 {
		t.Errorf("%d left, want every other one", got)
	}
}

func instructionsReadingTheReturn(before ...asm.Instruction) asm.Instructions {
	return append(before,
		asm.Mov.Reg(asm.R2, asm.RFP),
		asm.Add.Imm(asm.R2, -8),
		asm.FnGetFuncRet.Call().WithSource(asm.Comment("the read")),
		asm.LoadMem(asm.R0, asm.RFP, -8, asm.DWord),
		asm.Return(),
	)
}

func functionTaking(arguments int) *btf.Func {
	return &btf.Func{Name: "f", Type: &btf.FuncProto{Params: make([]btf.FuncParam, arguments)}}
}

func TestTheReturnIsReadAfterTheKernelsOwnArguments(t *testing.T) {
	for _, arguments := range []int{0, 5, 6, maxTracedArguments} {
		prog := &ebpf.ProgramSpec{Instructions: instructionsReadingTheReturn()}
		if !readReturnFromContext(prog, functionTaking(arguments)) {
			t.Fatalf("%d arguments: the program was refused", arguments)
		}
		if len(prog.Instructions) != 7 {
			t.Fatalf("%d arguments: %d instructions, want the call replaced by three", arguments, len(prog.Instructions))
		}
		load := prog.Instructions[2]
		if load.OpCode != asm.LoadMemOp(asm.DWord) || load.Src != asm.R1 || load.Dst != asm.R0 || int(load.Offset) != 8*arguments {
			t.Errorf("%d arguments: read %v, want the slot after them", arguments, load)
		}
		if load.Source() == nil {
			t.Errorf("%d arguments: the source line of the call was lost", arguments)
		}
		if store := prog.Instructions[3]; store.OpCode != asm.StoreMemOp(asm.DWord) || store.Dst != asm.R2 || store.Src != asm.R0 {
			t.Errorf("%d arguments: stored with %v, want the value where the helper puts it", arguments, store)
		}
	}
}

func TestAJumpAcrossTheReadKeepsTheProgramAsItWas(t *testing.T) {
	jump := func(offset int16) asm.Instruction {
		ins := asm.JEq.Imm(asm.R1, 0, "")
		ins.Offset = offset
		return ins
	}
	long := func(distance int64) asm.Instruction {
		return asm.Instruction{OpCode: asm.OpCode(asm.Jump32Class).SetJumpOp(asm.Ja), Constant: distance}
	}
	back := func(offset int16) asm.Instructions {
		ins := instructionsReadingTheReturn()
		return append(ins[:3:3], append(asm.Instructions{jump(offset)}, ins[3:]...)...)
	}
	for name, tc := range map[string]struct {
		instructions asm.Instructions
		want         bool
	}{
		"forward onto the read":    {instructionsReadingTheReturn(jump(2)), true},
		"forward past the read":    {instructionsReadingTheReturn(jump(3)), false},
		"long jump onto the read":  {instructionsReadingTheReturn(long(2)), true},
		"long jump past the read":  {instructionsReadingTheReturn(long(3)), false},
		"after the read, forward":  {back(1), true},
		"after the read, and back": {back(-2), false},
	} {
		t.Run(name, func(t *testing.T) {
			before := len(tc.instructions)
			prog := &ebpf.ProgramSpec{Instructions: tc.instructions}
			if got := readReturnFromContext(prog, functionTaking(5)); got != tc.want {
				t.Fatalf("rewritten %v, want %v", got, tc.want)
			}
			if !tc.want && len(prog.Instructions) != before {
				t.Error("a refused program was changed")
			}
		})
	}
}

func TestAFunctionWithMoreArgumentsThanTheKernelTracesIsRefused(t *testing.T) {
	prog := &ebpf.ProgramSpec{Instructions: instructionsReadingTheReturn()}
	if readReturnFromContext(prog, functionTaking(maxTracedArguments+1)) {
		t.Error("the kernel cannot trace this function, so its program must be dropped")
	}
}

func TestAFunctionWithoutAPrototypeIsRefused(t *testing.T) {
	if readReturnFromContext(&ebpf.ProgramSpec{}, &btf.Func{Name: "f", Type: &btf.Void{}}) {
		t.Error("the argument count is unknown, so the return slot is too")
	}
}

func TestAReturnTheKernelCannotReadEitherWayIsDropped(t *testing.T) {
	withKernel(t, true, kernelWith(t, allReturnTargets...), nil)
	withFuncRet(t, false)
	spec := returnSpec()
	crossing := asm.JEq.Imm(asm.R1, 0, "")
	crossing.Offset = 3
	spec.Programs["fexit_do_futex"].Instructions = instructionsReadingTheReturn(crossing)
	spec.Programs["fexit_tcp_recvmsg"].Instructions = instructionsReadingTheReturn()
	pruneReturnTracingIfUnsupported(spec, false)
	if spec.Programs["fexit_do_futex"] != nil {
		t.Error("fexit_do_futex kept though its return value cannot be read")
	}
	if got := len(fexitLeft(spec)); got != len(probes.ReturnTracingPrograms())-1 {
		t.Errorf("%d left, want every other one", got)
	}
}

func TestTheFuncRetProbeAnswersWithoutPanicking(t *testing.T) {
	_ = funcRetAvailable()
}

func TestAnObjectWithoutTheFexitBuildsIsLeftAlone(t *testing.T) {
	withKernel(t, true, kernelWith(t, allReturnTargets...), nil)
	withFuncRet(t, true)
	spec := &ebpf.CollectionSpec{Programs: map[string]*ebpf.ProgramSpec{"kretprobe_tcp_recvmsg": {AttachTo: "tcp_recvmsg"}}}
	pruneReturnTracingIfUnsupported(spec, false)
	if len(spec.Programs) != 1 {
		t.Errorf("programs %v, want the kretprobe untouched", spec.Programs)
	}
}
