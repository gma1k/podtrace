package tracer

import (
	"strings"
	"sync"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/asm"
	"github.com/cilium/ebpf/btf"
	"go.uber.org/zap"

	"github.com/gma1k/podtrace/internal/ebpf/probes"
	"github.com/gma1k/podtrace/internal/logger"
	"github.com/gma1k/podtrace/internal/safeconv"
)

// funcRetAvailable reports whether the kernel lets an fexit program read the
// return value with bpf_get_func_ret, which arrived in 5.17.
var funcRetAvailable = sync.OnceValue(func() bool {
	prog, err := ebpf.NewProgram(&ebpf.ProgramSpec{
		Type:       ebpf.Tracing,
		AttachType: ebpf.AttachTraceFExit,
		AttachTo:   "bpf_init",
		License:    "GPL",
		Instructions: asm.Instructions{
			asm.Mov.Reg(asm.R2, asm.RFP),
			asm.Add.Imm(asm.R2, -8),
			asm.FnGetFuncRet.Call(),
			asm.Mov.Imm(asm.R0, 0),
			asm.Return(),
		},
	})
	if err != nil {
		return false
	}
	_ = prog.Close()
	return true
})

const (
	// maxTracedArguments is the kernel's MAX_BPF_FUNC_ARGS: it refuses to trace
	// a function that takes more.
	maxTracedArguments = 12
	contextSlotBytes   = 8
)

// readReturnFromContext replaces a program's bpf_get_func_ret calls with a
// direct read of the return value, which an fexit program finds in its context
// after the function's arguments.
func readReturnFromContext(prog *ebpf.ProgramSpec, fn *btf.Func) bool {
	proto, ok := fn.Type.(*btf.FuncProto)
	if !ok {
		return false
	}
	arguments := len(proto.Params)
	if arguments > maxTracedArguments {
		return false
	}
	returnSlot := int16(arguments) * contextSlotBytes

	var calls []asm.RawInstructionOffset
	for iter := prog.Instructions.Iterate(); iter.Next(); {
		if isFuncRetCall(iter.Ins) {
			calls = append(calls, iter.Offset)
		}
	}
	for iter := prog.Instructions.Iterate(); iter.Next(); {
		if jumpCrosses(iter.Ins, iter.Offset, calls) {
			return false
		}
	}

	rewritten := make(asm.Instructions, 0, len(prog.Instructions)+2*len(calls))
	for _, ins := range prog.Instructions {
		if !isFuncRetCall(&ins) {
			rewritten = append(rewritten, ins)
			continue
		}
		load := asm.LoadMem(asm.R0, asm.R1, returnSlot, asm.DWord)
		load.Metadata = ins.Metadata
		rewritten = append(rewritten, load,
			asm.StoreMem(asm.R2, 0, asm.R0, asm.DWord),
			asm.Mov.Imm(asm.R0, 0))
	}
	prog.Instructions = rewritten
	return true
}

func isFuncRetCall(ins *asm.Instruction) bool {
	return ins.IsBuiltinCall() && ins.Constant == int64(asm.FnGetFuncRet)
}

// jumpCrosses reports whether ins jumps over, or back to, one of the calls:
// its distance would be wrong once the call takes more than one instruction.
func jumpCrosses(ins *asm.Instruction, at asm.RawInstructionOffset, calls []asm.RawInstructionOffset) bool {
	op := ins.OpCode
	if !op.Class().IsJump() || op.JumpOp() == asm.Call || op.JumpOp() == asm.Exit {
		return false
	}
	distance := int64(ins.Offset)
	if op.Class() == asm.Jump32Class && op.JumpOp() == asm.Ja {
		distance = ins.Constant
	}
	from := safeconv.Uint64ToInt64(uint64(at))
	to := safeconv.AddInt64(from+1, distance)
	for _, call := range calls {
		position := safeconv.Uint64ToInt64(uint64(call))
		if (from < position) != (to <= position) {
			return true
		}
	}
	return false
}

// pruneReturnTracingIfUnsupported drops the return probes' fexit builds the
// kernel cannot load, which would otherwise fail the whole collection.
func pruneReturnTracingIfUnsupported(spec *ebpf.CollectionSpec, btfFromFile bool) {
	reason := ""
	var kernel *btf.Spec
	switch {
	case btfFromFile:
		reason = "BTF is supplied from a file"
	case !tracingProgramsAvailable():
		reason = "the kernel lacks the tracing program type"
	default:
		k, err := loadKernelBTF()
		if err != nil {
			reason = "the kernel's BTF cannot be read: " + err.Error()
		}
		kernel = k
	}

	var dropped []string
	for _, name := range probes.ReturnTracingPrograms() {
		prog, ok := spec.Programs[name]
		if !ok {
			continue
		}
		if reason == "" {
			var fn *btf.Func
			if err := kernel.TypeByName(prog.AttachTo, &fn); err == nil &&
				(funcRetAvailable() || readReturnFromContext(prog, fn)) {
				continue
			}
		}
		delete(spec.Programs, name)
		dropped = append(dropped, name)
	}
	if len(dropped) == 0 {
		return
	}
	if reason == "" {
		reason = "their kernel functions are not in the kernel's BTF, or their return value cannot be read"
	}
	logger.Info("Return probes will use kretprobes rather than fexit, so they can drop returns on a busy node",
		zap.String("reason", reason), zap.String("programs", strings.Join(dropped, ",")))
}
