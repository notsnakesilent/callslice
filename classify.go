package main

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"
)

type category string

const (
	catSyscall    category = "DIRECT_SYSCALL"
	catPEBWalk    category = "PEB_WALK"
	catDynamicAPI category = "DYNAMIC_API_RESOLVE"
	catObfuscated category = "OBFUSCATED_TARGET"
	catIAT        category = "IAT_RESOLVED"
	catStaticFPtr category = "STATIC_FPTR"
	catJumpTable  category = "JUMP_TABLE"
	catVTable     category = "VTABLE_CALL"
	catCallback   category = "CALLBACK_OR_ARG"
	catUnknown    category = "UNKNOWN"
)

type verdict struct {
	cat        category
	sev        string
	conf       float64
	detail     string
	reason     string
	resolvedVA uint64
	suspicious bool
	target     string
	via        string
}

func classify(sd *sliceData, p *peFile) verdict {
	v := classifyInner(sd, p)
	if sd.cfgWrapped && v.detail != "" {
		v.detail = "[CFG] " + v.detail
	}
	return v
}

func classifyInner(sd *sliceData, p *peFile) verdict {
	if sd.isCFGCheck {
		return verdict{cat: catStaticFPtr, sev: "info", conf: 1.0, detail: "__guard_check_icall_fptr", resolvedVA: p.cfgCheckVA}
	}

	if sd.kind == sinkSyscall {
		d := "syscall instruction"
		if sd.hasFolded {
			d = fmt.Sprintf("SSN 0x%x", sd.folded)
		} else if len(sd.segRefs) > 0 {
			d = "syscall with TEB/PEB access"
		} else if sd.bitwiseObf {
			d = "obfuscated SSN calculation"
		}
		return verdict{cat: catSyscall, sev: "high", conf: 0.95, detail: d, suspicious: true}
	}

	// PEB_WALK needs a resolved target; a plain PEB read is not a walk
	if sd.origin.target == oLdr {
		return verdict{cat: catPEBWalk, sev: "high", conf: 0.95, detail: "PEB->Ldr walk " + sd.origin.path, suspicious: true}
	}

	if sd.resolver != "" {
		d := sd.resolver
		if sd.resolvedAPI != "" {
			d = fmt.Sprintf("%s -> %q", sd.resolver, sd.resolvedAPI)
		}
		return verdict{cat: catDynamicAPI, sev: "high", conf: 0.92, detail: d, suspicious: true, target: sd.resolvedAPI, via: sd.resolver}
	}

	if sd.resolverClobbered {
		d := "call target comes from a register the resolver call clobbers"
		if sd.resolverClobberedBy != "" {
			d = sd.resolverClobberedBy + " return does not reach the call"
		}
		return verdict{cat: catUnknown, sev: "low", conf: 0.40, detail: d, reason: "resolver_ret_clobbered"}
	}

	if sd.directIAT != nil {
		return verdict{cat: catIAT, sev: "info", conf: 1.0, detail: sd.directIAT.full(), resolvedVA: sd.directIAT.va}
	}

	if len(sd.iatRefs) > 0 && !sd.bitwiseObf && !sd.arithOp {
		sym := sd.iatRefs[0]
		return verdict{cat: catIAT, sev: "info", conf: 0.95, detail: sym.full(), resolvedVA: sym.va}
	}

	if sd.bitwiseObf {
		d := "bitwise transform on target pointer"
		var va uint64
		if sd.hasFolded {
			va = sd.folded
			d = fmtTarget(va, p)
		} else if sd.crossedLoop {
			d = "bitwise transform inside loop (fold skipped)"
		} else if sd.nonDomBranch {
			d = "bitwise transform across branch (fold skipped)"
		}
		if sd.multiStore {
			d += "; target slot written by 2 values (branch union)"
		}
		return verdict{cat: catObfuscated, sev: "high", conf: 0.88, detail: d, resolvedVA: va, suspicious: true}
	}

	if (sd.origin.target == oTEB || sd.origin.target == oTEBData) && !sd.origin.vtShape {
		return verdict{cat: catCallback, sev: "low", conf: 0.6, detail: fmt.Sprintf("callback from thread state (TEB+0x%x)", sd.origin.tebOff)}
	}

	if sd.kind == sinkJmp && isJumpTable(sd) {
		d := "indexed jump table"
		conf := 0.78
		if sd.fromRData && sd.boundsCheck {
			d = "bounded .rdata switch table"
			conf = 0.96
		} else if sd.fromRData {
			d = ".rdata switch table"
			conf = 0.84
		}
		return verdict{cat: catJumpTable, sev: "info", conf: conf, detail: d}
	}

	if sd.arithOp && (sd.hasFolded || sd.ripConst) && !sd.indexedLoad {
		if !sd.hasFolded || (sd.folded != 0 && p.isExec(sd.folded)) {
			d := "computed target address"
			var va uint64
			if sd.hasFolded {
				va = sd.folded
				d = fmtTarget(va, p)
			}
			return verdict{cat: catObfuscated, sev: "medium", conf: 0.75, detail: d, resolvedVA: va, suspicious: true}
		}
	}

	if ((sd.ripConst && sd.derefs >= 1) || sd.indexedLoad) && sd.fromRData && !sd.bitwiseObf {
		return verdict{cat: catStaticFPtr, sev: "info", conf: 0.85, detail: ".rdata function pointer table"}
	}

	if (sd.kind == sinkCall || sd.kind == sinkJmp) && !sd.indexedLoad && (sd.derefs >= 2 || (sd.sinkDeref && sd.derefs == 1 && sd.fromRData && sd.sinkMem.Base != 0 && sd.sinkMem.Index == 0)) {
		d := "double dereference (object -> vtable)"
		if sd.sinkDeref && sd.sinkMem.Disp != 0 {
			d = fmt.Sprintf("vtable slot +0x%x", sd.sinkMem.Disp)
		}
		return verdict{cat: catVTable, sev: "info", conf: 0.82, detail: d}
	}

	if sd.staticRData != 0 && !sd.bitwiseObf && !sd.arithOp {
		d := fmt.Sprintf(".rdata slot 0x%x", sd.staticRData)
		var va uint64
		if sd.hasFolded {
			va = sd.folded
			d = fmtTarget(va, p)
		}
		return verdict{cat: catStaticFPtr, sev: "info", conf: 0.90, detail: d, resolvedVA: va}
	}

	if sd.hasFolded {
		if sym, ok := p.imports[sd.folded]; ok {
			return verdict{cat: catIAT, sev: "info", conf: 0.90, detail: sym.full(), resolvedVA: sym.va}
		}
		if p.isExec(sd.folded) {
			return verdict{cat: catStaticFPtr, sev: "info", conf: 0.88, detail: fmtTarget(sd.folded, p), resolvedVA: sd.folded}
		}
	}

	if d, ok := matchArgCallback(sd, p.bits); ok {
		return verdict{cat: catCallback, sev: "low", conf: 0.65, detail: d}
	}

	if len(sd.openGlobals) > 0 && ((!sd.hitDepth && !sd.hitBudget) || (len(sd.openRegs) == 0 && len(sd.openSlots) == 0)) {
		gva := sd.openGlobals[0]
		secName := ".data"
		if s := p.sectionAt(gva); s != nil {
			secName = s.name
		}
		return verdict{cat: catStaticFPtr, sev: "info", conf: 0.75, detail: fmt.Sprintf("global ptr 0x%x (%s)", gva, secName), resolvedVA: gva}
	}

	d := "unresolved indirect transfer"
	reason := unknownReason(sd)
	if len(sd.producers) > 0 {
		d = "returned from " + sd.producers[0]
	} else {
		d = "unresolved (" + reason + ")"
	}
	return verdict{cat: catUnknown, sev: "low", conf: 0.40, detail: d, reason: reason}
}

func unknownReason(sd *sliceData) string {
	switch {
	case sd.resolverClobbered:
		return "resolver_ret_clobbered"
	case sd.hitBudget:
		return "budget"
	case sd.hitDepth:
		return "depth"
	case sd.crossedLoop || sd.nonDomBranch:
		return "loop_or_branch"
	case len(sd.producers) > 0:
		return "interproc_call"
	case sd.derefs > 0 || sd.indexedLoad || len(sd.openSlots) > 0:
		return "mem_alias"
	case len(sd.openRegs) > 0:
		hasArg, hasVol := false, false
		for _, r := range sd.openRegs {
			if isWin64Arg(r) {
				hasArg = true
			} else if r == x86asm.RAX || r == x86asm.R10 || r == x86asm.R11 {
				hasVol = true
			}
		}
		if hasArg {
			return "reg_entry_arg"
		}
		if hasVol {
			return "reg_entry_volatile"
		}
		return "reg_entry_callee"
	default:
		return "other"
	}
}

func isJumpTable(sd *sliceData) bool {
	if sd.indexedLoad {
		return true
	}
	for _, in := range sd.insns {
		if in.inst.Op == x86asm.MOVSXD && sd.arithOp && (sd.fromRData || sd.ripConst) {
			return true
		}
	}
	return false
}

func matchArgCallback(sd *sliceData, bits int) (string, bool) {
	if sd.hitDepth || sd.hitBudget {
		return "", false
	}
	if bits == 64 {
		for _, r := range sd.openRegs {
			if isWin64Arg(r) {
				return fmt.Sprintf("from arg %s", r), true
			}
		}
		for _, sl := range sd.openSlots {
			if sl.base == x86asm.RSP && sl.disp >= 0x28 {
				return fmt.Sprintf("from stack arg [%s+0x%x]", sl.base, sl.disp), true
			}
		}
		return "", false
	}
	for _, sl := range sd.openSlots {
		if sl.base == x86asm.RBP && sl.disp >= 8 {
			return fmt.Sprintf("from stack arg [%s+0x%x]", sl.base, sl.disp), true
		}
	}
	return "", false
}

func fmtTarget(va uint64, p *peFile) string {
	if sym, ok := p.imports[va]; ok {
		return fmt.Sprintf("resolved -> %s (0x%x)", sym.full(), va)
	}
	if name, ok := p.exports[va]; ok {
		return fmt.Sprintf("resolved -> %s (0x%x)", name, va)
	}
	if s := p.sectionAt(va); s != nil {
		return fmt.Sprintf("resolved -> 0x%x (%s)", va, s.name)
	}
	return fmt.Sprintf("resolved -> 0x%x", va)
}
