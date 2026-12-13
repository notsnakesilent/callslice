package main

import (
	"fmt"

	"golang.org/x/arch/x86/x86asm"
)

type origin uint8

const (
	oNone origin = iota
	oTEBData
	oTEB     // the TEB self pointer
	oPEBData // a PEB field other than Ldr
	oPEB     // the PEB pointer
	oLdr     // PEB->Ldr or anything derived from it
)

func joinOrigin(a, b origin) origin {
	switch {
	case a == oLdr || b == oLdr:
		return oLdr
	case a == oPEB || a == oPEBData || b == oPEB || b == oPEBData:
		return oPEBData
	case a == oTEB || a == oTEBData || b == oTEB || b == oTEBData:
		return oTEBData
	}
	return oNone
}

type originInfo struct {
	target  origin
	vtShape bool   // target = [[obj+0]+slot]
	path    string // e.g. "gs:[0x60] -> +0x18"
	tebOff  int64  // first TEB offset touched, for the detail
}

func segOf(inst x86asm.Inst, m x86asm.Mem) x86asm.Reg {
	if m.Segment == x86asm.GS || m.Segment == x86asm.FS {
		return m.Segment
	}
	for _, p := range inst.Prefix {
		if p == 0 {
			break
		}
		switch p & 0xff {
		case x86asm.PrefixGS:
			return x86asm.GS
		case x86asm.PrefixFS:
			return x86asm.FS
		}
	}
	return 0
}

func segRef(inst x86asm.Inst, m x86asm.Mem, bits int) (string, bool) {
	s := segOf(inst, m)
	if (bits == 64 && s == x86asm.GS) || (bits == 32 && s == x86asm.FS) {
		name := "gs"
		if s == x86asm.FS {
			name = "fs"
		}
		return fmt.Sprintf("%s:[0x%x]", name, m.Disp), true
	}
	return "", false
}

func traceOrigin(sd *sliceData, p *peFile) originInfo {
	pebOff, ldrOff, selfOff := int64(0x60), int64(0x18), int64(0x30)
	envSeg, segName := x86asm.GS, "gs"
	if p.bits == 32 {
		pebOff, ldrOff, selfOff = 0x30, 0x0c, 0x18
		envSeg, segName = x86asm.FS, "fs"
	}

	type regInfo struct {
		o        origin
		zeroLoad bool // last write was a load from [x+0]
		vt       bool // last write was [[obj+0]+slot]
	}
	regs := make(map[x86asm.Reg]regInfo)
	slots := make(map[stackSlot]origin)
	var stk []origin
	var info originInfo
	info.tebOff = -1
	path := ""

	get := func(r x86asm.Reg) regInfo { return regs[canonReg(r)] }

	srcOrigin := func(in insn, arg x86asm.Arg) origin {
		switch a := arg.(type) {
		case x86asm.Reg:
			return get(a).o
		case x86asm.Mem:
			if isStackBase(a.Base) && a.Index == 0 && segOf(in.inst, a) == 0 {
				return slots[stackSlot{base: canonReg(a.Base), disp: a.Disp}]
			}
		}
		return oNone
	}

	// origin of a value loaded from memory operand m
	loadOrigin := func(in insn, m x86asm.Mem) origin {
		if s := segOf(in.inst, m); s != 0 {
			if s != envSeg {
				return oNone
			}
			disp := m.Disp
			switch {
			case m.Base == 0 && m.Index == 0:
			case m.Index == 0:
				off, ok := sd.segOff[in.va]
				if !ok {
					return oTEBData
				}
				disp = off
			default:
				return oTEBData
			}
			if info.tebOff < 0 {
				info.tebOff = disp
			}
			switch disp {
			case selfOff:
				return oTEB
			case pebOff:
				if path == "" {
					path = fmt.Sprintf("%s:[0x%x]", segName, disp)
				}
				return oPEB
			}
			return oTEBData
		}
		if isStackBase(m.Base) && m.Index == 0 {
			return slots[stackSlot{base: canonReg(m.Base), disp: m.Disp}]
		}
		b, x := get(m.Base).o, get(m.Index).o
		if m.Base == 0 {
			b = oNone
		}
		if m.Index == 0 {
			x = oNone
		}
		if b == oLdr || x == oLdr {
			return oLdr
		}
		if m.Index == 0 {
			switch b {
			case oTEB:
				if m.Disp == pebOff {
					if path == "" {
						path = fmt.Sprintf("%s:[0x%x]+0x%x", segName, selfOff, m.Disp)
					}
					return oPEB
				}
				if info.tebOff < 0 {
					info.tebOff = m.Disp
				}
				return oTEBData
			case oPEB:
				if m.Disp == ldrOff {
					path += fmt.Sprintf(" -> +0x%x (Ldr)", m.Disp)
					return oLdr
				}
				return oPEBData
			}
		}
		return joinOrigin(b, x)
	}

	setReg := func(dst x86asm.Arg, ri regInfo) {
		if r, ok := dst.(x86asm.Reg); ok {
			if c := canonReg(r); c != 0 {
				regs[c] = ri
			}
		}
	}

	for _, in := range sd.insns {
		op := in.inst.Op
		a0, a1 := in.inst.Args[0], in.inst.Args[1]

		switch op {
		case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD:
			switch d := a0.(type) {
			case x86asm.Reg:
				switch s := a1.(type) {
				case x86asm.Reg:
					setReg(d, get(s))
				case x86asm.Mem:
					ri := regInfo{o: loadOrigin(in, s)}
					if segOf(in.inst, s) == 0 && !isStackBase(s.Base) && s.Index == 0 && s.Base != 0 {
						ri.zeroLoad = s.Disp == 0
						ri.vt = get(s.Base).zeroLoad
					}
					setReg(d, ri)
				default:
					setReg(d, regInfo{})
				}
			case x86asm.Mem:
				if isStackBase(d.Base) && d.Index == 0 && segOf(in.inst, d) == 0 {
					slots[stackSlot{base: canonReg(d.Base), disp: d.Disp}] = srcOrigin(in, a1)
				}
			}

		case x86asm.LEA:
			if m, ok := a1.(x86asm.Mem); ok {
				o := oNone
				if m.Base != 0 && m.Base != x86asm.RIP {
					o = get(m.Base).o
				}
				if m.Index != 0 {
					o = joinOrigin(o, get(m.Index).o)
				}
				// pointer into the struct, not the struct itself
				switch o {
				case oTEB:
					o = oTEBData
				case oPEB:
					o = oPEBData
				}
				setReg(a0, regInfo{o: o})
			}

		case x86asm.XCHG:
			r0, ok0 := a0.(x86asm.Reg)
			r1, ok1 := a1.(x86asm.Reg)
			if ok0 && ok1 {
				v0, v1 := get(r0), get(r1)
				setReg(r0, v1)
				setReg(r1, v0)
			}

		case x86asm.PUSH:
			stk = append(stk, srcOrigin(in, a0))

		case x86asm.POP:
			o := oNone
			if len(stk) > 0 {
				o = stk[len(stk)-1]
				stk = stk[:len(stk)-1]
			}
			setReg(a0, regInfo{o: o})

		case x86asm.CALL:
			delete(regs, x86asm.RAX)

		case x86asm.XOR, x86asm.SUB:
			if r0, ok0 := a0.(x86asm.Reg); ok0 {
				if r1, ok1 := a1.(x86asm.Reg); ok1 && canonReg(r0) == canonReg(r1) {
					setReg(r0, regInfo{})
					continue
				}
			}
			fallthrough

		default:
			if r, ok := a0.(x86asm.Reg); ok {
				o := get(r).o
				for _, a := range in.inst.Args[1:] {
					if a == nil {
						break
					}
					if m, ok := a.(x86asm.Mem); ok {
						o = joinOrigin(o, loadOrigin(in, m))
					} else {
						o = joinOrigin(o, srcOrigin(in, a))
					}
				}
				setReg(r, regInfo{o: o})
			}
		}
	}

	switch {
	case sd.cfgWrapped || sd.kind == sinkSyscall:
		ri := regs[x86asm.RAX]
		info.target, info.vtShape = ri.o, ri.vt
	default:
		switch a := sd.sink.inst.Args[0].(type) {
		case x86asm.Reg:
			ri := get(a)
			info.target, info.vtShape = ri.o, ri.vt
		case x86asm.Mem:
			if segOf(sd.sink.inst, a) == 0 && a.Base != 0 && !isStackBase(a.Base) {
				info.target = loadOrigin(sd.sink, a)
				info.vtShape = a.Index == 0 && get(a.Base).zeroLoad
			}
		}
	}
	info.path = path
	return info
}

func (cfg *fnCFG) segOffsets() map[uint64]int64 {
	cfg.segOnce.Do(func() {
		off := make(map[uint64]int64)
		var dom [][]uint64
		if len(cfg.blocks) > 1 {
			dom = getDominators(cfg)
		}
		for i, in := range cfg.insns {
			for _, a := range in.inst.Args[1:] {
				m, ok := a.(x86asm.Mem)
				if !ok || segOf(in.inst, m) == 0 || m.Index != 0 || m.Base == 0 || m.Base == x86asm.RIP {
					continue
				}
				if v, ok := cfg.regConstAt(i, canonReg(m.Base), dom); ok {
					off[in.va] = v + m.Disp
				}
			}
		}
		cfg.segOff = off
	})
	return cfg.segOff
}

func (cfg *fnCFG) regConstAt(i int, reg x86asm.Reg, dom [][]uint64) (int64, bool) {
	from := max(i-96, 0)
	for k := i - 1; k >= from; k-- {
		in := cfg.insns[k]
		dst, ok := in.inst.Args[0].(x86asm.Reg)
		if !ok || canonReg(dst) != reg {
			continue
		}
		if dom != nil {
			bi, ri := cfg.blkOf[k], cfg.blkOf[i]
			if bi != ri && !bitHas(dom[ri], bi) {
				return 0, false
			}
		}
		a1 := in.inst.Args[1]
		if in.inst.Op == x86asm.XOR {
			if r, ok := a1.(x86asm.Reg); ok && canonReg(r) == reg {
				return 0, true
			}
			return 0, false
		}
		switch in.inst.Op {
		case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD:
		default:
			return 0, false
		}
		if imm, ok := a1.(x86asm.Imm); ok {
			return int64(imm), true
		}
		if m, ok := a1.(x86asm.Mem); ok && isStackBase(m.Base) && m.Index == 0 && segOf(in.inst, m) == 0 {
			base, disp := canonReg(m.Base), m.Disp
			for j := k - 1; j >= from; j-- {
				st := cfg.insns[j]
				sm, ok := st.inst.Args[0].(x86asm.Mem)
				if !ok || !isStackBase(sm.Base) || sm.Index != 0 || canonReg(sm.Base) != base || sm.Disp != disp {
					continue
				}
				if imm, ok := st.inst.Args[1].(x86asm.Imm); ok {
					return int64(imm), true
				}
				return 0, false
			}
		}
		return 0, false
	}
	return 0, false
}

func envOffsets(p *peFile) (pebOff, ldrOff, selfOff int64, seg x86asm.Reg) {
	if p.bits == 32 {
		return 0x30, 0x0c, 0x18, x86asm.FS
	}
	return 0x60, 0x18, 0x30, x86asm.GS
}

func segDisp(cfg *fnCFG, in insn, m x86asm.Mem, seg x86asm.Reg) (int64, bool) {
	if segOf(in.inst, m) != seg {
		return 0, false
	}
	if m.Base == 0 && m.Index == 0 {
		return m.Disp, true
	}
	if m.Index != 0 {
		return 0, false
	}
	off, ok := cfg.segOffsets()[in.va]
	return off, ok
}

func fnReadsPEB(cfg *fnCFG, p *peFile) bool {
	pebOff, _, _, seg := envOffsets(p)
	for _, in := range cfg.insns {
		for _, a := range in.inst.Args[1:] {
			m, ok := a.(x86asm.Mem)
			if !ok {
				continue
			}
			if off, ok := segDisp(cfg, in, m, seg); ok && off == pebOff {
				return true
			}
		}
	}
	return false
}

func fnReadsPEBLdr(cfg *fnCFG, p *peFile, pebSrc map[uint64]bool) bool {
	pebOff, ldrOff, selfOff, seg := envOffsets(p)
	const (
		valNone = iota
		valTEB
		valPEB
	)
	regs := make(map[x86asm.Reg]int)
	slots := make(map[stackSlot]int)

	srcVal := func(in insn, a x86asm.Arg) int {
		switch v := a.(type) {
		case x86asm.Reg:
			return regs[canonReg(v)]
		case x86asm.Mem:
			if off, ok := segDisp(cfg, in, v, seg); ok {
				switch off {
				case pebOff:
					return valPEB
				case selfOff:
					return valTEB
				}
				return valNone
			}
			if isStackBase(v.Base) && v.Index == 0 {
				return slots[stackSlot{base: canonReg(v.Base), disp: v.Disp}]
			}
		}
		return valNone
	}

	for _, in := range cfg.insns {
		op := in.inst.Op
		a0, a1 := in.inst.Args[0], in.inst.Args[1]

		if op == x86asm.CALL {
			delete(regs, x86asm.RAX)
			if r, ok := a0.(x86asm.Rel); ok && pebSrc[relAddr(in, r)] {
				regs[x86asm.RAX] = valPEB
			}
			continue
		}

		for _, a := range in.inst.Args {
			m, ok := a.(x86asm.Mem)
			if !ok || m.Index != 0 || m.Base == 0 || isStackBase(m.Base) || segOf(in.inst, m) != 0 {
				continue
			}
			if regs[canonReg(m.Base)] == valPEB && m.Disp == ldrOff {
				return true
			}
		}

		switch op {
		case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD, x86asm.LEA:
			src := srcVal(in, a1)
			switch d := a0.(type) {
			case x86asm.Reg:
				regs[canonReg(d)] = src
			case x86asm.Mem:
				if isStackBase(d.Base) && d.Index == 0 && segOf(in.inst, d) == 0 {
					slots[stackSlot{base: canonReg(d.Base), disp: d.Disp}] = src
				}
			}
		default:
			if r, ok := a0.(x86asm.Reg); ok {
				delete(regs, canonReg(r))
			}
		}
	}
	return false
}

func directCallTargets(cfg *fnCFG) []uint64 {
	var out []uint64
	for _, in := range cfg.insns {
		if in.inst.Op != x86asm.CALL {
			continue
		}
		if r, ok := in.inst.Args[0].(x86asm.Rel); ok {
			out = append(out, relAddr(in, r))
		}
	}
	return out
}

func computePEBWalkers(cfgs []*fnCFG, p *peFile) map[uint64]bool {
	pebSrc := make(map[uint64]bool)
	for _, fn := range cfgs {
		if fnReadsPEB(fn, p) {
			pebSrc[fn.start] = true
		}
	}
	walkers := make(map[uint64]bool)
	for _, fn := range cfgs {
		if fnReadsPEBLdr(fn, p, pebSrc) {
			walkers[fn.start] = true
		}
	}
	for _, fn := range cfgs {
		if walkers[fn.start] {
			continue
		}
		for _, t := range directCallTargets(fn) {
			if walkers[t] {
				walkers[fn.start] = true
				break
			}
		}
	}
	return walkers
}
