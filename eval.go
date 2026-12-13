package main

import (
	"math/bits"

	"golang.org/x/arch/x86/x86asm"
)

// forward constant folding over the extracted slice
func evalSlice(sd *sliceData, p *peFile) (uint64, bool) {
	regs := make(map[x86asm.Reg]uint64)
	slots := make(map[stackSlot]uint64)
	var stk []uint64

	mask := func(r x86asm.Reg, v uint64) uint64 {
		if isReg32(r) || p.bits == 32 {
			return uint64(uint32(v))
		}
		return v
	}

	readArg := func(in insn, arg x86asm.Arg) (uint64, bool) {
		switch a := arg.(type) {
		case x86asm.Imm:
			return uint64(a), true
		case x86asm.Reg:
			if isReg8Or16(a) {
				return 0, false
			}
			v, ok := regs[canonReg(a)]
			if !ok {
				return 0, false
			}
			return mask(a, v), true
		case x86asm.Mem:
			if isStackBase(a.Base) && a.Index == 0 {
				v, ok := slots[stackSlot{base: canonReg(a.Base), disp: a.Disp}]
				return v, ok
			}
			va, ok := calcAddr(in, a, regs)
			if !ok || (!p.isROData(va) && !p.isExec(va)) {
				return 0, false
			}
			switch in.inst.MemBytes {
			case 4:
				v, ok := p.u32(va)
				return uint64(v), ok
			case 8:
				return p.u64(va)
			default:
				return p.ptr(va)
			}
		}
		return 0, false
	}

	setDst := func(dst x86asm.Arg, v uint64) {
		switch d := dst.(type) {
		case x86asm.Reg:
			if c := canonReg(d); c != 0 {
				regs[c] = mask(d, v)
			}
		case x86asm.Mem:
			if isStackBase(d.Base) && d.Index == 0 {
				slots[stackSlot{base: canonReg(d.Base), disp: d.Disp}] = v
			}
		}
	}

	killDst := func(dst x86asm.Arg) {
		switch d := dst.(type) {
		case x86asm.Reg:
			delete(regs, canonReg(d))
		case x86asm.Mem:
			if isStackBase(d.Base) && d.Index == 0 {
				delete(slots, stackSlot{base: canonReg(d.Base), disp: d.Disp})
			}
		}
	}

	for _, in := range sd.insns {
		op := in.inst.Op
		a0, a1 := in.inst.Args[0], in.inst.Args[1]

		if r, ok := a0.(x86asm.Reg); ok && isReg8Or16(r) {
			killDst(a0)
			continue
		}

		switch op {
		case x86asm.MOV, x86asm.MOVZX:
			if v, ok := readArg(in, a1); ok {
				setDst(a0, v)
			} else {
				killDst(a0)
			}
		case x86asm.MOVSX, x86asm.MOVSXD:
			if v, ok := readArg(in, a1); ok {
				setDst(a0, uint64(int64(int32(v))))
			} else {
				killDst(a0)
			}
		case x86asm.LEA:
			if m, ok := a1.(x86asm.Mem); ok {
				if addr, ok := calcAddr(in, m, regs); ok {
					setDst(a0, addr)
				} else {
					killDst(a0)
				}
			}
		case x86asm.PUSH:
			if v, ok := readArg(in, a0); ok {
				stk = append(stk, v)
			} else {
				stk = nil
			}
		case x86asm.POP:
			if len(stk) > 0 {
				setDst(a0, stk[len(stk)-1])
				stk = stk[:len(stk)-1]
			} else {
				killDst(a0)
			}
		case x86asm.XCHG:
			r0, ok0 := a0.(x86asm.Reg)
			r1, ok1 := a1.(x86asm.Reg)
			if ok0 && ok1 {
				c0, c1 := canonReg(r0), canonReg(r1)
				v0, h0 := regs[c0]
				v1, h1 := regs[c1]
				delete(regs, c0)
				delete(regs, c1)
				if h0 {
					regs[c1] = v0
				}
				if h1 {
					regs[c0] = v1
				}
			}
		case x86asm.XOR, x86asm.SUB:
			if r0, ok0 := a0.(x86asm.Reg); ok0 {
				if r1, ok1 := a1.(x86asm.Reg); ok1 && canonReg(r0) == canonReg(r1) {
					setDst(a0, 0)
					continue
				}
			}
			v0, ok0 := readArg(in, a0)
			v1, ok1 := readArg(in, a1)
			if ok0 && ok1 {
				if op == x86asm.XOR {
					setDst(a0, v0^v1)
				} else {
					setDst(a0, v0-v1)
				}
			} else {
				killDst(a0)
			}
		case x86asm.ADD, x86asm.AND, x86asm.OR, x86asm.SHL, x86asm.SHR, x86asm.ROL, x86asm.ROR:
			v0, ok0 := readArg(in, a0)
			v1, ok1 := readArg(in, a1)
			if !ok0 || !ok1 {
				killDst(a0)
				continue
			}
			switch op {
			case x86asm.ADD:
				setDst(a0, v0+v1)
			case x86asm.AND:
				setDst(a0, v0&v1)
			case x86asm.OR:
				setDst(a0, v0|v1)
			case x86asm.SHL:
				if r, ok := a0.(x86asm.Reg); ok && (isReg32(r) || p.bits == 32) {
					setDst(a0, uint64(uint32(v0)<<(v1&31)))
				} else {
					setDst(a0, v0<<(v1&63))
				}
			case x86asm.SHR:
				if r, ok := a0.(x86asm.Reg); ok && (isReg32(r) || p.bits == 32) {
					setDst(a0, uint64(uint32(v0)>>(v1&31)))
				} else {
					setDst(a0, v0>>(v1&63))
				}
			case x86asm.ROL:
				if r, ok := a0.(x86asm.Reg); ok && (isReg32(r) || p.bits == 32) {
					setDst(a0, uint64(bits.RotateLeft32(uint32(v0), int(v1&31))))
				} else {
					setDst(a0, bits.RotateLeft64(v0, int(v1&63)))
				}
			case x86asm.ROR:
				if r, ok := a0.(x86asm.Reg); ok && (isReg32(r) || p.bits == 32) {
					setDst(a0, uint64(bits.RotateLeft32(uint32(v0), -int(v1&31))))
				} else {
					setDst(a0, bits.RotateLeft64(v0, -int(v1&63)))
				}
			}
		case x86asm.NOT:
			if v, ok := readArg(in, a0); ok {
				setDst(a0, ^v)
			} else {
				killDst(a0)
			}
		case x86asm.NEG:
			if v, ok := readArg(in, a0); ok {
				setDst(a0, uint64(-int64(v)))
			} else {
				killDst(a0)
			}
		case x86asm.INC:
			if v, ok := readArg(in, a0); ok {
				setDst(a0, v+1)
			}
		case x86asm.DEC:
			if v, ok := readArg(in, a0); ok {
				setDst(a0, v-1)
			}
		case x86asm.BSWAP:
			if v, ok := readArg(in, a0); ok {
				if r, ok := a0.(x86asm.Reg); ok && (isReg32(r) || p.bits == 32) {
					setDst(a0, uint64(bits.ReverseBytes32(uint32(v))))
				} else {
					setDst(a0, bits.ReverseBytes64(v))
				}
			}
		case x86asm.CALL:
			delete(regs, x86asm.RAX)
		default:
			killDst(a0)
		}
	}

	if sd.kind == sinkSyscall || sd.cfgWrapped {
		v, ok := regs[x86asm.RAX]
		return v, ok
	}

	switch a := sd.sink.inst.Args[0].(type) {
	case x86asm.Reg:
		v, ok := regs[canonReg(a)]
		return v, ok
	case x86asm.Mem:
		if isStackBase(a.Base) && a.Index == 0 {
			v, ok := slots[stackSlot{base: canonReg(a.Base), disp: a.Disp}]
			return v, ok
		}
		if va, ok := calcAddr(sd.sink, a, regs); ok && (p.isROData(va) || p.isExec(va)) {
			return p.ptr(va)
		}
	}
	return 0, false
}

func calcAddr(in insn, m x86asm.Mem, regs map[x86asm.Reg]uint64) (uint64, bool) {
	if m.Segment != 0 && m.Segment != x86asm.DS {
		return 0, false
	}
	if m.Base == x86asm.RIP && m.Index == 0 {
		return uint64(int64(in.va) + int64(in.inst.Len) + m.Disp), true
	}
	sum := m.Disp
	if m.Base != 0 {
		v, ok := regs[canonReg(m.Base)]
		if !ok {
			return 0, false
		}
		sum += int64(v)
	}
	if m.Index != 0 {
		v, ok := regs[canonReg(m.Index)]
		if !ok {
			return 0, false
		}
		sc := int64(m.Scale)
		if sc == 0 {
			sc = 1
		}
		sum += int64(v) * sc
	}
	return uint64(sum), true
}
