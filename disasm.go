package main

import (
	"fmt"
	"slices"
	"sync"

	"golang.org/x/arch/x86/x86asm"
)

type insn struct {
	va   uint64
	inst x86asm.Inst
	text string
}

type block struct {
	id    int
	start int
	end   int // exclusive
	preds []int
	succs []int
}

type fnCFG struct {
	start   uint64
	end     uint64
	name    string
	section string
	insns   []insn
	blocks  []block
	blkOf   []int
	domOnce sync.Once
	dom     [][]uint64 // lazy bitset dominators
	segOnce sync.Once
	segOff  map[uint64]int64
}

// normalize sub-registers to their 64-bit parent
func canonReg(r x86asm.Reg) x86asm.Reg {
	switch r {
	case x86asm.AL, x86asm.AH, x86asm.AX, x86asm.EAX, x86asm.RAX:
		return x86asm.RAX
	case x86asm.CL, x86asm.CH, x86asm.CX, x86asm.ECX, x86asm.RCX:
		return x86asm.RCX
	case x86asm.DL, x86asm.DH, x86asm.DX, x86asm.EDX, x86asm.RDX:
		return x86asm.RDX
	case x86asm.BL, x86asm.BH, x86asm.BX, x86asm.EBX, x86asm.RBX:
		return x86asm.RBX
	case x86asm.SPB, x86asm.SP, x86asm.ESP, x86asm.RSP:
		return x86asm.RSP
	case x86asm.BPB, x86asm.BP, x86asm.EBP, x86asm.RBP:
		return x86asm.RBP
	case x86asm.SIB, x86asm.SI, x86asm.ESI, x86asm.RSI:
		return x86asm.RSI
	case x86asm.DIB, x86asm.DI, x86asm.EDI, x86asm.RDI:
		return x86asm.RDI
	case x86asm.R8B, x86asm.R8W, x86asm.R8L, x86asm.R8:
		return x86asm.R8
	case x86asm.R9B, x86asm.R9W, x86asm.R9L, x86asm.R9:
		return x86asm.R9
	case x86asm.R10B, x86asm.R10W, x86asm.R10L, x86asm.R10:
		return x86asm.R10
	case x86asm.R11B, x86asm.R11W, x86asm.R11L, x86asm.R11:
		return x86asm.R11
	case x86asm.R12B, x86asm.R12W, x86asm.R12L, x86asm.R12:
		return x86asm.R12
	case x86asm.R13B, x86asm.R13W, x86asm.R13L, x86asm.R13:
		return x86asm.R13
	case x86asm.R14B, x86asm.R14W, x86asm.R14L, x86asm.R14:
		return x86asm.R14
	case x86asm.R15B, x86asm.R15W, x86asm.R15L, x86asm.R15:
		return x86asm.R15
	}
	return 0
}

func isStackBase(r x86asm.Reg) bool {
	c := canonReg(r)
	return c == x86asm.RSP || c == x86asm.RBP
}

func isWin64Arg(r x86asm.Reg) bool {
	switch canonReg(r) {
	case x86asm.RCX, x86asm.RDX, x86asm.R8, x86asm.R9:
		return true
	}
	return false
}

func isReg32(r x86asm.Reg) bool {
	return r >= x86asm.EAX && r <= x86asm.R15L
}

func isReg8Or16(r x86asm.Reg) bool {
	return r >= x86asm.AL && r <= x86asm.R15W
}

func isCondJmp(op x86asm.Op) bool {
	switch op {
	case x86asm.JA, x86asm.JAE, x86asm.JB, x86asm.JBE,
		x86asm.JE, x86asm.JG, x86asm.JGE, x86asm.JL,
		x86asm.JLE, x86asm.JNE, x86asm.JNO, x86asm.JNP,
		x86asm.JNS, x86asm.JO, x86asm.JP, x86asm.JS,
		x86asm.JCXZ, x86asm.JECXZ, x86asm.JRCXZ,
		x86asm.LOOP, x86asm.LOOPE, x86asm.LOOPNE:
		return true
	}
	return false
}

func memAddr(in insn, m x86asm.Mem) (uint64, bool) {
	if m.Segment != 0 && m.Segment != x86asm.DS {
		return 0, false
	}
	if m.Base == x86asm.RIP && m.Index == 0 {
		return uint64(int64(in.va) + int64(in.inst.Len) + m.Disp), true
	}
	if m.Base == 0 && m.Index == 0 && m.Disp >= 0 {
		return uint64(m.Disp), true
	}
	return 0, false
}

func relAddr(in insn, r x86asm.Rel) uint64 {
	return uint64(int64(in.va) + int64(in.inst.Len) + int64(r))
}

func resolveThunk(p *peFile, va uint64) (importSym, bool) {
	if sym, ok := p.imports[va]; ok {
		return sym, true
	}
	cur := va
	for range 2 {
		buf, ok := p.readAt(cur, 15)
		if !ok {
			return importSym{}, false
		}
		inst, err := x86asm.Decode(buf, p.bits)
		if err != nil || inst.Op != x86asm.JMP {
			return importSym{}, false
		}
		in := insn{va: cur, inst: inst}
		switch a := inst.Args[0].(type) {
		case x86asm.Mem:
			t, ok := memAddr(in, a)
			if !ok {
				return importSym{}, false
			}
			sym, ok := p.imports[t]
			return sym, ok
		case x86asm.Rel:
			cur = relAddr(in, a)
		default:
			return importSym{}, false
		}
	}
	return importSym{}, false
}

func disasmAll(p *peFile) ([]*fnCFG, int) {
	var cfgs []*fnCFG
	decodeErrs := 0

	type span struct{ start, end uint64 }
	secSpans := make(map[string][]span)
	callTargets := make(map[uint64]bool)

	recordCalls := func(insns []insn) {
		for _, in := range insns {
			if in.inst.Op == x86asm.CALL {
				if r, ok := in.inst.Args[0].(x86asm.Rel); ok {
					callTargets[relAddr(in, r)] = true
				}
			}
		}
	}

	for _, fn := range p.funcs {
		sec := p.sectionAt(fn.start)
		if sec == nil || !sec.isExec() {
			continue
		}
		end := fn.end
		secEnd := sec.va + uint64(len(sec.data))
		if end > secEnd {
			end = secEnd
		}
		sz := int(end - fn.start)
		if sz <= 0 || sz > 4*1024*1024 {
			continue
		}
		buf, ok := p.readAt(fn.start, sz)
		if !ok {
			continue
		}
		secSpans[sec.name] = append(secSpans[sec.name], span{fn.start, end})
		insns, errs := decodeRange(buf, fn.start, p)
		decodeErrs += errs
		if len(insns) > 0 {
			recordCalls(insns)
			cfgs = append(cfgs, makeCFG(fn.start, end, fn.name, sec.name, insns))
		}
	}

	for i := range p.sections {
		sec := &p.sections[i]
		if !sec.isExec() || len(sec.data) == 0 {
			continue
		}
		secEnd := sec.va + uint64(len(sec.data))
		spans := secSpans[sec.name]
		slices.SortFunc(spans, func(a, b span) int {
			if a.start < b.start {
				return -1
			}
			if a.start > b.start {
				return 1
			}
			return 0
		})

		cur := sec.va
		var gaps []span
		for _, sp := range spans {
			if sp.start > cur {
				gaps = append(gaps, span{cur, sp.start})
			}
			if sp.end > cur {
				cur = sp.end
			}
		}
		if cur < secEnd {
			gaps = append(gaps, span{cur, secEnd})
		}

		for _, g := range gaps {
			s, e := trimPadding(sec, g.start, g.end)
			if e <= s {
				continue
			}
			buf, ok := p.readAt(s, int(e-s))
			if !ok {
				continue
			}
			chunks, errs := splitGapCode(buf, s, sec.name, p, callTargets)
			decodeErrs += errs
			cfgs = append(cfgs, chunks...)
		}
	}

	return cfgs, decodeErrs
}

func trimPadding(sec *peSection, start, end uint64) (uint64, uint64) {
	sOff := int(start - sec.va)
	eOff := int(end - sec.va)
	if sOff < 0 {
		sOff = 0
	}
	if eOff > len(sec.data) {
		eOff = len(sec.data)
	}
	// skip gap entirely if it only holds int3/nop/zero padding
	allZeroOrPad := true
	for i := sOff; i < eOff; i++ {
		b := sec.data[i]
		if b != 0xcc && b != 0x90 && b != 0x00 {
			allZeroOrPad = false
			break
		}
	}
	if allZeroOrPad {
		return start, start
	}
	for sOff < eOff && (sec.data[sOff] == 0xcc || sec.data[sOff] == 0x90) {
		sOff++
	}
	for eOff > sOff && (sec.data[eOff-1] == 0xcc || sec.data[eOff-1] == 0x90) {
		eOff--
	}
	return sec.va + uint64(sOff), sec.va + uint64(eOff)
}

func decodeRange(buf []byte, base uint64, p *peFile) ([]insn, int) {
	out := make([]insn, 0, len(buf)/4)
	errs := 0
	symLookup := func(addr uint64) (string, uint64) {
		if sym, ok := p.imports[addr]; ok {
			return sym.full(), addr
		}
		if name, ok := p.exports[addr]; ok {
			return name, addr
		}
		return "", 0
	}

	for off := 0; off < len(buf); {
		if off+4 <= len(buf) && buf[off] == 0xf3 && buf[off+1] == 0x0f && buf[off+2] == 0x1e &&
			(buf[off+3] == 0xfa || buf[off+3] == 0xfb) {
			txt := "endbr64"
			if buf[off+3] == 0xfb {
				txt = "endbr32"
			}
			out = append(out, insn{
				va:   base + uint64(off),
				inst: x86asm.Inst{Op: x86asm.NOP, Len: 4},
				text: txt,
			})
			off += 4
			continue
		}

		inst, err := x86asm.Decode(buf[off:], p.bits)
		if err != nil || inst.Len == 0 {
			errs++
			off++
			continue
		}
		va := base + uint64(off)
		out = append(out, insn{
			va:   va,
			inst: inst,
			text: x86asm.IntelSyntax(inst, va, symLookup),
		})
		off += inst.Len
	}
	return out, errs
}

func splitGapCode(buf []byte, base uint64, secName string, p *peFile, callTargets map[uint64]bool) ([]*fnCFG, int) {
	all, errs := decodeRange(buf, base, p)
	if len(all) == 0 {
		return nil, errs
	}

	// also pick up direct calls inside the gap itself
	for _, in := range all {
		if in.inst.Op == x86asm.CALL {
			if r, ok := in.inst.Args[0].(x86asm.Rel); ok {
				callTargets[relAddr(in, r)] = true
			}
		}
	}

	isPad := func(in x86asm.Inst) bool {
		if in.Op == x86asm.NOP {
			return true
		}
		if in.Op == x86asm.INT {
			imm, ok := in.Args[0].(x86asm.Imm)
			return ok && imm == 3
		}
		// 00 00 decodes as add byte ptr [rax], al (zero padding)
		if in.Op == x86asm.ADD && in.Len == 2 && in.Opcode == 0x00000000 {
			if m, ok := in.Args[0].(x86asm.Mem); ok && m.Base == x86asm.RAX && m.Index == 0 && m.Disp == 0 {
				if r, ok := in.Args[1].(x86asm.Reg); ok && r == x86asm.AL {
					return true
				}
			}
		}
		return false
	}

	var cfgs []*fnCFG
	start := 0
	flush := func(end int) {
		for start < end && isPad(all[start].inst) {
			start++
		}
		for end > start && isPad(all[end-1].inst) {
			end--
		}
		if end <= start {
			return
		}
		chunk := all[start:end]
		// skip chunks that are only padding instructions
		realCode := false
		for _, in := range chunk {
			if !isPad(in.inst) {
				realCode = true
				break
			}
		}
		if !realCode {
			return
		}
		sVA := chunk[0].va
		last := chunk[len(chunk)-1]
		eVA := last.va + uint64(last.inst.Len)
		name := p.exports[sVA]
		if name == "" {
			name = fmt.Sprintf("leaf_%x", sVA)
		}
		cfgs = append(cfgs, makeCFG(sVA, eVA, name, secName, chunk))
	}

	for i := 0; i < len(all); i++ {
		if i > start && (callTargets[all[i].va] || p.exports[all[i].va] != "") {
			flush(i)
			start = i
		}
		if i-start >= 4096 {
			flush(i)
			start = i
			continue
		}
		op := all[i].inst.Op
		if (op == x86asm.RET || op == x86asm.UD2 || op == x86asm.JMP) && i+1 < len(all) && isPad(all[i+1].inst) {
			flush(i + 1)
			j := i + 1
			for j < len(all) && isPad(all[j].inst) {
				j++
			}
			start = j
			i = j - 1
		}
	}
	flush(len(all))
	return cfgs, errs
}

func makeCFG(start, end uint64, name, sec string, insns []insn) *fnCFG {
	byVA := make(map[uint64]int, len(insns))
	for i, in := range insns {
		byVA[in.va] = i
	}

	leaders := map[int]bool{0: true}
	for i, in := range insns {
		op := in.inst.Op
		if op == x86asm.JMP || isCondJmp(op) {
			if r, ok := in.inst.Args[0].(x86asm.Rel); ok {
				if idx, ok := byVA[relAddr(in, r)]; ok {
					leaders[idx] = true
				}
			}
			if i+1 < len(insns) {
				leaders[i+1] = true
			}
		} else if op == x86asm.RET || op == x86asm.UD2 {
			if i+1 < len(insns) {
				leaders[i+1] = true
			}
		}
	}

	starts := make([]int, 0, len(leaders))
	for idx := range leaders {
		starts = append(starts, idx)
	}
	slices.Sort(starts)

	blocks := make([]block, len(starts))
	blkOf := make([]int, len(insns))
	startToBlk := make(map[int]int, len(starts))

	for bi, s := range starts {
		e := len(insns)
		if bi+1 < len(starts) {
			e = starts[bi+1]
		}
		blocks[bi] = block{id: bi, start: s, end: e}
		startToBlk[s] = bi
		for k := s; k < e; k++ {
			blkOf[k] = bi
		}
	}

	link := func(from, to int) {
		if slices.Contains(blocks[from].succs, to) {
			return
		}
		blocks[from].succs = append(blocks[from].succs, to)
		blocks[to].preds = append(blocks[to].preds, from)
	}

	for bi := range blocks {
		last := insns[blocks[bi].end-1]
		op := last.inst.Op
		switch {
		case op == x86asm.RET || op == x86asm.UD2:
		case op == x86asm.JMP:
			if r, ok := last.inst.Args[0].(x86asm.Rel); ok {
				if idx, ok := byVA[relAddr(last, r)]; ok {
					if tb, ok := startToBlk[idx]; ok {
						link(bi, tb)
					}
				}
			}
		case isCondJmp(op):
			if r, ok := last.inst.Args[0].(x86asm.Rel); ok {
				if idx, ok := byVA[relAddr(last, r)]; ok {
					if tb, ok := startToBlk[idx]; ok {
						link(bi, tb)
					}
				}
			}
			if bi+1 < len(blocks) {
				link(bi, bi+1)
			}
		default:
			if bi+1 < len(blocks) {
				link(bi, bi+1)
			}
		}
	}

	return &fnCFG{
		start:   start,
		end:     end,
		name:    name,
		section: sec,
		insns:   insns,
		blocks:  blocks,
		blkOf:   blkOf,
	}
}
