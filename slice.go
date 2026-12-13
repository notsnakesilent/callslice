package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"

	"golang.org/x/arch/x86/x86asm"
)

type stackSlot struct {
	base x86asm.Reg
	disp int64
}

type sinkKind string

const (
	sinkCall    sinkKind = "call"
	sinkJmp     sinkKind = "jmp"
	sinkSyscall sinkKind = "syscall"
)

type sliceData struct {
	sink                insn
	kind                sinkKind
	fnName              string
	fnVA                uint64
	section             string
	insns               []insn // chronological, without sink
	directIAT           *importSym
	iatRefs             []importSym
	segRefs             []string
	origin              originInfo
	resolver            string
	resolvedAPI         string
	producers           []string
	derefs              int
	sinkDeref           bool
	sinkMem             x86asm.Mem
	cfgWrapped          bool
	isCFGCheck          bool
	staticRData         uint64
	indexedLoad         bool
	fromRData           bool
	boundsCheck         bool
	bitwiseObf          bool
	arithOp             bool
	ripConst            bool
	openRegs            []x86asm.Reg
	openSlots           []stackSlot
	openGlobals         []uint64
	crossedLoop         bool
	nonDomBranch        bool
	hitBudget           bool
	hitDepth            bool
	multiStore          bool
	storeSrc            map[string]string
	pebFn               bool
	resolverClobbered   bool
	resolverClobberedBy string // resolver import that clobbered it
	segOff              map[uint64]int64
	folded              uint64
	hasFolded           bool
}

// noteStore flags a slot or global that the slice writes twice with different values.
func (sd *sliceData) noteStore(key, src string) {
	if sd.storeSrc == nil {
		sd.storeSrc = make(map[string]string)
	}
	if prev, ok := sd.storeSrc[key]; ok {
		if prev != src {
			sd.multiStore = true
		}
		return
	}
	sd.storeSrc[key] = src
}

// Win64: a call may clobber these, and must keep the ones below.
var volatileRegs = []x86asm.Reg{x86asm.RCX, x86asm.RDX, x86asm.R8, x86asm.R9, x86asm.R10, x86asm.R11}

var nonVolatileRegs = []x86asm.Reg{x86asm.RBX, x86asm.RBP, x86asm.RDI, x86asm.RSI, x86asm.R12, x86asm.R13, x86asm.R14, x86asm.R15}

func sortedCopyDsts(st *taint) []x86asm.Reg {
	out := make([]x86asm.Reg, 0, len(st.copies))
	for r := range st.copies {
		out = append(out, r)
	}
	slices.Sort(out)
	return out
}

func isVolatileReg(r x86asm.Reg) bool {
	switch r {
	case x86asm.RAX, x86asm.RCX, x86asm.RDX, x86asm.R8, x86asm.R9, x86asm.R10, x86asm.R11:
		return true
	}
	return false
}

func argText(a x86asm.Arg) string {
	switch v := a.(type) {
	case x86asm.Reg:
		return fmt.Sprintf("%v", v)
	case x86asm.Imm:
		return fmt.Sprintf("0x%x", int64(v))
	case x86asm.Mem:
		return fmt.Sprintf("[%v+%v*%d+0x%x]", v.Base, v.Index, v.Scale, int64(v.Disp))
	}
	return ""
}

type taint struct {
	regs    map[x86asm.Reg]bool
	slots   map[stackSlot]bool
	globals map[uint64]bool
	copies  map[x86asm.Reg]x86asm.Reg
	pops    int
}

func newTaint() *taint {
	return &taint{
		regs:    make(map[x86asm.Reg]bool),
		slots:   make(map[stackSlot]bool),
		globals: make(map[uint64]bool),
		copies:  make(map[x86asm.Reg]x86asm.Reg),
	}
}

func (t *taint) empty() bool {
	return len(t.regs) == 0 && len(t.slots) == 0 && len(t.globals) == 0 && t.pops == 0
}

func (t *taint) clone() *taint {
	return &taint{
		regs:    maps.Clone(t.regs),
		slots:   maps.Clone(t.slots),
		globals: maps.Clone(t.globals),
		copies:  maps.Clone(t.copies),
		pops:    t.pops,
	}
}

func sinkType(in insn) (sinkKind, bool) {
	switch in.inst.Op {
	case x86asm.SYSCALL, x86asm.SYSENTER:
		return sinkSyscall, true
	case x86asm.INT:
		if imm, ok := in.inst.Args[0].(x86asm.Imm); ok && imm == 0x2e {
			return sinkSyscall, true
		}
	case x86asm.CALL:
		switch in.inst.Args[0].(type) {
		case x86asm.Reg, x86asm.Mem:
			return sinkCall, true
		}
	case x86asm.JMP:
		switch in.inst.Args[0].(type) {
		case x86asm.Reg, x86asm.Mem:
			return sinkJmp, true
		}
	}
	return "", false
}

func isDirectIAT(in insn, p *peFile) bool {
	if in.inst.Op != x86asm.CALL && in.inst.Op != x86asm.JMP {
		return false
	}
	m, ok := in.inst.Args[0].(x86asm.Mem)
	if !ok {
		return false
	}
	va, ok := memAddr(in, m)
	if !ok {
		return false
	}
	_, exists := p.imports[va]
	return exists
}

func sliceBack(cfg *fnCFG, sinkIdx int, p *peFile, maxDepth, maxInsts int) *sliceData {
	sink := cfg.insns[sinkIdx]
	kind, _ := sinkType(sink)

	sd := &sliceData{
		sink:    sink,
		kind:    kind,
		fnName:  cfg.name,
		fnVA:    cfg.start,
		section: cfg.section,
		segOff:  cfg.segOffsets(),
	}

	st := newTaint()

	switch kind {
	case sinkSyscall:
		st.regs[x86asm.RAX] = true
	case sinkCall, sinkJmp:
		switch a := sink.inst.Args[0].(type) {
		case x86asm.Reg:
			if c := canonReg(a); c != 0 {
				st.regs[c] = true
			}
		case x86asm.Mem:
			sd.sinkDeref = true
			sd.sinkMem = a
			if tag, ok := segRef(sink.inst, a, p.bits); ok {
				sd.segRefs = append(sd.segRefs, tag)
			}
			if va, ok := memAddr(sink, a); ok {
				if sym, ok := p.imports[va]; ok {
					cp := sym
					sd.directIAT = &cp
					sd.iatRefs = append(sd.iatRefs, sym)
					return sd
				}
				// msvc CFG dispatch passes the real target in rax
				if p.cfgDispatchVA != 0 && va == p.cfgDispatchVA {
					sd.cfgWrapped = true
					sd.sinkDeref = false
					st.regs[x86asm.RAX] = true
				} else if p.cfgCheckVA != 0 && va == p.cfgCheckVA {
					sd.isCFGCheck = true
					return sd
				} else if p.isRWData(va) {
					st.globals[va] = true
				} else if p.isROData(va) {
					sd.staticRData = va
				}
			} else if isStackBase(a.Base) && a.Index == 0 {
				st.slots[stackSlot{base: canonReg(a.Base), disp: a.Disp}] = true
			} else {
				sd.derefs++
				if a.Index != 0 {
					sd.indexedLoad = true
					if va, ok := dispInSection(a, p); ok && p.isROData(va) {
						sd.fromRData = true
					}
				}
				if c := canonReg(a.Base); c != 0 {
					st.regs[c] = true
				}
				if c := canonReg(a.Index); c != 0 {
					st.regs[c] = true
				}
			}
		}
	}

	runSliceWalk(cfg, sinkIdx, st, p, sd, maxDepth, maxInsts, true)
	sd.origin = traceOrigin(sd, p)
	if !sd.crossedLoop && !sd.nonDomBranch {
		if v, ok := evalSlice(sd, p); ok {
			sd.folded = v
			sd.hasFolded = true
		}
	}
	return sd
}

func sliceStore(cfg *fnCFG, storeIdx int, p *peFile, maxDepth, maxInsts int) *sliceData {
	in := cfg.insns[storeIdx]
	sd := &sliceData{
		sink:    in,
		kind:    sinkCall,
		fnName:  cfg.name,
		fnVA:    cfg.start,
		section: cfg.section,
	}
	st := newTaint()
	trackArg(in, in.inst.Args[1], st, p, sd, true)
	if !st.empty() {
		runSliceWalk(cfg, storeIdx, st, p, sd, maxDepth, maxInsts, false)
	}
	return sd
}

const maxSliceBlocks = 256

func runSliceWalk(cfg *fnCFG, startIdx int, initState *taint, p *peFile, sd *sliceData, maxDepth, maxInsts int, checkCmp bool) {
	type item struct {
		blk   int
		end   int
		depth int
		st    *taint
	}

	seenInst := make(map[int]bool)
	visitedBlk := make(map[int]bool)
	var picked []int

	openRegs := make(map[x86asm.Reg]bool)
	openSlots := make(map[stackSlot]bool)
	openGlobals := make(map[uint64]bool)

	var dom [][]uint64
	if len(cfg.blocks) > 1 {
		dom = getDominators(cfg)
	}

	q := []item{{blk: cfg.blkOf[startIdx], end: startIdx, depth: 0, st: initState}}

	for len(q) > 0 && len(picked) < maxInsts {
		cur := q[0]
		q = q[1:]

		b := cfg.blocks[cur.blk]
		st := cur.st

		for i := cur.end - 1; i >= b.start && len(picked) < maxInsts; i-- {
			in := cfg.insns[i]
			if checkCmp && (in.inst.Op == x86asm.CMP || in.inst.Op == x86asm.SUB) {
				if r, ok := in.inst.Args[0].(x86asm.Reg); ok {
					if _, isImm := in.inst.Args[1].(x86asm.Imm); isImm && st.regs[canonReg(r)] {
						sd.boundsCheck = true
					}
				}
			}

			if stepBack(cfg, i, in, st, p, sd) && !seenInst[i] {
				seenInst[i] = true
				picked = append(picked, i)
			}
			if st.empty() {
				break
			}
		}

		if st.empty() {
			continue
		}
		if len(picked) >= maxInsts {
			sd.hitBudget = true
		}

		isBackEdge := func(pred int) bool {
			if pred == cur.blk {
				return true
			}
			return dom != nil && bitHas(dom[pred], cur.blk)
		}
		for _, pred := range b.preds {
			if isBackEdge(pred) {
				sd.crossedLoop = true
			}
		}

		pushed := false
		if len(visitedBlk) >= maxSliceBlocks {
			sd.hitBudget = true
		} else if cur.depth < maxDepth {
			for _, pred := range b.preds {
				if isBackEdge(pred) || visitedBlk[pred] {
					continue
				}
				if len(visitedBlk) >= maxSliceBlocks {
					sd.hitBudget = true
					break
				}
				visitedBlk[pred] = true
				pushed = true
				q = append(q, item{
					blk:   pred,
					end:   cfg.blocks[pred].end,
					depth: cur.depth + 1,
					st:    st.clone(),
				})
			}
		} else if len(b.preds) > 0 {
			sd.hitDepth = true
		}
		if !pushed {
			for r := range st.regs {
				openRegs[r] = true
			}
			for sl := range st.slots {
				openSlots[sl] = true
			}
			for g := range st.globals {
				openGlobals[g] = true
			}
		}
	}

	if len(picked) > 0 && dom != nil {
		sinkBlk := cfg.blkOf[startIdx]
		for _, idx := range picked {
			bi := cfg.blkOf[idx]
			if bi != sinkBlk && !bitHas(dom[sinkBlk], bi) {
				sd.nonDomBranch = true
				break
			}
		}
	}

	slices.SortFunc(picked, func(a, b int) int {
		ba, bb := cfg.blkOf[a], cfg.blkOf[b]
		if ba == bb {
			return a - b
		}
		if dom != nil {
			if bitHas(dom[bb], ba) {
				return -1
			}
			if bitHas(dom[ba], bb) {
				return 1
			}
		}
		return a - b
	})

	sd.insns = make([]insn, len(picked))
	for i, idx := range picked {
		sd.insns[i] = cfg.insns[idx]
	}

	for r := range openRegs {
		sd.openRegs = append(sd.openRegs, r)
	}
	for sl := range openSlots {
		sd.openSlots = append(sd.openSlots, sl)
	}
	for g := range openGlobals {
		sd.openGlobals = append(sd.openGlobals, g)
	}
	slices.Sort(sd.openRegs)
	slices.SortFunc(sd.openSlots, func(a, b stackSlot) int {
		if a.base != b.base {
			return int(a.base) - int(b.base)
		}
		return int(a.disp - b.disp)
	})
	slices.Sort(sd.openGlobals)
}

func bitHas(words []uint64, i int) bool {
	return words[i>>6]&(1<<uint(i&63)) != 0
}

func getDominators(cfg *fnCFG) [][]uint64 {
	cfg.domOnce.Do(func() {
		n := len(cfg.blocks)
		w := (n + 63) / 64

		reach := make([]bool, n)
		reach[0] = true
		stk := []int{0}
		for len(stk) > 0 {
			u := stk[len(stk)-1]
			stk = stk[:len(stk)-1]
			for _, v := range cfg.blocks[u].succs {
				if !reach[v] {
					reach[v] = true
					stk = append(stk, v)
				}
			}
		}

		allMask := make([]uint64, w)
		for i := range n {
			allMask[i>>6] |= 1 << uint(i&63)
		}

		dom := make([][]uint64, n)
		for i := range n {
			dom[i] = make([]uint64, w)
			if i == 0 {
				dom[0][0] = 1
			} else if reach[i] {
				copy(dom[i], allMask)
			} else {
				dom[i][i>>6] |= 1 << uint(i&63)
			}
		}

		tmp := make([]uint64, w)
		changed := true
		for changed {
			changed = false
			for i := 1; i < n; i++ {
				if !reach[i] {
					continue
				}
				first := true
				for _, pr := range cfg.blocks[i].preds {
					if !reach[pr] {
						continue
					}
					if first {
						copy(tmp, dom[pr])
						first = false
					} else {
						for k := range w {
							tmp[k] &= dom[pr][k]
						}
					}
				}
				if first {
					clear(tmp)
				}
				tmp[i>>6] |= 1 << uint(i&63)
				for k := range w {
					if dom[i][k] != tmp[k] {
						dom[i][k] = tmp[k]
						changed = true
					}
				}
			}
		}
		cfg.dom = dom
	})
	return cfg.dom
}

func stepBack(cfg *fnCFG, idx int, in insn, st *taint, p *peFile, sd *sliceData) bool {
	op := in.inst.Op
	a0, a1 := in.inst.Args[0], in.inst.Args[1]
	wordSz := int64(p.bits / 8)

	switch op {
	case x86asm.CALL:
		// a resolver call is an origin only when the followed value is rax or a copy of it;
		// a volatile source that crosses the call stays unresolved.
		res, isRes := resolverCall(in, p)
		if st.regs[x86asm.RAX] {
			if src, isCopy := st.copies[x86asm.RAX]; isCopy && src != x86asm.RAX {
				delete(st.regs, x86asm.RAX)
				delete(st.copies, x86asm.RAX)
				if isVolatileReg(src) {
					if isRes {
						sd.resolverClobbered = true
						sd.resolverClobberedBy = res.full()
					}
					return false
				}
				st.regs[src] = true
				return false
			}
			delete(st.regs, x86asm.RAX)
			delete(st.copies, x86asm.RAX)
			inspectCall(cfg, idx, in, p, sd)
			return true
		}
		for _, r := range sortedCopyDsts(st) {
			if st.copies[r] != x86asm.RAX {
				continue
			}
			delete(st.regs, r)
			delete(st.copies, r)
			inspectCall(cfg, idx, in, p, sd)
			return true
		}
		for _, r := range volatileRegs {
			if st.regs[r] {
				if isRes {
					sd.resolverClobbered = true
					sd.resolverClobberedBy = res.full()
				}
				return false
			}
		}
		for _, r := range nonVolatileRegs {
			if st.regs[r] {
				return false
			}
		}
		return true

	case x86asm.POP:
		shiftRSPSlots(st, wordSz)
		r, ok := a0.(x86asm.Reg)
		if !ok || !st.regs[canonReg(r)] {
			return false
		}
		delete(st.regs, canonReg(r))
		st.pops++
		return true

	case x86asm.PUSH:
		shiftRSPSlots(st, -wordSz)
		if st.pops <= 0 {
			return false
		}
		st.pops--
		trackArg(in, a0, st, p, sd, true)
		return true

	case x86asm.XCHG:
		r0, ok0 := a0.(x86asm.Reg)
		r1, ok1 := a1.(x86asm.Reg)
		if !ok0 || !ok1 {
			return false
		}
		c0, c1 := canonReg(r0), canonReg(r1)
		t0, t1 := st.regs[c0], st.regs[c1]
		if !t0 && !t1 {
			return false
		}
		delete(st.regs, c0)
		delete(st.regs, c1)
		if t0 {
			st.regs[c1] = true
		}
		if t1 {
			st.regs[c0] = true
		}
		return true

	case x86asm.LEA:
		r, ok := a0.(x86asm.Reg)
		if !ok || !st.regs[canonReg(r)] {
			return false
		}
		delete(st.regs, canonReg(r))
		if m, ok := a1.(x86asm.Mem); ok {
			if m.Base == x86asm.RIP && m.Index == 0 {
				sd.ripConst = true
				if va, ok := memAddr(in, m); ok && p.isROData(va) {
					sd.fromRData = true
				}
			} else {
				if c := canonReg(m.Base); c != 0 {
					st.regs[c] = true
				}
				if c := canonReg(m.Index); c != 0 {
					st.regs[c] = true
				}
			}
		}
		return true

	case x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD:
		return stepMove(in, a0, a1, false, st, p, sd)

	case x86asm.CDQE, x86asm.CWDE:
		return st.regs[x86asm.RAX]

	case x86asm.XOR, x86asm.SUB:
		if op == x86asm.SUB {
			if r0, ok := a0.(x86asm.Reg); ok && canonReg(r0) == x86asm.RSP {
				if imm, ok := a1.(x86asm.Imm); ok {
					shiftRSPSlots(st, -int64(imm))
					return false
				}
			}
		}
		// zeroing idiom like xor eax, eax kills prior dependency
		if r0, ok0 := a0.(x86asm.Reg); ok0 {
			if r1, ok1 := a1.(x86asm.Reg); ok1 && canonReg(r0) == canonReg(r1) {
				c := canonReg(r0)
				if !st.regs[c] {
					return false
				}
				delete(st.regs, c)
				return true
			}
		}
		return stepALU(in, op, a0, a1, st, p, sd)

	case x86asm.ADD, x86asm.AND, x86asm.OR, x86asm.SHL, x86asm.SHR, x86asm.SAR,
		x86asm.ROL, x86asm.ROR, x86asm.ADC, x86asm.SBB, x86asm.NOT, x86asm.NEG,
		x86asm.INC, x86asm.DEC, x86asm.BSWAP, x86asm.IMUL:
		if op == x86asm.ADD {
			if r0, ok := a0.(x86asm.Reg); ok && canonReg(r0) == x86asm.RSP {
				if imm, ok := a1.(x86asm.Imm); ok {
					shiftRSPSlots(st, int64(imm))
					return false
				}
			}
		}
		return stepALU(in, op, a0, a1, st, p, sd)
	}

	if op >= x86asm.CMOVA && op <= x86asm.CMOVS {
		return stepMove(in, a0, a1, true, st, p, sd)
	}

	if op != x86asm.CMP && op != x86asm.TEST && op != x86asm.BT && op != x86asm.JMP && !isCondJmp(op) {
		if r, ok := a0.(x86asm.Reg); ok {
			if c := canonReg(r); c != 0 && st.regs[c] {
				return true
			}
		}
	}
	return false
}

func stepMove(in insn, dst, src x86asm.Arg, keepDst bool, st *taint, p *peFile, sd *sliceData) bool {
	switch d := dst.(type) {
	case x86asm.Reg:
		c := canonReg(d)
		if !st.regs[c] {
			return false
		}
		if !keepDst && !isReg8Or16(d) {
			delete(st.regs, c)
		}
		delete(st.copies, c)
		if s, ok := src.(x86asm.Reg); ok {
			if sc := canonReg(s); sc != 0 && sc != c {
				if !isVolatileReg(c) {
					for dst, asrc := range st.copies {
						if asrc == c {
							delete(st.copies, dst)
						}
					}
				}
				st.copies[c] = sc
			}
		}
		trackArg(in, src, st, p, sd, true)
		return true

	case x86asm.Mem:
		if isStackBase(d.Base) && d.Index == 0 {
			sl := stackSlot{base: canonReg(d.Base), disp: d.Disp}
			if !st.slots[sl] {
				return false
			}
			sd.noteStore(fmt.Sprintf("s:%v:%d", sl.base, sl.disp), argText(src))
			if !keepDst {
				delete(st.slots, sl)
			}
			trackArg(in, src, st, p, sd, true)
			return true
		}
		if va, ok := memAddr(in, d); ok && st.globals[va] {
			sd.noteStore(fmt.Sprintf("g:%x", va), argText(src))
			if !keepDst {
				delete(st.globals, va)
			}
			trackArg(in, src, st, p, sd, true)
			return true
		}
	}
	return false
}

func stepALU(in insn, op x86asm.Op, a0, a1 x86asm.Arg, st *taint, p *peFile, sd *sliceData) bool {
	hit := false
	switch d := a0.(type) {
	case x86asm.Reg:
		c := canonReg(d)
		if !st.regs[c] {
			return false
		}
		hit = true
		if op == x86asm.IMUL && in.inst.Args[2] != nil {
			delete(st.regs, c)
		}
	case x86asm.Mem:
		if isStackBase(d.Base) && d.Index == 0 {
			sl := stackSlot{base: canonReg(d.Base), disp: d.Disp}
			hit = st.slots[sl]
			if hit {
				sd.noteStore(fmt.Sprintf("s:%v:%d", sl.base, sl.disp), argText(a1))
			}
		} else if va, ok := memAddr(in, d); ok {
			hit = st.globals[va]
			if hit {
				sd.noteStore(fmt.Sprintf("g:%x", va), argText(a1))
			}
		}
	}
	if !hit {
		return false
	}

	switch op {
	case x86asm.XOR, x86asm.ROL, x86asm.ROR, x86asm.NOT, x86asm.BSWAP:
		sd.bitwiseObf = true
	case x86asm.ADD, x86asm.SUB, x86asm.NEG:
		if sd.derefs == 0 {
			sd.arithOp = true
		}
	}

	if a1 != nil {
		trackArg(in, a1, st, p, sd, true)
	}
	return true
}

func trackArg(in insn, arg x86asm.Arg, st *taint, p *peFile, sd *sliceData, isLoad bool) {
	switch a := arg.(type) {
	case x86asm.Reg:
		if c := canonReg(a); c != 0 {
			st.regs[c] = true
		}
	case x86asm.Mem:
		if tag, ok := segRef(in.inst, a, p.bits); ok {
			sd.segRefs = append(sd.segRefs, tag)
			return
		}
		if va, ok := memAddr(in, a); ok {
			if sym, ok := p.imports[va]; ok {
				sd.iatRefs = append(sd.iatRefs, sym)
				return
			}
			if p.cfgDispatchVA != 0 && va == p.cfgDispatchVA {
				sd.cfgWrapped = true
				st.regs[x86asm.RAX] = true
				return
			}
			if p.cfgCheckVA != 0 && va == p.cfgCheckVA {
				sd.isCFGCheck = true
				return
			}
			if p.isRWData(va) {
				st.globals[va] = true
				return
			}
			if p.isROData(va) {
				if refVA, ok := p.ptr(va); ok {
					if sym, ok := p.imports[refVA]; ok {
						sd.iatRefs = append(sd.iatRefs, sym)
						return
					}
				}
				sd.fromRData = true
				if sd.staticRData == 0 {
					sd.staticRData = va
				}
			}
			return
		}
		if isStackBase(a.Base) && a.Index == 0 {
			st.slots[stackSlot{base: canonReg(a.Base), disp: a.Disp}] = true
			return
		}
		if isLoad {
			sd.derefs++
		}
		if a.Index != 0 && sd.derefs <= 1 {
			sd.indexedLoad = true
			if va, ok := dispInSection(a, p); ok && p.isROData(va) {
				sd.fromRData = true
			}
		}
		if c := canonReg(a.Base); c != 0 {
			st.regs[c] = true
		}
		if c := canonReg(a.Index); c != 0 {
			st.regs[c] = true
		}
	}
}

func callImport(in insn, p *peFile) (importSym, bool) {
	switch a := in.inst.Args[0].(type) {
	case x86asm.Mem:
		if va, ok := memAddr(in, a); ok {
			sym, found := p.imports[va]
			return sym, found
		}
	case x86asm.Rel:
		return resolveThunk(p, relAddr(in, a))
	}
	return importSym{}, false
}

func isResolverImport(name string) bool {
	switch strings.ToLower(name) {
	case "getprocaddress", "ldrgetprocedureaddress", "ldrgetprocedureaddressex",
		"ldrgetprocedureaddressforcaller", "mmgetsystemroutineaddress",
		"getmodulehandlea", "getmodulehandlew",
		"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw":
		return true
	}
	return false
}

func resolverCall(in insn, p *peFile) (importSym, bool) {
	sym, ok := callImport(in, p)
	if !ok || !isResolverImport(sym.name) {
		return importSym{}, false
	}
	return sym, true
}

func inspectCall(cfg *fnCFG, idx int, in insn, p *peFile, sd *sliceData) {
	sym, ok := callImport(in, p)
	if !ok {
		if a, isRel := in.inst.Args[0].(x86asm.Rel); isRel {
			if exp, hasExp := p.exports[relAddr(in, a)]; hasExp {
				sd.producers = append(sd.producers, exp)
			}
		}
		return
	}

	sd.producers = append(sd.producers, sym.full())
	if isResolverImport(sym.name) {
		sd.resolver = sym.full()
		sd.resolvedAPI = grabResolverString(cfg, idx, strings.ToLower(sym.name), p)
	}
}

func grabResolverString(cfg *fnCFG, callIdx int, lowName string, p *peFile) string {
	start := max(callIdx-10, cfg.blocks[cfg.blkOf[callIdx]].start)

	if p.bits == 64 {
		want := x86asm.RDX
		if strings.HasPrefix(lowName, "loadlibrary") || strings.HasPrefix(lowName, "getmodulehandle") {
			want = x86asm.RCX
		}
		for i := callIdx - 1; i >= start; i-- {
			in := cfg.insns[i]
			if in.inst.Op != x86asm.LEA && in.inst.Op != x86asm.MOV {
				continue
			}
			r, ok := in.inst.Args[0].(x86asm.Reg)
			if !ok || canonReg(r) != want {
				continue
			}
			if m, ok := in.inst.Args[1].(x86asm.Mem); ok {
				if va, ok := memAddr(in, m); ok {
					if s, ok := p.cstr(va, 128); ok {
						return s
					}
				}
			}
			if imm, ok := in.inst.Args[1].(x86asm.Imm); ok && imm > 0 {
				if s, ok := p.cstr(uint64(imm), 128); ok {
					return s
				}
			}
			break
		}
		return ""
	}

	wantPush := 1
	if lowName == "getprocaddress" {
		wantPush = 2
	}
	seen := 0
	for i := callIdx - 1; i >= start; i-- {
		in := cfg.insns[i]
		if in.inst.Op != x86asm.PUSH {
			continue
		}
		seen++
		if seen == wantPush {
			if imm, ok := in.inst.Args[0].(x86asm.Imm); ok && imm > 0 {
				if s, ok := p.cstr(uint64(imm), 128); ok {
					return s
				}
			}
			break
		}
	}
	return ""
}

func dispInSection(m x86asm.Mem, p *peFile) (uint64, bool) {
	if m.Disp <= 0 {
		return 0, false
	}
	va := uint64(m.Disp)
	if p.sectionAt(va) != nil {
		return va, true
	}
	if p.sectionAt(p.imageBase+va) != nil {
		return p.imageBase + va, true
	}
	return 0, false
}

func shiftRSPSlots(st *taint, delta int64) {
	if len(st.slots) == 0 || delta == 0 {
		return
	}
	updated := make(map[stackSlot]bool, len(st.slots))
	for sl := range st.slots {
		if sl.base == x86asm.RSP {
			sl.disp += delta
		}
		updated[sl] = true
	}
	st.slots = updated
}
