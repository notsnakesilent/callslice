package main

import (
	"flag"
	"fmt"
	"os"
	"runtime"
	"slices"
	"sort"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"golang.org/x/arch/x86/x86asm"
)

type runConfig struct {
	includeIAT bool
	maxDepth   int
	maxInsts   int
	workers    int
}

type sliceLine struct {
	VA   string `json:"va"`
	Text string `json:"text"`
}

type finding struct {
	va         uint64
	target     string
	via        string
	VAHex      string      `json:"va"`
	RVA        uint32      `json:"rva"`
	Function   string      `json:"function"`
	FuncVA     string      `json:"function_va"`
	Section    string      `json:"section"`
	Kind       sinkKind    `json:"sink_kind"`
	Inst       string      `json:"instruction"`
	Category   category    `json:"category"`
	Severity   string      `json:"severity"`
	Confidence float64     `json:"confidence"`
	Suspicious bool        `json:"suspicious"`
	Detail     string      `json:"detail"`
	Reason     string      `json:"reason,omitempty"`
	ResolvedVA string      `json:"resolved_va,omitempty"`
	Candidates []candidate `json:"candidates,omitempty"`
	// triage attribute only: the function reads PEB->Ldr, its target is not proven
	FnReadsPEBLdr bool        `json:"fn_reads_peb_ldr,omitempty"`
	Slice         []sliceLine `json:"slice,omitempty"`
}

type candidate struct {
	Category   category `json:"category"`
	Function   string   `json:"function"`
	Detail     string   `json:"detail"`
	ResolvedVA string   `json:"resolved_va,omitempty"`
}

type reportSummary struct {
	Functions        int              `json:"total_functions"`
	PDataFunctions   int              `json:"pdata_functions"`
	LeafFunctions    int              `json:"leaf_functions"`
	Imports          int              `json:"total_imports"`
	DirectIATSkipped int              `json:"direct_iat_skipped"`
	DecodeErrors     int              `json:"decode_errors"`
	Findings         int              `json:"total_findings"`
	Suspicious       int              `json:"suspicious_count"`
	ByCategory       map[category]int `json:"by_category"`
	UnknownReasons   map[string]int   `json:"unknown_reasons,omitempty"`
	ElapsedMs        int64            `json:"elapsed_ms"`
}

type report struct {
	File       string        `json:"file"`
	Arch       string        `json:"arch"`
	ImageBase  string        `json:"image_base"`
	EntryPoint string        `json:"entry_point"`
	Summary    reportSummary `json:"summary"`
	Findings   []finding     `json:"findings"`
}

type globalWrite struct {
	cfg *fnCFG
	idx int
}

func main() {
	onlySusp := flag.Bool("suspicious", false, "only show suspicious findings")
	catFlag := flag.String("category", "", "comma-separated categories to include")
	incIAT := flag.Bool("include-iat", false, "include direct call/jmp [iat] instructions")
	showSlice := flag.Bool("slice", false, "print backward slice instructions")
	depth := flag.Int("depth", 16, "max predecessor blocks to walk")
	maxInsts := flag.Int("max-insts", 40, "max instructions per slice")
	workers := flag.Int("workers", runtime.NumCPU(), "worker count")
	minConf := flag.Float64("min-conf", 0, "hide findings below this confidence (e.g. 0.6 hides every low-confidence row)")
	limit := flag.Int("limit", 0, "limit printed rows (0 = all)")
	jsonPath := flag.String("json", "", "save JSON report")
	idaPath := flag.String("ida", "", "save IDAPython script")
	ghidraPath := flag.String("ghidra", "", "save Ghidra Python script")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "usage: callslice [flags] <pe-file>\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}

	p, err := loadPE(flag.Arg(0))
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	rep := analyze(p, runConfig{
		includeIAT: *incIAT,
		maxDepth:   *depth,
		maxInsts:   *maxInsts,
		workers:    *workers,
	})

	cats := make(map[category]bool)
	for _, s := range strings.Split(*catFlag, ",") {
		if s = strings.TrimSpace(strings.ToUpper(s)); s != "" {
			cats[category(s)] = true
		}
	}

	var shown []finding
	for _, f := range rep.Findings {
		if *onlySusp && !f.Suspicious {
			continue
		}
		if *minConf > 0 && f.Confidence < *minConf {
			continue
		}
		if len(cats) > 0 && !cats[f.Category] {
			continue
		}
		shown = append(shown, f)
	}

	printHeader(rep)
	printTable(shown, *showSlice, *limit)

	out := *rep
	out.Findings = shown

	if *jsonPath != "" {
		if err := writeJSON(*jsonPath, &out); err != nil {
			fmt.Fprintf(os.Stderr, "json error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nwrote %s\n", *jsonPath)
	}
	if *idaPath != "" {
		if err := writeIDA(*idaPath, &out, false); err != nil {
			fmt.Fprintf(os.Stderr, "ida export error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s\n", *idaPath)
	}
	if *ghidraPath != "" {
		if err := writeGhidra(*ghidraPath, &out, false); err != nil {
			fmt.Fprintf(os.Stderr, "ghidra export error: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("wrote %s\n", *ghidraPath)
	}
}

func analyze(p *peFile, cfg runConfig) *report {
	t0 := time.Now()
	if cfg.maxDepth <= 0 {
		cfg.maxDepth = 16
	}
	if cfg.maxInsts <= 0 {
		cfg.maxInsts = 40
	}
	if cfg.workers <= 0 {
		cfg.workers = runtime.NumCPU()
	}

	cfgs, decodeErrs := disasmAll(p)
	stores := findGlobalWrites(cfgs, p)
	pebWalkers := computePEBWalkers(cfgs, p)

	type batch struct {
		items   []finding
		skipped int
	}

	jobs := make(chan *fnCFG, len(cfgs))
	outCh := make(chan batch, len(cfgs))

	nWorkers := min(cfg.workers, max(len(cfgs), 1))
	var wg sync.WaitGroup
	for range nWorkers {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for fn := range jobs {
				items, skipped := scanFunc(fn, p, stores, cfg, pebWalkers[fn.start])
				outCh <- batch{items: items, skipped: skipped}
			}
		}()
	}

	for _, fn := range cfgs {
		jobs <- fn
	}
	close(jobs)

	go func() {
		wg.Wait()
		close(outCh)
	}()

	var all []finding
	skipped := 0
	for b := range outCh {
		all = append(all, b.items...)
		skipped += b.skipped
	}

	sort.Slice(all, func(i, j int) bool { return all[i].va < all[j].va })

	byCat := make(map[category]int)
	unkReasons := make(map[string]int)
	susp := 0
	for _, f := range all {
		byCat[f.Category]++
		if f.Suspicious {
			susp++
		}
		if f.Category == catUnknown && f.Reason != "" {
			unkReasons[f.Reason]++
		}
	}

	arch := "x86"
	if p.bits == 64 {
		arch = "x64"
	}

	pdataCount := min(len(p.funcs), len(cfgs))
	return &report{
		File:       p.path,
		Arch:       arch,
		ImageBase:  fmt.Sprintf("0x%x", p.imageBase),
		EntryPoint: fmt.Sprintf("0x%x", p.entryPoint),
		Summary: reportSummary{
			Functions:        len(cfgs),
			PDataFunctions:   pdataCount,
			LeafFunctions:    len(cfgs) - pdataCount,
			Imports:          len(p.imports),
			DirectIATSkipped: skipped,
			DecodeErrors:     decodeErrs,
			Findings:         len(all),
			Suspicious:       susp,
			ByCategory:       byCat,
			UnknownReasons:   unkReasons,
			ElapsedMs:        time.Since(t0).Milliseconds(),
		},
		Findings: all,
	}
}

func findGlobalWrites(cfgs []*fnCFG, p *peFile) map[uint64][]globalWrite {
	m := make(map[uint64][]globalWrite)
	for _, fn := range cfgs {
		for idx, in := range fn.insns {
			op := in.inst.Op
			if op != x86asm.MOV && op != x86asm.XCHG && op != x86asm.CMPXCHG {
				continue
			}
			mem, ok := in.inst.Args[0].(x86asm.Mem)
			if !ok {
				continue
			}
			va, ok := memAddr(in, mem)
			if !ok || !p.isRWData(va) {
				continue
			}
			if len(m[va]) < 4 {
				m[va] = append(m[va], globalWrite{cfg: fn, idx: idx})
			}
		}
	}
	return m
}

func scanFunc(fn *fnCFG, p *peFile, stores map[uint64][]globalWrite, cfg runConfig, pebFn bool) ([]finding, int) {
	var res []finding
	skipped := 0

	for idx, in := range fn.insns {
		kind, ok := sinkType(in)
		if !ok {
			continue
		}
		if !cfg.includeIAT && (kind == sinkCall || kind == sinkJmp) && isDirectIAT(in, p) {
			skipped++
			continue
		}

		sd := sliceBack(fn, idx, p, cfg.maxDepth, cfg.maxInsts)
		sd.pebFn = pebFn
		v := classify(sd, p)

		// check if another function populated this .data pointer
		var cands []candidate
		if (v.cat == catUnknown || v.cat == catStaticFPtr) && len(sd.openGlobals) > 0 {
			if cv, cc, extra, ok := resolveGlobalOrigin(sd.openGlobals, stores, p, cfg); ok {
				if sd.cfgWrapped {
					cv.detail = "[CFG] " + cv.detail
				}
				v = cv
				cands = cc
				sd.insns = append(extra, sd.insns...)
			}
		}

		lines := make([]sliceLine, 0, len(sd.insns)+1)
		for _, si := range sd.insns {
			lines = append(lines, sliceLine{VA: fmt.Sprintf("0x%x", si.va), Text: si.text})
		}
		lines = append(lines, sliceLine{VA: fmt.Sprintf("0x%x", in.va), Text: in.text})

		var rvaHex string
		if v.resolvedVA != 0 {
			rvaHex = fmt.Sprintf("0x%x", v.resolvedVA)
		}

		res = append(res, finding{
			va:            in.va,
			VAHex:         fmt.Sprintf("0x%x", in.va),
			RVA:           uint32(in.va - p.imageBase),
			Function:      fn.name,
			FuncVA:        fmt.Sprintf("0x%x", fn.start),
			Section:       fn.section,
			Kind:          kind,
			Inst:          in.text,
			Category:      v.cat,
			Severity:      v.sev,
			Confidence:    v.conf,
			Suspicious:    v.suspicious,
			Detail:        v.detail,
			target:        v.target,
			via:           v.via,
			Reason:        v.reason,
			ResolvedVA:    rvaHex,
			Candidates:    cands,
			FnReadsPEBLdr: pebFn,
			Slice:         lines,
		})
	}
	return res, skipped
}

// catRank orders the writers of a global: DYNAMIC > PEB > OBFUSCATED > IAT.
func catRank(c category) int {
	switch c {
	case catDynamicAPI:
		return 5
	case catPEBWalk:
		return 4
	case catObfuscated:
		return 3
	case catIAT:
		return 2
	}
	return 1
}

func resolveGlobalOrigin(globals []uint64, stores map[uint64][]globalWrite, p *peFile, cfg runConfig) (verdict, []candidate, []insn, bool) {
	type pick struct {
		v     verdict
		gva   uint64
		fn    string
		wva   uint64
		insns []insn
	}
	var picks []pick
	seen := make(map[string]bool)

	for _, gva := range globals {
		for _, w := range stores[gva] {
			sd := sliceStore(w.cfg, w.idx, p, cfg.maxDepth, min(cfg.maxInsts, 30))
			v := classify(sd, p)
			if v.cat != catDynamicAPI && v.cat != catPEBWalk && v.cat != catObfuscated && v.cat != catIAT {
				continue
			}
			key := fmt.Sprintf("%s|%x", v.cat, v.resolvedVA)
			if seen[key] {
				continue
			}
			seen[key] = true
			picks = append(picks, pick{
				v:     v,
				gva:   gva,
				fn:    w.cfg.name,
				wva:   w.cfg.insns[w.idx].va,
				insns: append(sd.insns, w.cfg.insns[w.idx]),
			})
		}
	}
	if len(picks) == 0 {
		return verdict{}, nil, nil, false
	}

	slices.SortFunc(picks, func(a, b pick) int {
		if ra, rb := catRank(a.v.cat), catRank(b.v.cat); ra != rb {
			return rb - ra
		}
		if a.wva != b.wva {
			if a.wva < b.wva {
				return -1
			}
			return 1
		}
		return 0
	})

	best := picks[0]
	v := best.v
	v.detail = fmt.Sprintf("global 0x%x (set in %s): %s", best.gva, best.fn, v.detail)

	targets := make(map[uint64]bool)
	for _, pk := range picks {
		if pk.v.resolvedVA != 0 {
			targets[pk.v.resolvedVA] = true
		}
	}

	var cands []candidate
	for _, pk := range picks {
		c := candidate{Category: pk.v.cat, Function: pk.fn, Detail: pk.v.detail}
		if pk.v.resolvedVA != 0 {
			c.ResolvedVA = fmt.Sprintf("0x%x", pk.v.resolvedVA)
		}
		cands = append(cands, c)
	}
	if len(cands) > 1 {
		v.detail += fmt.Sprintf("; %d writers disagree (highest precedence shown)", len(cands))
		// no single destination to report
		if len(targets) > 1 {
			v.resolvedVA = 0
			v.detail += ", targets differ"
		}
	} else {
		cands = nil
	}
	return v, cands, best.insns, true
}

func printHeader(r *report) {
	fmt.Printf("file:       %s (%s)\n", r.File, r.Arch)
	fmt.Printf("imagebase:  %s  entry: %s\n", r.ImageBase, r.EntryPoint)
	fmt.Printf("functions:  %d (pdata: %d, leaf/gap: %d)  imports: %d  direct-iat-skipped: %d\n",
		r.Summary.Functions, r.Summary.PDataFunctions, r.Summary.LeafFunctions, r.Summary.Imports, r.Summary.DirectIATSkipped)
	fmt.Printf("findings:   %d  suspicious: %d  decode-errs: %d  elapsed: %dms\n",
		r.Summary.Findings, r.Summary.Suspicious, r.Summary.DecodeErrors, r.Summary.ElapsedMs)

	if len(r.Summary.ByCategory) > 0 {
		cats := make([]string, 0, len(r.Summary.ByCategory))
		for k := range r.Summary.ByCategory {
			cats = append(cats, string(k))
		}
		slices.Sort(cats)
		fmt.Println("\ncategories:")
		for _, c := range cats {
			fmt.Printf("  %-22s %d\n", c, r.Summary.ByCategory[category(c)])
		}
	}
	fmt.Println()
}

func printTable(items []finding, showSlice bool, limit int) {
	if len(items) == 0 {
		fmt.Println("no matching indirect transfers found")
		return
	}

	shown := items
	if limit > 0 && len(shown) > limit {
		shown = shown[:limit]
	}

	if !showSlice {
		w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
		fmt.Fprintln(w, "VA\tSEV\tCATEGORY\tFUNCTION\tINSTRUCTION\tDETAIL")
		for _, f := range shown {
			fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\t%s\n",
				f.VAHex, f.Severity, f.Category, f.Function, f.Inst, f.Detail)
		}
		w.Flush()
	} else {
		for _, f := range shown {
			fmt.Printf("%s [%s/%s] %s (%s) -> %s\n",
				f.VAHex, f.Severity, f.Category, f.Function, f.Section, f.Detail)
			for i, l := range f.Slice {
				pref := "  "
				if i == len(f.Slice)-1 {
					pref = ">>"
				}
				fmt.Printf("  %s %s  %s\n", pref, l.VA, l.Text)
			}
			fmt.Println()
		}
	}

	if limit > 0 && len(items) > limit {
		fmt.Printf("\n... %d more omitted (use -limit 0 for all)\n", len(items)-limit)
	}
}
