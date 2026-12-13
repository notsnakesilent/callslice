package main

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"sort"
	"strings"
)

const (
	scnExec  = 0x20000000
	scnRead  = 0x40000000
	scnWrite = 0x80000000
)

type peSection struct {
	name  string
	va    uint64
	vsize uint32
	chars uint32
	data  []byte
}

func (s *peSection) contains(va uint64) bool {
	sz := uint64(s.vsize)
	if uint64(len(s.data)) > sz {
		sz = uint64(len(s.data))
	}
	return va >= s.va && va < s.va+sz
}

func (s *peSection) isExec() bool  { return s.chars&scnExec != 0 }
func (s *peSection) isWrite() bool { return s.chars&scnWrite != 0 }
func (s *peSection) isROData() bool {
	return s.chars&scnRead != 0 && !s.isWrite() && !s.isExec()
}

type importSym struct {
	dll  string
	name string
	va   uint64
}

func (s importSym) full() string { return s.dll + "!" + s.name }

type fnRange struct {
	start uint64
	end   uint64
	name  string
}

type peFile struct {
	path          string
	bits          int // 32 or 64
	imageBase     uint64
	entryPoint    uint64
	sections      []peSection
	imports       map[uint64]importSym // iat slot va -> symbol
	exports       map[uint64]string    // func va -> export name
	funcs         []fnRange
	iatStart      uint64
	iatEnd        uint64
	cfgCheckVA    uint64
	cfgDispatchVA uint64
}

func loadPE(path string) (*peFile, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return parsePE(path, raw)
}

func parsePE(path string, raw []byte) (*peFile, error) {
	f, err := pe.NewFile(bytes.NewReader(raw))
	if err != nil {
		return nil, fmt.Errorf("bad pe: %w", err)
	}
	defer f.Close()

	p := &peFile{
		path:    path,
		imports: make(map[uint64]importSym),
		exports: make(map[uint64]string),
	}

	var dirs []pe.DataDirectory
	switch oh := f.OptionalHeader.(type) {
	case *pe.OptionalHeader64:
		p.bits = 64
		p.imageBase = oh.ImageBase
		p.entryPoint = oh.ImageBase + uint64(oh.AddressOfEntryPoint)
		dirs = oh.DataDirectory[:]
	case *pe.OptionalHeader32:
		p.bits = 32
		p.imageBase = uint64(oh.ImageBase)
		p.entryPoint = uint64(oh.ImageBase) + uint64(oh.AddressOfEntryPoint)
		dirs = oh.DataDirectory[:]
	default:
		return nil, errors.New("unsupported optional header")
	}

	for _, s := range f.Sections {
		d, _ := s.Data()
		p.sections = append(p.sections, peSection{
			name:  strings.TrimRight(s.Name, "\x00"),
			va:    p.imageBase + uint64(s.VirtualAddress),
			vsize: s.VirtualSize,
			chars: s.Characteristics,
			data:  d,
		})
	}

	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_IAT {
		d := dirs[pe.IMAGE_DIRECTORY_ENTRY_IAT]
		if d.VirtualAddress != 0 && d.Size != 0 {
			p.iatStart = p.imageBase + uint64(d.VirtualAddress)
			p.iatEnd = p.iatStart + uint64(d.Size)
		}
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_IMPORT {
		p.readImports(dirs[pe.IMAGE_DIRECTORY_ENTRY_IMPORT])
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT {
		p.readDelayImports(dirs[pe.IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT])
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_EXPORT {
		p.readExports(dirs[pe.IMAGE_DIRECTORY_ENTRY_EXPORT])
	}
	if p.bits == 64 && len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION {
		p.readPData(dirs[pe.IMAGE_DIRECTORY_ENTRY_EXCEPTION])
	}
	if len(dirs) > pe.IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG {
		p.readLoadConfig(dirs[pe.IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG])
	}

	return p, nil
}

func (p *peFile) sectionAt(va uint64) *peSection {
	for i := range p.sections {
		if p.sections[i].contains(va) {
			return &p.sections[i]
		}
	}
	return nil
}

func (p *peFile) readAt(va uint64, n int) ([]byte, bool) {
	sec := p.sectionAt(va)
	if sec == nil || n <= 0 {
		return nil, false
	}
	off := int(va - sec.va)
	if off < 0 || off+n > len(sec.data) {
		return nil, false
	}
	return sec.data[off : off+n], true
}

func (p *peFile) u32(va uint64) (uint32, bool) {
	b, ok := p.readAt(va, 4)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint32(b), true
}

func (p *peFile) u64(va uint64) (uint64, bool) {
	b, ok := p.readAt(va, 8)
	if !ok {
		return 0, false
	}
	return binary.LittleEndian.Uint64(b), true
}

func (p *peFile) ptr(va uint64) (uint64, bool) {
	if p.bits == 64 {
		return p.u64(va)
	}
	v, ok := p.u32(va)
	return uint64(v), ok
}

func (p *peFile) cstr(va uint64, max int) (string, bool) {
	sec := p.sectionAt(va)
	if sec == nil {
		return "", false
	}
	off := int(va - sec.va)
	if off < 0 || off >= len(sec.data) {
		return "", false
	}
	end := off
	limit := min(off+max, len(sec.data))
	for end < limit && sec.data[end] != 0 {
		c := sec.data[end]
		if c < 0x20 || c > 0x7e {
			return "", false
		}
		end++
	}
	if end == off || end == limit {
		return "", false
	}
	return string(sec.data[off:end]), true
}

func (p *peFile) isExec(va uint64) bool {
	s := p.sectionAt(va)
	return s != nil && s.isExec()
}

func (p *peFile) isROData(va uint64) bool {
	s := p.sectionAt(va)
	return s != nil && s.isROData()
}

func (p *peFile) isRWData(va uint64) bool {
	s := p.sectionAt(va)
	return s != nil && s.isWrite() && !s.isExec()
}

func (p *peFile) readImports(dir pe.DataDirectory) {
	if dir.VirtualAddress == 0 {
		return
	}
	ptrSz := uint64(p.bits / 8)
	ordBit := uint64(1) << (uint(p.bits) - 1)
	base := p.imageBase + uint64(dir.VirtualAddress)

	for i := 0; i < 4096; i++ {
		buf, ok := p.readAt(base+uint64(i)*20, 20)
		if !ok {
			break
		}
		oft := binary.LittleEndian.Uint32(buf[0:4])
		nameRVA := binary.LittleEndian.Uint32(buf[12:16])
		ft := binary.LittleEndian.Uint32(buf[16:20])
		if oft == 0 && nameRVA == 0 && ft == 0 {
			break
		}

		dll, ok := p.cstr(p.imageBase+uint64(nameRVA), 256)
		if !ok {
			dll = "unknown.dll"
		}
		lookup := oft
		if lookup == 0 {
			lookup = ft
		}
		if lookup == 0 || ft == 0 {
			continue
		}

		for j := uint64(0); j < 8192; j++ {
			val, ok := p.ptr(p.imageBase + uint64(lookup) + j*ptrSz)
			if !ok || val == 0 {
				break
			}
			slot := p.imageBase + uint64(ft) + j*ptrSz
			var name string
			if val&ordBit != 0 {
				name = fmt.Sprintf("#%d", val&0xffff)
			} else {
				// skip 2-byte hint
				if s, ok := p.cstr(p.imageBase+val+2, 256); ok {
					name = s
				} else {
					name = fmt.Sprintf("imp_%x", val)
				}
			}
			p.imports[slot] = importSym{dll: dll, name: name, va: slot}
		}
	}
}

func (p *peFile) readDelayImports(dir pe.DataDirectory) {
	if dir.VirtualAddress == 0 {
		return
	}
	ptrSz := uint64(p.bits / 8)
	ordBit := uint64(1) << (uint(p.bits) - 1)
	base := p.imageBase + uint64(dir.VirtualAddress)

	for i := 0; i < 1024; i++ {
		buf, ok := p.readAt(base+uint64(i)*32, 32)
		if !ok {
			break
		}
		attrs := binary.LittleEndian.Uint32(buf[0:4])
		dllRaw := binary.LittleEndian.Uint32(buf[4:8])
		iatRaw := binary.LittleEndian.Uint32(buf[12:16])
		intRaw := binary.LittleEndian.Uint32(buf[16:20])
		if dllRaw == 0 && iatRaw == 0 && intRaw == 0 {
			break
		}

		toVA := func(v uint32) uint64 {
			if attrs&1 != 0 {
				return p.imageBase + uint64(v)
			}
			return uint64(v)
		}

		dll, ok := p.cstr(toVA(dllRaw), 256)
		if !ok {
			dll = "delay.dll"
		}
		iatVA := toVA(iatRaw)
		intVA := toVA(intRaw)
		if iatVA == 0 || intVA == 0 {
			continue
		}

		for j := uint64(0); j < 4096; j++ {
			val, ok := p.ptr(intVA + j*ptrSz)
			if !ok || val == 0 {
				break
			}
			slot := iatVA + j*ptrSz
			var name string
			if val&ordBit != 0 {
				name = fmt.Sprintf("#%d", val&0xffff)
			} else {
				nva := val + 2
				if attrs&1 != 0 {
					nva = p.imageBase + val + 2
				}
				if s, ok := p.cstr(nva, 256); ok {
					name = s
				} else {
					name = fmt.Sprintf("delay_%x", val)
				}
			}
			p.imports[slot] = importSym{dll: dll, name: name, va: slot}
		}
	}
}

func (p *peFile) readExports(dir pe.DataDirectory) {
	if dir.VirtualAddress == 0 {
		return
	}
	buf, ok := p.readAt(p.imageBase+uint64(dir.VirtualAddress), 40)
	if !ok {
		return
	}
	numFuncs := binary.LittleEndian.Uint32(buf[20:24])
	numNames := binary.LittleEndian.Uint32(buf[24:28])
	funcsRVA := binary.LittleEndian.Uint32(buf[28:32])
	namesRVA := binary.LittleEndian.Uint32(buf[32:36])
	ordsRVA := binary.LittleEndian.Uint32(buf[36:40])

	for i := uint32(0); i < numNames && i < 65536; i++ {
		nameRVA, ok := p.u32(p.imageBase + uint64(namesRVA) + uint64(i)*4)
		if !ok {
			continue
		}
		ob, ok := p.readAt(p.imageBase+uint64(ordsRVA)+uint64(i)*2, 2)
		if !ok {
			continue
		}
		ord := uint32(binary.LittleEndian.Uint16(ob))
		if ord >= numFuncs {
			continue
		}
		fnRVA, ok := p.u32(p.imageBase + uint64(funcsRVA) + uint64(ord)*4)
		if !ok || fnRVA == 0 {
			continue
		}
		if name, ok := p.cstr(p.imageBase+uint64(nameRVA), 256); ok {
			p.exports[p.imageBase+uint64(fnRVA)] = name
		}
	}
}

func (p *peFile) readPData(dir pe.DataDirectory) {
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return
	}
	// 12 bytes per RUNTIME_FUNCTION: begin, end, unwind
	n := int(dir.Size / 12)
	base := p.imageBase + uint64(dir.VirtualAddress)
	seen := make(map[uint64]bool, n)

	for i := 0; i < n; i++ {
		buf, ok := p.readAt(base+uint64(i)*12, 12)
		if !ok {
			break
		}
		beg := binary.LittleEndian.Uint32(buf[0:4])
		end := binary.LittleEndian.Uint32(buf[4:8])
		if beg == 0 || end <= beg {
			continue
		}
		sVA := p.imageBase + uint64(beg)
		if seen[sVA] {
			continue
		}
		seen[sVA] = true
		name := p.exports[sVA]
		if name == "" {
			name = fmt.Sprintf("sub_%x", sVA)
		}
		p.funcs = append(p.funcs, fnRange{
			start: sVA,
			end:   p.imageBase + uint64(end),
			name:  name,
		})
	}
	sort.Slice(p.funcs, func(i, j int) bool { return p.funcs[i].start < p.funcs[j].start })
}

func (p *peFile) readLoadConfig(dir pe.DataDirectory) {
	if dir.VirtualAddress == 0 || dir.Size == 0 {
		return
	}
	base := p.imageBase + uint64(dir.VirtualAddress)
	sz, ok := p.u32(base)
	if !ok {
		return
	}
	if p.bits == 64 {
		if sz >= 0x78 {
			p.cfgCheckVA, _ = p.u64(base + 0x70)
		}
		if sz >= 0x80 {
			p.cfgDispatchVA, _ = p.u64(base + 0x78)
		}
		return
	}
	if sz >= 0x4c {
		v, _ := p.u32(base + 0x48)
		p.cfgCheckVA = uint64(v)
	}
	if sz >= 0x50 {
		v, _ := p.u32(base + 0x4c)
		p.cfgDispatchVA = uint64(v)
	}
}
