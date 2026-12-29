package handlers

import (
	"bytes"
	"encoding/binary"
	"net/http"
	"os"
	"strings"
)

// swapped in tests
var (
	dmiTablePath = "/sys/firmware/dmi/tables/DMI"
	cpuInfoPath  = "/proc/cpuinfo"
)

type memoryModule struct {
	Slot  string `json:"slot"`
	Size  int64  `json:"size"` // MB
	Type  string `json:"type"`
	Speed int    `json:"speed"` // MT/s
	Maker string `json:"maker"`
	Part  string `json:"part"`
}

type memoryModules struct {
	Modules []memoryModule `json:"modules"`
	Slots   int            `json:"slots"`
	ECC     bool           `json:"ecc"`
}

var memoryTypes = map[byte]string{0x12: "DDR", 0x13: "DDR2", 0x18: "DDR3", 0x1A: "DDR4", 0x1B: "LPDDR", 0x1C: "LPDDR2", 0x1D: "LPDDR3", 0x1E: "LPDDR4", 0x20: "HBM", 0x21: "HBM2", 0x22: "DDR5", 0x23: "LPDDR5"}

// dmiText drops what boards write when they don't know
func dmiText(s string) string {
	s = strings.TrimSpace(s)
	switch l := strings.ToLower(s); {
	case l == "unknown", l == "undefined", l == "none", l == "n/a", strings.HasPrefix(l, "not "), strings.HasPrefix(l, "no dimm"), strings.HasPrefix(l, "to be filled"), strings.Trim(l, "0 ") == "":
		return ""
	}
	return s
}

// parseMemoryModules reads the memory slots from the SMBIOS table the board leaves for the system
func parseMemoryModules(b []byte) memoryModules {
	out := memoryModules{Modules: []memoryModule{}}
	other := map[uint16]bool{} // arrays that aren't the main memory, like the BIOS chip
	var slots [][2][]byte
	for len(b) >= 4 && int(b[1]) >= 4 && int(b[1]) < len(b) {
		n := int(b[1])
		end := bytes.Index(b[n:], []byte{0, 0})
		if end < 0 {
			break
		}
		rec, text := b[:n], b[n:n+end]
		switch {
		case rec[0] == 16 && n >= 7:
			if rec[5] != 3 {
				other[binary.LittleEndian.Uint16(rec[2:])] = true
			} else if rec[6] == 5 || rec[6] == 6 {
				out.ECC = true
			}
		case rec[0] == 17 && n >= 0x15:
			slots = append(slots, [2][]byte{rec, text})
		}
		if rec[0] == 127 {
			break
		}
		b = b[n+end+2:]
	}
	for _, s := range slots {
		rec, names := s[0], bytes.Split(s[1], []byte{0})
		if other[binary.LittleEndian.Uint16(rec[4:])] {
			continue
		}
		out.Slots++
		word := func(at int) int {
			if at+2 > len(rec) {
				return 0
			}
			return int(binary.LittleEndian.Uint16(rec[at:]))
		}
		text := func(at int) string {
			if at >= len(rec) || rec[at] == 0 || int(rec[at]) > len(names) {
				return ""
			}
			return dmiText(string(names[rec[at]-1]))
		}
		size := int64(word(12))
		switch {
		case size == 0 || size == 0xFFFF:
			continue
		case size == 0x7FFF && len(rec) >= 32:
			size = int64(binary.LittleEndian.Uint32(rec[28:]) & 0x7FFFFFFF)
		case size&0x8000 != 0:
			size = (size & 0x7FFF) / 1024
		}
		m := memoryModule{Slot: text(16), Size: size, Type: memoryTypes[rec[18]], Speed: word(32), Maker: text(23), Part: text(26)}
		if m.Speed == 0 || m.Speed == 0xFFFF {
			m.Speed = word(21)
		}
		if m.Speed == 0xFFFF {
			m.Speed = 0
		}
		out.Modules = append(out.Modules, m)
	}
	return out
}

// ServeMemoryModules handles GET /server/resource-usage/memory, a virtual server has made-up modules so it gets none
func (d *Dashboard) ServeMemoryModules(w http.ResponseWriter, r *http.Request) {
	out := memoryModules{Modules: []memoryModule{}}
	cpu, _ := os.ReadFile(cpuInfoPath)
	if raw, err := os.ReadFile(dmiTablePath); err == nil && !bytes.Contains(cpu, []byte(" hypervisor")) {
		out = parseMemoryModules(raw)
	}
	writeJSON(w, out)
}
