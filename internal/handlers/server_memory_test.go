package handlers

import (
	"encoding/binary"
	"encoding/json"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func dmiRecord(kind byte, handle uint16, size int, set func([]byte), names ...string) []byte {
	b := make([]byte, size)
	b[0], b[1] = kind, byte(size)
	binary.LittleEndian.PutUint16(b[2:], handle)
	set(b)
	if len(names) == 0 {
		return append(b, 0, 0)
	}
	return append(b, strings.Join(names, "\x00")+"\x00\x00"...)
}

func dmiArray(handle uint16, use, ecc byte) []byte {
	return dmiRecord(16, handle, 15, func(b []byte) { b[5], b[6] = use, ecc })
}

func dmiModule(array, size uint16, extended uint32, kind byte, speed uint16, names ...string) []byte {
	return dmiRecord(17, 9, 40, func(b []byte) {
		binary.LittleEndian.PutUint16(b[4:], array)
		binary.LittleEndian.PutUint16(b[12:], size)
		binary.LittleEndian.PutUint32(b[28:], extended)
		b[16], b[18], b[23], b[26] = 1, kind, 2, 3
		binary.LittleEndian.PutUint16(b[21:], 3200)
		binary.LittleEndian.PutUint16(b[32:], speed)
	}, names...)
}

func dmiTable() []byte {
	var t []byte
	for _, r := range [][]byte{
		dmiArray(1, 3, 6), dmiArray(2, 5, 3),
		dmiModule(1, 8192, 0, 0x18, 1600, "P1-DIMMA1", "Kingston", "9965525 "),
		dmiModule(1, 0x7FFF, 65536, 0x22, 0, "P1-DIMMA2", "Unknown", "NO DIMM"),
		dmiModule(1, 0, 0, 2, 0, "P1-DIMMB1", "NO DIMM", "NO DIMM"),
		dmiModule(2, 16, 0, 9, 0, "BIOS", "x", "y"),
		dmiRecord(127, 99, 4, func([]byte) {}),
	} {
		t = append(t, r...)
	}
	return t
}

func TestParseMemoryModules(t *testing.T) {
	got := parseMemoryModules(dmiTable())
	if got.Slots != 3 || !got.ECC || len(got.Modules) != 2 {
		t.Fatalf("%+v", got)
	}
	if got.Modules[0] != (memoryModule{"P1-DIMMA1", 8192, "DDR3", 1600, "Kingston", "9965525"}) || got.Modules[1] != (memoryModule{"P1-DIMMA2", 65536, "DDR5", 3200, "", ""}) {
		t.Fatalf("%+v", got.Modules)
	}
	// a cut or broken table must not panic
	full := dmiTable()
	for i := range full {
		parseMemoryModules(full[:i])
	}
}

func TestServeMemoryModules(t *testing.T) {
	origDMI, origCPU := dmiTablePath, cpuInfoPath
	t.Cleanup(func() { dmiTablePath, cpuInfoPath = origDMI, origCPU })
	dir := t.TempDir()
	dmiTablePath, cpuInfoPath = filepath.Join(dir, "dmi"), filepath.Join(dir, "cpu")
	os.WriteFile(dmiTablePath, dmiTable(), 0o644)
	for flags, want := range map[string]int{"flags : fpu sse2": 2, "flags : fpu hypervisor sse2": 0} {
		os.WriteFile(cpuInfoPath, []byte(flags), 0o644)
		rec := httptest.NewRecorder()
		(&Dashboard{}).ServeMemoryModules(rec, httptest.NewRequest("GET", "/", nil))
		var d memoryModules
		if err := json.Unmarshal(rec.Body.Bytes(), &d); err != nil || d.Modules == nil || len(d.Modules) != want {
			t.Fatalf("%s: %v %s", flags, err, rec.Body)
		}
	}
}

func TestMemoryAddsUp(t *testing.T) {
	m, ok := ramUsageSnapshot()["ram_info"].(map[string]interface{})
	if !ok {
		t.Fatal("no ram_info")
	}
	if m["used"].(uint64)+m["cache"].(uint64)+m["free"].(uint64) != m["total"].(uint64) {
		t.Fatalf("%+v", m)
	}
}
