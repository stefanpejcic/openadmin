package handlers

import (
	"encoding/json"
	"fmt"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func cpuInfoText(model, flags string, ids ...[2]int) string {
	var b strings.Builder
	for i, id := range ids {
		fmt.Fprintf(&b, "processor\t: %d\nmodel name\t: %s\ncpu MHz\t\t: 2394.540\nphysical id\t: %d\ncore id\t\t: %d\nflags\t\t: fpu%s\n\n", i, model, id[0], id[1], flags)
	}
	return b.String()
}

func TestParseCPUInfo(t *testing.T) {
	for _, c := range []struct {
		raw, model string
		want       []cpuThread
	}{
		{cpuInfoText("Intel(R) Xeon(R) CPU E3-1240 v3 @ 3.40GHz", "", [2]int{0, 0}, [2]int{0, 1}, [2]int{0, 0}, [2]int{0, 1}), "Intel Xeon E3-1240 v3", []cpuThread{{0, 0}, {0, 1}, {0, 0}, {0, 1}}},
		{cpuInfoText("AMD EPYC 9354 32-Core Processor", "", [2]int{0, 0}, [2]int{0, 8}, [2]int{1, 0}, [2]int{1, 8}), "AMD EPYC 9354", []cpuThread{{0, 0}, {0, 1}, {1, 2}, {1, 3}}},
		{cpuInfoText("Intel Xeon Processor (Cascadelake)", " hypervisor", [2]int{0, 0}, [2]int{1, 0}), "Intel Xeon (Cascadelake)", []cpuThread{{0, 0}, {0, 1}}},
		{"processor\t: 0\nBogoMIPS\t: 50.00\n\nprocessor\t: 1\nBogoMIPS\t: 50.00\n", "", []cpuThread{{0, 0}, {0, 1}}},
		{"", "", []cpuThread{}},
	} {
		if got := parseCPUInfo(c.raw); got.Model != c.model || !reflect.DeepEqual(got.Threads, c.want) {
			t.Errorf("%q: got %+v", c.model, got)
		}
	}
}

func TestServeCPUDetailsSpeed(t *testing.T) {
	info, freq := cpuInfoPath, cpuMaxFreqPath
	t.Cleanup(func() { cpuInfoPath, cpuMaxFreqPath = info, freq })
	dir := t.TempDir()
	cpuInfoPath, cpuMaxFreqPath = filepath.Join(dir, "info"), filepath.Join(dir, "freq")
	os.WriteFile(cpuInfoPath, []byte(cpuInfoText("X", "", [2]int{0, 0})), 0644)
	speed := func() int {
		rec := httptest.NewRecorder()
		(&Dashboard{}).ServeCPUDetails(rec, httptest.NewRequest("GET", "/server/resource-usage/cpu", nil))
		var out cpuDetails
		if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out.MHz
	}
	if got := speed(); got != 2395 {
		t.Errorf("without a max: %d", got)
	}
	os.WriteFile(cpuMaxFreqPath, []byte("3800000\n"), 0644)
	if got := speed(); got != 3800 {
		t.Errorf("with a max: %d", got)
	}
}
