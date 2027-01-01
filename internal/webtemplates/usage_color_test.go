package webtemplates

import "testing"

func TestUseLevel(t *testing.T) {
	for pct, want := range map[float64]string{0: "", 79.9: "", 80: "warn", 94.9: "warn", 95: "bad", 140: "bad"} {
		if got := UseLevel(pct); got != want {
			t.Errorf("%v%% = %q, want %q", pct, got, want)
		}
	}
	for pct, want := range map[any]string{79: "bg-usage-500", "80": "bg-yellow-500", 95.5: "bg-red-500", "N/A": "bg-usage-500"} {
		if got := useBar(pct); got != want {
			t.Errorf("bar at %v = %q, want %q", pct, got, want)
		}
	}
}
