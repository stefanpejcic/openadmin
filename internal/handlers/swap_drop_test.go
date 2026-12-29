package handlers

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fakeSwap puts swapon and swapoff in PATH that keep what is on in a file, swapon -a always fails like with a double fstab line
func fakeSwap(t *testing.T, on string) (state, calls string) {
	t.Helper()
	dir := t.TempDir()
	state, calls = filepath.Join(dir, "on"), filepath.Join(dir, "calls")
	os.WriteFile(state, []byte(on), 0644)
	os.WriteFile(calls, nil, 0644)
	os.WriteFile(filepath.Join(dir, "swapoff"), []byte(`#!/bin/sh
echo "swapoff $*" >> `+calls+`
if [ -n "$SWAPOFF_FAIL" ]; then echo "swapoff: $1: swapoff failed: Cannot allocate memory" >&2; exit 255; fi
grep -v "^$1 " `+state+` > `+state+`.new; mv `+state+`.new `+state+`
`), 0755)
	os.WriteFile(filepath.Join(dir, "swapon"), []byte(`#!/bin/sh
case "$1" in --show*) cat `+state+`; exit 0;; esac
echo "swapon $*" >> `+calls+`
[ "$1" = "-a" ] && { echo "swapon: /swapfile: swapon failed: Device or resource busy" >&2; exit 255; }
prio=-1; [ "$1" = "-p" ] && { prio=$2; shift 2; }
if [ "$1" = "$SWAPON_FAIL" ]; then echo "swapon: $1: read swap header failed" >&2; exit 255; fi
echo "$1 file 1073741824 0 $prio" >> `+state+`
`), 0755)
	t.Setenv("PATH", dir+":"+os.Getenv("PATH"))
	return state, calls
}

func TestSwapDropTurnsTheSameSwapBackOn(t *testing.T) {
	state, calls := fakeSwap(t, "/swapfile file 4294967296 1000 -2\n/dev/zram0 partition 1073741824 0 100\n")
	if err := swapDropRun(); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(calls)
	if want := "swapoff /dev/zram0\nswapoff /swapfile\nswapon -p 100 /dev/zram0\nswapon /swapfile\n"; string(got) != want {
		t.Fatalf("got %q, want %q", got, want)
	}
	if now, _ := os.ReadFile(state); strings.Count(string(now), "\n") != 2 {
		t.Fatalf("swap after the drop: %q", now)
	}
}

func TestSwapDropSaysWhyAndWhatIsOff(t *testing.T) {
	fakeSwap(t, "/swapfile file 4294967296 1000 -2\n")
	t.Setenv("SWAPON_FAIL", "/swapfile")
	err := swapDropRun()
	if err == nil || err.Error() != "/swapfile is off now: swapon: /swapfile: read swap header failed. The server has no swap now." {
		t.Fatalf("got %v", err)
	}
	fakeSwap(t, "")
	if err := swapDropRun(); err == nil || !strings.Contains(err.Error(), "nothing to clear") {
		t.Fatalf("without swap: %v", err)
	}
}

func TestSwapDropKeepsSwapOnWhenSwapoffFails(t *testing.T) {
	_, calls := fakeSwap(t, "/swapfile file 4294967296 1000 -2\n")
	t.Setenv("SWAPOFF_FAIL", "1")
	err := swapDropRun()
	if err == nil || !strings.Contains(err.Error(), "Cannot allocate memory") || strings.Contains(err.Error(), "no swap now") {
		t.Fatalf("got %v", err)
	}
	if got, _ := os.ReadFile(calls); strings.Contains(string(got), "swapon") {
		t.Fatalf("swapon ran for swap that never went off: %s", got)
	}
}
