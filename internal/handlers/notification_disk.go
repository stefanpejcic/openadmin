package handlers

import (
	"fmt"
	"strconv"
	"strings"
)

// notifArt is the drawing next to an alert, disks look the same as on the Resource usage page
type notifArt struct {
	Type, State string // a drawing in _notif_art.html; bad, warn, gone, note or empty when all is well
	Squares     []diskSquare
	Platter     []diskArc
	Bars        []trafficBar
	Files       []notifFile
	More        string // files that don't fit in the drawing, like +6.3M
	Badge       string
}

// HasData is false for drawings that only repeat what the icon says, like a server or a padlock
func (a *notifArt) HasData() bool {
	switch {
	case a == nil:
		return false
	case a.Type == "HDD", a.Type == "SSD", a.Type == "NVMe":
		return true
	}
	return a.Type != "file" && len(a.Squares)+len(a.Platter)+len(a.Bars)+len(a.Files) > 0
}

// Cells are the squares of the memory and the processor on their drawings in _devices.html
func (a *notifArt) Cells() []diskSquare {
	out := make([]diskSquare, len(a.Squares))
	for i, s := range a.Squares {
		if a.Type == "ram" {
			// a column of three at a time, two columns on every chip
			col := i / 3
			out[i] = diskSquare{Class: s.Class, X: 11.5 + float64(col/2*28+col%2*10), Y: float64(36 - i%3*10), Side: 8}
		} else {
			out[i] = diskSquare{Class: s.Class, X: 63.5 + float64(i%7)*17.7, Y: 169.7 - float64(i/7)*17.7, Side: 14.7}
		}
	}
	return out
}

type notifFile struct {
	X, Y int
	Bad  bool
}

// malwareFiles draws nine files with the infected ones in red, more than nine leave the last place for the rest
func malwareFiles(found int) (files []notifFile, more string) {
	bad := map[int]bool{}
	for i, place := range []int{1, 5, 3, 8, 0, 6, 4, 2, 7} {
		bad[place] = i < found
	}
	for i := range 9 {
		if i == 8 && found > 9 {
			return files, "+" + shortFiles(found-8)
		}
		files = append(files, notifFile{X: 4 + i%3*62, Y: 2 + i/3*66, Bad: bad[i]})
	}
	return files, ""
}

// shortFiles is 950, 1.2K, 34K or 6.3M, always rounded down
func shortFiles(n int) string {
	for _, u := range []struct {
		size int
		unit string
	}{{1e9, "B"}, {1e6, "M"}, {1e3, "K"}} {
		if n < u.size {
			continue
		}
		if tenths := n / (u.size / 10); tenths < 100 && tenths%10 != 0 {
			return fmt.Sprintf("%d.%d%s", tenths/10, tenths%10, u.unit)
		}
		return strconv.Itoa(n/u.size) + u.unit
	}
	return strconv.Itoa(n)
}

type trafficBar struct {
	Class   string
	X, Y, H int
}

type diskSquare struct {
	Class      string
	X, Y, Side float64
}

type diskArc struct {
	R, Width float64
	Dash     string
}

func newNotifDisk(d *NotificationDetails, title, severity string) *notifArt {
	n := &notifArt{Type: "SSD", State: "warn"}
	if d.Type == "HDD" {
		n.Type = "HDD"
	} else if strings.HasPrefix(d.Disk, "nvme") {
		n.Type = "NVMe"
	}
	if severity == "critical" {
		n.State = "bad"
	}
	// same places as in usage.js
	cols, count, left, bottom, step, side := 9, 99, 26.75, 210.0, 15.5, 12.5
	if n.Type == "NVMe" {
		cols, count, left, bottom, step, side = 5, 60, 61.25, 222, 14, 11.5
	}
	broken := max(d.BadSectors, d.Unreadable)
	marked := func(int) bool { return true }
	n.Platter = []diskArc{{56.5, 59, "none"}}
	switch {
	case strings.HasSuffix(title, "disappeared"), strings.HasSuffix(title, "stopped answering"):
		n.State = "gone"
		n.Platter = nil
		marked = func(int) bool { return false }
	case strings.HasSuffix(title, "worn out") && d.Wear != nil:
		used := int(*d.Wear) * count / 100
		marked = func(i int) bool { return i < used }
	case broken > 0 && (strings.Contains(title, "sector") || strings.Contains(title, "read error")):
		// a few spots, a disk has millions of sectors so there's no scale to keep
		some := int(min(broken, int64(count/8)))
		spots := map[int]bool{}
		for i := range some {
			spots[(i*37+13)%count] = true
		}
		marked = func(i int) bool { return spots[i] }
		n.Platter = []diskArc{{72, 9, "3 22 2 40 4 29"}}
		if broken >= 10 {
			n.Platter = append(n.Platter, diskArc{57, 9, "4 13 3 31 5 9 3 32"}, diskArc{42, 9, "5 40 4 51"})
		}
	}
	if n.Type == "HDD" {
		return n
	}
	n.Platter = nil
	for i := range count {
		s := diskSquare{X: left + float64(i%cols)*step, Y: bottom - float64(i/cols)*step, Side: side}
		if marked(i) {
			s.Class = artShade(i)
		}
		n.Squares = append(n.Squares, s)
	}
	return n
}
