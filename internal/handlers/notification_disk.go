package handlers

import "strings"

// notifArt is the drawing next to an alert, disks look the same as on the Resource usage page
type notifArt struct {
	Type, State string // a drawing in _notif_art.html; bad, warn, gone, note or empty when all is well
	Squares     []diskSquare
	Platter     []diskArc
	Bars        []trafficBar
	Badge       string
	Avatar      string // Gravatar hash of the user's email
	Small       bool   // stands in place of the icon in a one line row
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
