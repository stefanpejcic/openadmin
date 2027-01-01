package handlers

import (
	"math"
	"strings"
)

// isoColumn is one column of a drawing seen from above and the side, like the requests of an hour
type isoColumn struct {
	LX, LY, RX, RY, TX, TY float64 // where its left, right and top side start
	H, Bad                 float64 // height, and how much of it from the top is errors
	W, D                   float64
	Top                    bool // the highest one
}

// isoColumns stands the values in a row, the highest is high units
func isoColumns(values, bad []int, step, width, depth, high float64) []isoColumn {
	most, at := 0, 0
	for i, v := range values {
		if v > most {
			most, at = v, i
		}
	}
	round := func(f float64) float64 { return math.Round(f*10) / 10 }
	out := make([]isoColumn, 0, len(values))
	for i, v := range values {
		c := isoColumn{H: 3, W: width, D: depth, Top: most > 0 && i == at}
		if most > 0 {
			c.H = round(max(3, float64(v)*high/float64(most)))
		}
		if i < len(bad) && bad[i] > 0 && v > 0 {
			c.Bad = round(min(c.H, max(3, c.H*float64(bad[i])/float64(v))))
		}
		x := float64(i) * step
		c.LX, c.LY = round(.866*(x-depth)), round(.5*(x+depth)-c.H)
		c.RX, c.RY = round(.866*(x+width-depth)), round(.5*(x+width+depth)-c.H)
		c.TX, c.TY = round(.866*x), round(.5*x-c.H)
		out = append(out, c)
	}
	return out
}

// Columns are the bars of a traffic alert on its drawing
func (a *notifArt) Columns() []isoColumn {
	values, bad := make([]int, len(a.Bars)), make([]int, len(a.Bars))
	for i, b := range a.Bars {
		values[i] = b.H
		if b.Class == "na-s" {
			bad[i] = b.H
		}
	}
	return isoColumns(values, bad, 20, 13, 34, 110)
}

// Columns are the requests of every hour on the drawing of the daily summary
func (v *summaryTrafficView) Columns() []isoColumn {
	values, bad := make([]int, len(v.hours)), make([]int, len(v.hours))
	for i, h := range v.hours {
		values[i], bad[i] = h[0], h[1]
	}
	return isoColumns(values, bad, 25, 17, 40, 210)
}

type emailBar struct {
	High, Bad int
	Top       bool
}

// Bars are the same hours for the email, in pixels, at least 2 so that a quiet hour is seen
func (v *summaryTrafficView) Bars() []emailBar {
	out := make([]emailBar, 0, len(v.hours))
	most := 1
	for _, h := range v.hours {
		most = max(most, h[0])
	}
	top := false
	for _, h := range v.hours {
		high := max(2, h[0]*80/most)
		bad := 0
		if h[1] > 0 {
			bad = min(high, max(2, high*h[1]/max(1, h[0])))
		}
		b := emailBar{High: high - bad, Bad: bad, Top: !top && h[0] == most}
		top = top || b.Top
		out = append(out, b)
	}
	return out
}

type emailLoginRow struct{ Label, Value string }

// parseEmailLogin splits "OpenPanel URL: x | username: y | password: z", nothing when the message has another form
func parseEmailLogin(message string) (rows []emailLoginRow, url string) {
	for _, part := range strings.Split(message, "|") {
		label, value, ok := strings.Cut(strings.TrimSpace(part), ": ")
		// a password can have a | or : of its own, then the message stays as it was sent
		if !ok || strings.TrimSpace(value) == "" || len(rows) == 3 {
			return nil, ""
		}
		name, known := map[string]string{"OpenPanel URL": "Address", "username": "Username", "password": "Password"}[label]
		if !known {
			return nil, ""
		}
		if name == "Address" && (strings.HasPrefix(value, "https://") || strings.HasPrefix(value, "http://")) {
			url = value
		}
		rows = append(rows, emailLoginRow{name, value})
	}
	if len(rows) != 3 {
		return nil, ""
	}
	return rows, url
}
