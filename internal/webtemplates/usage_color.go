package webtemplates

import (
	"fmt"
	"strconv"
)

// disk, memory and CPU use is amber from UseWarn percent and red from UseBad, on every page
const (
	UseWarn = 80
	UseBad  = 95
)

// UseLevel is "", "warn" or "bad"
func UseLevel(pct float64) string {
	switch {
	case pct >= UseBad:
		return "bad"
	case pct >= UseWarn:
		return "warn"
	}
	return ""
}

// useBar is the color of a usage bar in a template, pct is any number
func useBar(pct any) string {
	p, _ := strconv.ParseFloat(fmt.Sprint(pct), 64)
	switch UseLevel(p) {
	case "bad":
		return "bg-red-500"
	case "warn":
		return "bg-yellow-500"
	}
	return "bg-usage-500"
}
