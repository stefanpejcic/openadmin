package handlers

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/webtemplates"
)

// summaryNumbers are the six numbers of a day in the order of summaryMeterKinds, -1 when the day has none
type summaryNumbers [6]int

const (
	numRequests = iota
	numVisitors
	numErrors
	numBlocked
	numCPU
	numMail
)

// Least is how far over the usual range a number has to be before it's worth a word
var summaryMeterKinds = [6]struct {
	Name, Unit, Noun string
	Least            int
}{
	{"Requests", "", "requests", 50},
	{"Visitors", "", "visitors", 10},
	{"Server errors", "", "server errors", 10},
	{"Firewall blocks", "", "firewall blocks", 20},
	{"Peak CPU", "%", "", 5},
	{"Mail delivered", "", "delivered emails", 10},
}

const (
	summaryChartDays = 30
	// fewer saved days than this say nothing about what is usual
	summaryUsualDays = 7
)

var noSummaryNumbers = summaryNumbers{-1, -1, -1, -1, -1, -1}

func summaryNumbersOf(s *serverSummary, days []summaryServerDay) summaryNumbers {
	n := noSummaryNumbers
	if s != nil {
		for i, v := range []string{s.Requests, s.Visitors, s.Errors, s.Blocked} {
			if c, err := strconv.Atoi(strings.ReplaceAll(v, ",", "")); err == nil {
				n[i] = c
			}
		}
	}
	for _, sd := range days {
		if sd.Day == nil {
			continue
		}
		if h := sd.Day.Health; h != nil {
			n[numCPU] = max(n[numCPU], h.PeakCPU)
		}
		if m := sd.Day.Mail; m != nil {
			n[numMail] = max(n[numMail], 0) + m.Delivered
		}
	}
	return n
}

var storedNumbersCache fileCache[summaryNumbers]

// storedSummaryNumbers are the numbers of the last 30 saved days up to last, each file is parsed once
func storedSummaryNumbers(dates []string, last string) map[string]summaryNumbers {
	out := map[string]summaryNumbers{}
	for _, day := range chartDates(dates, last) {
		n, ok := storedNumbersCache.get(storedSummaryPath(day), func(path string) summaryNumbers {
			// only the part of the file the numbers come from
			var s struct {
				Summary *serverSummary `json:"summary"`
				Days    []struct {
					Day *struct {
						Health *summaryHealth
						Mail   *summaryMail
					}
				} `json:"days"`
			}
			raw, err := os.ReadFile(path)
			if err != nil || json.Unmarshal(raw, &s) != nil {
				return noSummaryNumbers
			}
			var days []summaryServerDay
			for _, d := range s.Days {
				if d.Day != nil {
					days = append(days, summaryServerDay{Day: &summaryDay{Health: d.Day.Health, Mail: d.Day.Mail}})
				}
			}
			return summaryNumbersOf(s.Summary, days)
		})
		if ok {
			out[day] = n
		}
	}
	return out
}

var resellerNumbersCaches = map[string]*ttlCache[map[string]summaryNumbers]{}

// resellerSummaryNumbers adds up the saved days of a reseller's accounts, past days don't change so it's kept for an hour
func resellerSummaryNumbers(owner string, users, dates []string, last string) map[string]summaryNumbers {
	serverSummaryMu.Lock()
	c, ok := resellerNumbersCaches[owner]
	if !ok {
		c = &ttlCache[map[string]summaryNumbers]{ttl: time.Hour}
		resellerNumbersCaches[owner] = c
	}
	serverSummaryMu.Unlock()
	return c.get(func() map[string]summaryNumbers {
		out := map[string]summaryNumbers{}
		for _, day := range chartDates(dates, last) {
			if s := summarizeDay(day, summariesForDay(users, day)); s != nil {
				out[day] = summaryNumbersOf(s, nil)
			}
		}
		return out
	})
}

// chartDates are the saved days that fit in the chart ending on last
func chartDates(dates []string, last string) []string {
	end, err := time.Parse("2006-01-02", last)
	if err != nil {
		return nil
	}
	first := end.AddDate(0, 0, 1-summaryChartDays).Format("2006-01-02")
	var out []string
	for _, d := range dates {
		if d >= first && d <= last {
			out = append(out, d)
		}
	}
	return out
}

// summaryMeter is one of the six numbers with its 30 days
type summaryMeter struct {
	Name, Value string
	// "44% above the usual", or something about the day while there is no usual yet
	Word string
	// ok, warn or bad when it's out of the usual range
	Tone string
	// "Usual 100 to 120", "" when too few days are saved
	Usual string
	// where the usual range is in the chart, in percent of its height
	BandFrom, BandHeight float64
	Bars                 []summaryBar
	// one line under the chart
	Note string

	noun  string
	times float64
	index int
}

type summaryBar struct {
	// the number under the bar, only some have one
	Axis, Label, Value, Link string
	Height                   float64
	Empty, Current, After    bool
	// the value of a day at the left end is written to the right of it
	Left bool
}

// Key is the chart's id in the page
func (m summaryMeter) Key() string { return "sum-" + strconv.Itoa(m.index) }

// usualRange leaves out the most unusual days at both ends, ok is false when there are too few
func usualRange(others []int) (lo, hi, mid int, ok bool) {
	if len(others) < summaryUsualDays {
		return 0, 0, 0, false
	}
	s := slices.Clone(others)
	slices.Sort(s)
	cut := len(s) / 10
	return s[cut], s[len(s)-1-cut], s[len(s)/2], true
}

// compareToUsual is the word next to a number and how many times the usual it is, 0 when it's as usual
func compareToUsual(kind, v, lo, hi, mid int) (word, tone string, times float64) {
	least := summaryMeterKinds[kind].Least
	switch {
	case float64(v) > float64(hi)*1.02 && v-hi >= least:
		tone = "ok"
		if kind == numErrors || kind == numCPU && v >= webtemplates.UseBad {
			tone = "bad"
		} else if kind == numBlocked {
			tone = "warn"
		}
		if mid == 0 {
			return "Usually none", tone, math.Inf(1)
		}
		times = float64(v) / float64(mid)
		// percent of a percent is hard to read
		if kind == numCPU {
			return fmt.Sprintf("Usually about %d%%", mid), tone, times
		}
		if times >= 1.95 {
			return fmt.Sprintf("%s times the usual", commaNum(int(math.Round(times)))), tone, times
		}
		return fmt.Sprintf("%d%% above the usual", int(math.Round((times-1)*100))), tone, times
	// fewer errors or blocks than always is nothing to point at
	case float64(v) < float64(lo)*.9 && lo-v >= least && kind != numErrors && kind != numBlocked && kind != numCPU:
		times = float64(v) / float64(max(mid, 1))
		return fmt.Sprintf("%d%% below the usual", int(math.Round((1-times)*100))), "", max(times, .001)
	}
	return "As usual", "", 0
}

// summaryMeters compares day with the other saved days, history holds the numbers by date and last is the newest day in the chart
func summaryMeters(day, last string, now summaryNumbers, history map[string]summaryNumbers, early [6]string) []summaryMeter {
	end, err := time.Parse("2006-01-02", last)
	if err != nil {
		return nil
	}
	first := end.AddDate(0, 0, 1-summaryChartDays)
	// a day older than the chart moves the whole chart back
	if d, err := time.Parse("2006-01-02", day); err == nil && d.Before(first) {
		first = d
	}
	newest := ""
	for d := range history {
		newest = max(newest, d)
	}
	var out []summaryMeter
	for k, kind := range summaryMeterKinds {
		m := summaryMeter{Name: kind.Name, noun: kind.Noun, index: k, Value: "-", Word: "No data"}
		if now[k] >= 0 {
			m.Value = commaNum(now[k]) + kind.Unit
		}
		var others []int
		top, seen := max(now[k], 1), now[k] >= 0
		for d, n := range history {
			if n[k] < 0 {
				continue
			}
			seen = true
			top = max(top, n[k])
			if d != day {
				others = append(others, n[k])
			}
		}
		// like a server without mail
		if !seen {
			continue
		}
		scale := 100 / (float64(top) * 1.1)
		if lo, hi, mid, ok := usualRange(others); ok {
			m.Usual = fmt.Sprintf("Usual %s to %s%s", commaNum(lo), commaNum(hi), kind.Unit)
			if lo == hi {
				m.Usual = fmt.Sprintf("Usual %s%s", commaNum(lo), kind.Unit)
			}
			m.BandFrom, m.BandHeight = round1(float64(lo)*scale), max(.8, round1(float64(hi-lo)*scale))
			if now[k] >= 0 {
				m.Word, m.Tone, m.times = compareToUsual(k, now[k], lo, hi, mid)
			}
		} else if now[k] >= 0 {
			m.Word = early[k]
		}
		at := 0
		for i := 0; i < summaryChartDays; i++ {
			if first.AddDate(0, 0, i).Format("2006-01-02") == day {
				at = i
			}
		}
		for i := 0; i < summaryChartDays; i++ {
			d := first.AddDate(0, 0, i)
			date := d.Format("2006-01-02")
			v := -1
			if n, ok := history[date]; ok {
				v = n[k]
			}
			b := summaryBar{Label: d.Format("2 January"), Current: i == at, After: i > at, Left: i < 4}
			if i == at {
				v, b.Axis = now[k], strconv.Itoa(d.Day())
			} else if i%7 == 1 && (i-at > 1 || at-i > 1) {
				b.Axis = strconv.Itoa(d.Day())
			}
			if v < 0 {
				b.Empty = true
			} else {
				b.Value, b.Height = commaNum(v)+kind.Unit, max(.5, round1(float64(v)*scale))
				b.Link = "/dashboard/summary"
				if date != newest {
					b.Link += "?date=" + date
				}
			}
			m.Bars = append(m.Bars, b)
		}
		out = append(out, m)
	}
	return out
}

func round1(f float64) float64 { return math.Round(f*10) / 10 }

// summaryHeadline says how the day was next to the others, only from the numbers
func summaryHeadline(date string, meters []summaryMeter) (title, text string) {
	weekday := "day"
	if t, err := time.Parse("2006-01-02", date); err == nil {
		weekday = t.Weekday().String()
	}
	var odd []summaryMeter
	known, compared := 0, 0
	for _, m := range meters {
		known = max(known, savedBars(m))
		if m.Usual == "" {
			continue
		}
		compared++
		if m.times > 0 {
			odd = append(odd, m)
		}
	}
	switch {
	case compared == 0 && known < 2:
		return weekday + " in numbers", "This is the first saved day. After a week the page also says what is usual."
	case compared == 0:
		return weekday + " in numbers", fmt.Sprintf("%d days are saved so far. After a week the page also says what is usual.", known)
	case len(odd) == 0:
		return "A usual " + weekday, "Every number is where it is on most days. Pick another day in the chart to open it."
	}
	// problems first, then what moved the most
	slices.SortStableFunc(odd, func(a, b summaryMeter) int {
		if (a.Tone == "bad") != (b.Tone == "bad") {
			if a.Tone == "bad" {
				return -1
			}
			return 1
		}
		return int(math.Copysign(1, distance(b.times)-distance(a.times)))
	})
	var parts []string
	for _, m := range odd[:min(3, len(odd))] {
		parts = append(parts, m.phrase())
	}
	text = joinWords(parts)
	text = strings.ToUpper(text[:1]) + text[1:] + "."
	if len(odd) < compared {
		text += " Everything else was as usual."
	}
	return "Not a usual " + weekday, text + " Pick another day in the chart to open it."
}

// distance is how far from the usual, half as much counts like twice as much
func distance(times float64) float64 {
	if times < 1 {
		return min(1e6, 1/times)
	}
	return min(1e6, times)
}

func savedBars(m summaryMeter) int {
	n := 0
	for _, b := range m.Bars {
		if !b.Empty {
			n++
		}
	}
	return n
}

// phrase is the number in the sentence under the title, like "93 times the usual server errors"
func (m summaryMeter) phrase() string {
	switch {
	case m.index == numCPU:
		return "a CPU peak of " + m.Value
	case math.IsInf(m.times, 1):
		return m.Value + " " + m.noun + " where there are usually none"
	case m.times >= 1.95:
		return m.Word + " " + m.noun
	case m.times > 1:
		return strings.TrimSuffix(m.Word, " above the usual") + " more " + m.noun
	}
	return strings.TrimSuffix(m.Word, " below the usual") + " fewer " + m.noun
}

// joinWords is "a, b and c"
func joinWords(list []string) string {
	if len(list) < 2 {
		return strings.Join(list, "")
	}
	return strings.Join(list[:len(list)-1], ", ") + " and " + list[len(list)-1]
}

// joinFirst is joinWords that stops after n, "a, b and 4 more"
func joinFirst(list []string, n int) string {
	if len(list) <= n {
		return joinWords(list)
	}
	return strings.Join(list[:n], ", ") + fmt.Sprintf(" and %s more", commaNum(len(list)-n))
}
