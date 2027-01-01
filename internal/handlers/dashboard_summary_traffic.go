package handlers

import (
	"database/sql"
	"fmt"
	"sort"
	"time"

	"openadmin/internal/paneldb"
)

// summaryTraffic is the day's requests per hour of all websites, from the same counts as the graphs on /domains
type summaryTraffic struct {
	Hours [][2]int // all and 5xx
	// the busiest websites and the ones with the most errors, not all of them
	Sites []summaryTrafficSite
}

type summaryTrafficSite struct {
	Domain, Username, Server, Link string
	Requests, Errors               int
	Hours                          [][2]int
}

const summaryTrafficSites = 10

func summaryTrafficFor(db *sql.DB, day string) *summaryTraffic {
	start, err := time.ParseInLocation("2006-01-02", day, time.Local)
	if err != nil {
		return nil
	}
	owners := map[string]string{}
	if db != nil {
		if rows, err := paneldb.GetAllDomains(db); err == nil {
			for _, r := range rows {
				owners[fmt.Sprint(r["domain_url"])] = fmt.Sprint(r["username"])
			}
		}
	}
	first := start.Unix() / 3600
	out := &summaryTraffic{Hours: make([][2]int, trafficHours)}
	var sites []summaryTrafficSite
	for domain, t := range loadDomainTraffic().Domains {
		user, ok := owners[domain]
		// the panel's own domain has a log too
		if !ok && len(owners) > 0 {
			continue
		}
		s := summaryTrafficSite{Domain: domain, Username: user, Hours: t.day(first), Link: "/domains/log/" + domain + "?status=5"}
		for i, c := range s.Hours {
			out.Hours[i][0] += c[0]
			out.Hours[i][1] += c[1]
			s.Requests += c[0]
			s.Errors += c[1]
		}
		if s.Requests > 0 {
			sites = append(sites, s)
		}
	}
	if len(sites) == 0 {
		return nil
	}
	out.Sites = topTrafficSites(sites, summaryTrafficSites, func(s summaryTrafficSite) int { return s.Requests })
	picked := map[string]bool{}
	for _, s := range out.Sites {
		picked[s.Domain] = true
	}
	for _, s := range topTrafficSites(sites, summaryTrafficSites, func(s summaryTrafficSite) int { return s.Errors }) {
		if !picked[s.Domain] {
			out.Sites = append(out.Sites, s)
		}
	}
	return out
}

// topTrafficSites is the n sites with the most of by, without those that have none
func topTrafficSites(sites []summaryTrafficSite, n int, by func(summaryTrafficSite) int) []summaryTrafficSite {
	var out []summaryTrafficSite
	for _, s := range sites {
		if by(s) > 0 {
			out = append(out, s)
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if by(out[i]) != by(out[j]) {
			return by(out[i]) > by(out[j])
		}
		return out[i].Domain < out[j].Domain
	})
	return out[:min(n, len(out))]
}

// summaryTrafficView is the traffic of all servers as the page shows it
type summaryTrafficView struct {
	PeakHour  string // "14:00"
	PeakCount string
	hours     [][2]int
}

// combinedTraffic adds up the saved day of every server
func combinedTraffic(days []summaryServerDay) *summaryTrafficView {
	hours := make([][2]int, trafficHours)
	found := false
	for _, sd := range days {
		t := sd.Day.Traffic
		if t == nil || len(t.Hours) != trafficHours || len(t.Sites) == 0 {
			continue
		}
		found = true
		for i, c := range t.Hours {
			hours[i][0] += c[0]
			hours[i][1] += c[1]
		}
	}
	if !found {
		return nil
	}
	peak := 0
	for i, c := range hours {
		if c[0] > hours[peak][0] {
			peak = i
		}
	}
	return &summaryTrafficView{PeakHour: fmt.Sprintf("%02d:00", peak), PeakCount: shortCount(hours[peak][0]), hours: hours}
}
