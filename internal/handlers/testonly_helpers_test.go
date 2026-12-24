package handlers

import (
	"bufio"
	"os"
	"path/filepath"
)

// readCaddyFileForDomain sniffs substrings in the domain's Caddy conf, it's not a real parse
func readCaddyFileForDomain(domainURL string) (ssl, status, waf, hsts string, cloudflare bool) {
	content, err := os.ReadFile(CaddyDomainsConfDir + "/" + domainURL + ".conf")
	if err != nil {
		return "none", "suspended", "none", "off", false
	}
	return parseCaddyFlags(string(content))
}

// rateLimitModeForDomain sniffs the domain's caddy config like readCaddyFileForDomain does, default, custom or off
func rateLimitModeForDomain(domain string) string {
	content, err := os.ReadFile(CaddyDomainsConfDir + "/" + domain + ".conf")
	if err != nil {
		return "off"
	}
	return parseRateLimitMode(string(content))
}

// readDomainSuspension reads the header lines opencli domains-suspend writes above the caddy block
func readDomainSuspension(domainURL string) domainSuspension {
	f, err := os.Open(filepath.Join(CaddyDomainsConfDir, domainURL+".conf"))
	if err != nil {
		return domainSuspension{}
	}
	defer f.Close()
	return scanDomainSuspension(bufio.NewScanner(f))
}

func queueRowsFrom(queue []map[string]interface{}) []queueRow {
	rows := make([]queueRow, 0, len(queue))
	for _, msg := range queue {
		r := queueRow{}
		r.ID, _ = msg["queue_id"].(string)
		r.Queue, _ = msg["queue_name"].(string)
		r.Sender, _ = msg["sender"].(string)
		if f, ok := msg["message_size"].(float64); ok {
			r.Size = int64(f)
		}
		if f, ok := msg["arrival_time"].(float64); ok {
			r.Arrival = int64(f)
		}
		if list, ok := msg["recipients"].([]interface{}); ok {
			for _, item := range list {
				m, _ := item.(map[string]interface{})
				addr, _ := m["address"].(string)
				reason, _ := m["delay_reason"].(string)
				r.Recipients = append(r.Recipients, queueRecipient{Address: addr, Reason: reason, Summary: queueReasonSummary(reason)})
				if r.Reason == "" && reason != "" {
					r.Reason, r.Summary = reason, queueReasonSummary(reason)
				}
			}
		}
		rows = append(rows, r)
	}
	return rows
}

// withOwnVolumeSize swaps the df Local Volumes size for the du total
func withOwnVolumeSize(line, userContext string) string {
	return withVolumeSizes(line, userVolumeSizes(userContext))
}
