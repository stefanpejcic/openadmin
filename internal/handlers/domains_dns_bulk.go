package handlers

import (
	"net/http"
	"net/url"
	"path/filepath"
	"strings"

	"openadmin/internal/webtemplates"
)

// DNSZonesBulkActions are the /domains/dns bulk actions
func DNSZonesBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "check", Icon: "check-check", Label: "Check", Confirm: "Check the zone files of the selected domains for errors?"},
		{Key: "reload", Icon: "refresh-cw", Label: "Reload", Confirm: "Load the zones of the selected domains into the DNS server again?"},
		{Key: "create", Icon: "file-text", Label: "Create zone", Confirm: "Create zones from the zone template for the selected domains?"},
		{Key: "default", Icon: "rotate-cw", Label: "Reset to default", Confirm: "Reset the selected zones to the zone template? Records added later are lost.", Danger: true},
		{Key: "delete", Icon: "trash", Label: "Delete zone", Confirm: "Delete the zones of the selected domains? This server stops answering for them.", Danger: true},
	}
}

// dnsZoneBulkSkip are the actions a row can't run, everything but create needs a zone file
func dnsZoneBulkSkip(domain string, exists bool) string {
	switch {
	case isOnionDomain(domain):
		return "*"
	case exists:
		return "create"
	}
	return "check,reload,default,delete"
}

func dnsZonesBulkRoute(action, _, domain string) (*BulkCall, BulkResult) {
	if !isDomain(domain) {
		return BulkSkip("Invalid domain.")
	}
	if isOnionDomain(domain) {
		return BulkSkip("Not available for .onion domains.")
	}
	switch action {
	case "reload", "create", "default", "delete":
		return BulkDo(BulkCall{Method: http.MethodPost, Path: "/domains/dns/toggle", Form: url.Values{"domain_name": {domain}, "dns_action": {action}}})
	}
	return BulkSkip("Unknown bulk action.")
}

// dnsZonesBulkBatch runs only check, opencli domains-dns check exits with 0 for a broken zone too
func dnsZonesBulkBatch(action, _ string, items []string) ([]BulkResult, bool) {
	if action != "check" {
		return nil, false
	}
	results := make([]BulkResult, 0, len(items))
	for _, domain := range items {
		res := BulkResult{Item: domain}
		if path := filepath.Join(BindZonesDir, domain+".zone"); !isDomain(domain) || !fileExists(path) {
			res.Message = "No zone file."
		} else if stdout, stderr, code, err := dnsZoneValidateRun(domain, path); err != nil {
			res.Message = "The zone could not be checked: " + err.Error()
		} else if code != 0 {
			res.Message = firstZoneError(stdout + "\n" + stderr)
		} else {
			res.OK, res.Message = true, "No errors."
		}
		results = append(results, res)
	}
	return results, true
}

// firstZoneError is the first line of named-checkzone, the rest repeats it
func firstZoneError(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			return line
		}
	}
	return "The zone has errors."
}
