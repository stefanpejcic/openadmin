// This file implements the "HOURLY LIMITS" feature: postfwd-based
// per-domain/per-user email rate limiting.
package handlers

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"openadmin/internal/auth"
	"openadmin/internal/podman"
	"openadmin/internal/webtemplates"
)

// postfwd rate limit config, the mail log and the rate limit script
var (
	PostfwdConfigPath     = "/usr/local/mail/openmail/postfwd/postfwd.cf"
	EmailsMailLogPath     = "/usr/local/mail/openmail/docker-data/dms/mail-logs/mail.log"
	EmailsRatelimitScript = []string{"opencli", "email-ratelimit"}
)

type postfwdRule struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Domain   string `json:"domain"`
	Limit    int    `json:"limit"`
	Current  *int   `json:"current"`
}

var (
	postfwdDomainRe = regexp.MustCompile(`(?:sasl_username|sender)=~\.\+@([\w.\-]+)`)
	postfwdLimitRe  = regexp.MustCompile(`rate\(\w+/(\d+)/3600`)
)

// splitPostfwdBlocks starts a new block at each line starting with id=, RE2 has no lookahead
func splitPostfwdBlocks(content string) []string {
	lines := strings.Split(content, "\n")
	var blocks []string
	var current []string
	for i, line := range lines {
		if strings.HasPrefix(line, "id=") && i > 0 {
			blocks = append(blocks, strings.Join(current, "\n"))
			current = nil
		}
		current = append(current, line)
	}
	blocks = append(blocks, strings.Join(current, "\n"))
	return blocks
}

func parsePostfwdRules(content string) []postfwdRule {
	trimmed := strings.TrimSpace(content)
	if trimmed == "" {
		return nil
	}
	blocks := splitPostfwdBlocks(trimmed)

	var rules []postfwdRule
	for _, block := range blocks {
		block = strings.TrimSpace(block)
		if !strings.HasPrefix(block, "id=") {
			continue
		}
		domainMatch := postfwdDomainRe.FindStringSubmatch(block)
		limitMatch := postfwdLimitRe.FindStringSubmatch(block)
		if domainMatch == nil || limitMatch == nil {
			continue
		}
		fullID := strings.TrimSpace(strings.SplitN(block, ";", 2)[0])
		fullID = strings.TrimSpace(strings.TrimPrefix(fullID, "id="))
		domain := domainMatch[1]
		domainKey := strings.ReplaceAll(domain, ".", "_")
		suffix := "_" + domainKey
		inner := strings.TrimPrefix(fullID, "limit_")
		username := inner
		if strings.HasSuffix(inner, suffix) {
			username = strings.TrimSuffix(inner, suffix)
		} else if strings.HasSuffix(inner, "_rate") {
			// the shared counting rule of a set+rate pair, the row keeps the domain's id
			username = strings.TrimSuffix(inner, "_rate")
			fullID = "limit_" + username + suffix
		}
		limit, _ := strconv.Atoi(limitMatch[1])
		rules = append(rules, postfwdRule{ID: fullID, Username: username, Domain: domain, Limit: limit})
	}
	return rules
}

func readPostfwdRaw() string {
	raw, err := os.ReadFile(PostfwdConfigPath)
	if err != nil {
		return ""
	}
	return string(raw)
}

// fire and forget podman kill, no waiting
var hupPostfwdRun = func() {
	cmd, err := podman.Command("default", "kill", "--signal=HUP", "postfwd")
	if err != nil {
		return
	}
	_ = cmd.Start()
}

// same rule as opencli email-ratelimit, by the mailbox that logged in since outsiders can fake the sender and use up the limit
// rate() counts per attribute value and per rule id, so the first rule tags the request with the account and every domain of it uses the same limit_<user>_rate id to share one counter
func buildPostfwdRule(username string, limit int, domain string) string {
	login := "sasl_username=~.+@" + domain + "$ ; protocol_state==RCPT"
	n := strconv.Itoa(limit)
	return "id=limit_" + username + "_" + strings.ReplaceAll(domain, ".", "_") + " ; " + login + "\n" +
		"                action=set(op_account=" + username + ")\n" +
		"id=limit_" + username + "_rate ; " + login + "\n" +
		"                action=rate(op_account/" + n + "/3600/450 4.7.1 sorry, OpenPanel account reached limit of " + n + " emails per hour)\n\n"
}

// writeDomainRule replaces any block with this rule id and appends the new one
func writeDomainRule(username string, limit int, domain string) (bool, string) {
	ok, out := writeDomainRuleNoReload(username, limit, domain)
	if ok {
		hupPostfwdRun()
	}
	return ok, out
}

func writeDomainRuleNoReload(username string, limit int, domain string) (bool, string) {
	content := readPostfwdRaw()
	// by sender, the rate rule id is shared by all domains of the account
	existingRuleRe := regexp.MustCompile(`(?m)^id=[^\n]* ; (?:sasl_username|sender)=~\.\+@` + regexp.QuoteMeta(domain) + `\$? ;[^\n]*\n[ \t]+action=[^\n]*\n\n?`)
	cleaned := existingRuleRe.ReplaceAllString(content, "")

	newRule := buildPostfwdRule(username, limit, domain)
	var final string
	if strings.TrimSpace(cleaned) != "" {
		final = strings.TrimRight(cleaned, "\n") + "\n\n" + newRule
	} else {
		final = newRule
	}

	if err := os.WriteFile(PostfwdConfigPath, []byte(final), 0644); err != nil {
		return false, err.Error()
	}
	return true, "OK: " + username + " limit=" + strconv.Itoa(limit) + "/hr domain=" + domain
}

// postfwdCounterKey is how postfwd counts, domains with their own limit don't share the account's counter
type postfwdCounterKey struct {
	Username string
	Limit    int
}

// emails sent in the current hour per account and limit, from opencli since it knows postfwd's cache format
var getPostfwdCountersRun = func() map[postfwdCounterKey]int {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	args := append(append([]string{}, EmailsRatelimitScript[1:]...), "--usage", "--json")
	out, err := exec.CommandContext(ctx, EmailsRatelimitScript[0], args...).Output()
	if err != nil {
		return nil
	}
	return parsePostfwdCounters(out)
}

func parsePostfwdCounters(out []byte) map[postfwdCounterKey]int {
	var rows []struct {
		Username string `json:"username"`
		Limit    int    `json:"limit"`
		Used     int    `json:"used"`
	}
	if json.Unmarshal(out, &rows) != nil {
		return nil
	}
	counters := map[postfwdCounterKey]int{}
	for _, r := range rows {
		counters[postfwdCounterKey{r.Username, r.Limit}] = r.Used
	}
	return counters
}

// last n mail.log lines with rate limit rejections for the domain
var getLimitHitsRun = func(domain string, n int) []string {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "grep", "-i", "@"+domain, EmailsMailLogPath).Output()
	if err != nil {
		return []string{}
	}
	var lines []string
	for _, l := range strings.Split(string(out), "\n") {
		if strings.Contains(l, "reached limit of") || strings.Contains(l, "4.7.1") {
			lines = append(lines, l)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

var runRatelimitScriptRun = func(skipReload bool, args ...string) (bool, string) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	cmd := append(append([]string{}, EmailsRatelimitScript...), args...)
	if skipReload {
		cmd = append(cmd, "--skip-reload")
	}
	command := exec.CommandContext(ctx, cmd[0], cmd[1:]...)
	var stdout, stderr strings.Builder
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	if ctx.Err() == context.DeadlineExceeded {
		return false, "Script timed out after 30 seconds."
	}
	if err != nil {
		if _, isExit := err.(*exec.ExitError); !isExit {
			return false, err.Error()
		}
	}
	return err == nil, strings.TrimSpace(stdout.String() + stderr.String())
}

// ServeDomainLimits handles GET /emails/domain-limits.
func (e *Emails) ServeDomainLimits(w http.ResponseWriter, r *http.Request) {
	mode := r.URL.Query().Get("mode")
	if mode == "" {
		mode = "gui"
	}
	rawContent := readPostfwdRaw()

	var rules []postfwdRule
	if mode == "gui" {
		rules = parsePostfwdRules(rawContent)
	}

	usernameSet := map[string]bool{}
	for _, rule := range rules {
		usernameSet[rule.Username] = true
	}
	usernames := make([]string, 0, len(usernameSet))
	for u := range usernameSet {
		usernames = append(usernames, u)
	}
	sort.Strings(usernames)

	var counters map[postfwdCounterKey]int
	if mode == "gui" {
		counters = getPostfwdCountersRun()
	}
	for i := range rules {
		if v, ok := counters[postfwdCounterKey{rules[i].Username, rules[i].Limit}]; ok {
			rules[i].Current = &v
		}
	}

	sortCol, sortDirection := readSort(r, domainLimitSortKeys)
	sortDomainLimits(rules, sortCol, sortDirection)

	webtemplates.Render(w, "emails_domain_limits.html", mergeChrome(map[string]interface{}{
		"Mode":          mode,
		"Rules":         rules,
		"Usernames":     usernames,
		"RawContent":    rawContent,
		"PostfwdCF":     PostfwdConfigPath,
		"SortCol":       sortCol,
		"SortDirection": sortDirection,
		"BulkActions":   EmailDomainLimitsBulkActions(),
		"Flashes":       auth.PopFlashes(w, r, e.Sessions),
	}, r, "Email rate limits"))
}

var domainLimitSortKeys = map[string]bool{"domain": true, "owner": true, "usage": true, "limit": true, "id": true}

// sortDomainLimits keeps the postfwd.cf order when no column is picked, rules without a counter sort as 0
func sortDomainLimits(rules []postfwdRule, col, direction string) {
	current := func(r postfwdRule) int {
		if r.Current == nil {
			return 0
		}
		return *r.Current
	}
	switch col {
	case "domain":
		sortBy(rules, direction, func(a, b postfwdRule) bool { return a.Domain < b.Domain })
	case "owner":
		sortBy(rules, direction, func(a, b postfwdRule) bool { return a.Username < b.Username })
	case "usage":
		sortBy(rules, direction, func(a, b postfwdRule) bool { return current(a) < current(b) })
	case "limit":
		sortBy(rules, direction, func(a, b postfwdRule) bool { return a.Limit < b.Limit })
	case "id":
		sortBy(rules, direction, func(a, b postfwdRule) bool { return a.ID < b.ID })
	}
}

// EmailDomainLimitsBulkActions are the /emails/domain-limits bulk actions, the selected rows are domains
func EmailDomainLimitsBulkActions() []webtemplates.BulkAction {
	return []webtemplates.BulkAction{
		{Key: "limit", Icon: "pencil", Label: "Set limit", Confirm: "Emails per hour for the selected domains:",
			Input: &webtemplates.BulkInput{Type: "number", Min: "1", Max: "100000", Step: "1", Placeholder: "100"}},
		{Key: "restore", Icon: "rotate-cw", Label: "Restore from plan", Confirm: "Set the limit of the selected domains from their owner's plan again?"},
		{Key: "remove", Icon: "trash", Label: "Remove rules", Danger: true, Confirm: "Remove the rules of the selected domains? They can send any number of emails until the rules are restored."},
	}
}

var domainLimitDomainRe = regexp.MustCompile(`^[A-Za-z0-9.-]+$`)

// emailDomainLimitsBulkBatch changes every selected domain, then reloads postfwd once
func emailDomainLimitsBulkBatch(action, value string, items []string) ([]BulkResult, bool) {
	owners := map[string]string{}
	for _, rule := range parsePostfwdRules(readPostfwdRaw()) {
		owners[rule.Domain] = rule.Username
	}
	limit, _ := strconv.Atoi(value)

	results := make([]BulkResult, len(items))
	changed := false
	for i, domain := range items {
		results[i].Item = domain
		if !domainLimitDomainRe.MatchString(domain) {
			results[i].Message = "Invalid domain."
			continue
		}
		var ok bool
		var out string
		switch action {
		case "limit":
			owner := owners[domain]
			if owner == "" {
				results[i].Message = "No rule for this domain, restore it from the plan first."
				continue
			}
			if limit < 1 {
				results[i].Message = "The limit has to be at least 1."
				continue
			}
			ok, out = writeDomainRuleNoReload(owner, limit, domain)
		case "restore":
			ok, out = runRatelimitScriptRun(true, "--domain="+domain)
		case "remove":
			ok, out = runRatelimitScriptRun(true, "--delete-domain="+domain)
		default:
			return nil, false
		}
		results[i].OK = ok
		if ok {
			changed = true
			results[i].Message = "Updated."
		} else {
			results[i].Message = firstLine(out)
		}
	}
	if changed {
		hupPostfwdRun()
	}
	return results, true
}

func emailDomainLimitsBulkRoute(action, value, domain string) (*BulkCall, BulkResult) {
	return BulkSkip("Unknown bulk action.")
}

// ServeDomainLimitsSaveRaw handles POST /emails/domain-limits/save-raw.
func (e *Emails) ServeDomainLimitsSaveRaw(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	content := r.PostFormValue("raw_content")
	if err := os.WriteFile(PostfwdConfigPath, []byte(content), 0644); err != nil {
		auth.AddFlash(w, r, e.Sessions, "Save failed: "+err.Error(), "danger")
	} else {
		hupPostfwdRun()
		auth.AddFlash(w, r, e.Sessions, "File saved and postfwd reloaded.", "success")
	}
	http.Redirect(w, r, "/emails/domain-limits?mode=raw", http.StatusSeeOther)
}

// ServeDomainLimitsHits handles GET /emails/domain-limits/hits.
func (e *Emails) ServeDomainLimitsHits(w http.ResponseWriter, r *http.Request) {
	domain := strings.TrimSpace(r.URL.Query().Get("domain"))
	if domain == "" {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadRequest)
		json.NewEncoder(w).Encode(map[string]interface{}{"ok": false, "lines": []string{}})
		return
	}
	lines := getLimitHitsRun(domain, 30)
	writeJSON(w, map[string]interface{}{"ok": true, "domain": domain, "lines": lines})
}

type domainLimitsAPIRequest struct {
	Action   string      `json:"action"`
	Domain   string      `json:"domain"`
	Username string      `json:"username"`
	Limit    interface{} `json:"limit"`
}

// ServeDomainLimitsAPI handles POST /emails/domain-limits/api.
func (e *Emails) ServeDomainLimitsAPI(w http.ResponseWriter, r *http.Request) {
	var body domainLimitsAPIRequest
	json.NewDecoder(r.Body).Decode(&body)
	domain := strings.TrimSpace(body.Domain)
	username := strings.TrimSpace(body.Username)

	switch body.Action {
	case "update-domain":
		if domain == "" || username == "" {
			writeJSONOkMsg(w, http.StatusBadRequest, false, "domain and username are required")
			return
		}
		limit, ok := domainLimitAsPositiveInt(body.Limit)
		if !ok {
			writeJSONOkMsg(w, http.StatusBadRequest, false, "limit must be a positive integer")
			return
		}
		ok2, out := writeDomainRule(username, limit, domain)
		writeJSONOkMsg(w, http.StatusOK, ok2, out)

	case "reset-domain":
		if domain == "" {
			writeJSONOkMsg(w, http.StatusBadRequest, false, "domain is required")
			return
		}
		ok, out := runRatelimitScriptRun(false, "--domain="+domain)
		writeJSONOkMsg(w, http.StatusOK, ok, out)

	case "reset-user":
		if username == "" {
			writeJSONOkMsg(w, http.StatusBadRequest, false, "username is required")
			return
		}
		ok, out := runRatelimitScriptRun(false, "--username="+username)
		writeJSONOkMsg(w, http.StatusOK, ok, out)

	case "reset-all":
		ok, out := runRatelimitScriptRun(false, "--all-users")
		writeJSONOkMsg(w, http.StatusOK, ok, out)

	case "delete-domain":
		if domain == "" {
			writeJSONOkMsg(w, http.StatusBadRequest, false, "domain is required")
			return
		}
		ok, out := runRatelimitScriptRun(false, "--delete-domain="+domain)
		writeJSONOkMsg(w, http.StatusOK, ok, out)

	case "delete-user":
		if username == "" {
			writeJSONOkMsg(w, http.StatusBadRequest, false, "username is required")
			return
		}
		ok, out := runRatelimitScriptRun(false, "--delete-user="+username)
		writeJSONOkMsg(w, http.StatusOK, ok, out)

	case "delete-all":
		if err := os.WriteFile(PostfwdConfigPath, []byte(""), 0644); err != nil {
			writeJSONOkMsg(w, http.StatusOK, false, err.Error())
			return
		}
		hupPostfwdRun()
		writeJSONOkMsg(w, http.StatusOK, true, "All rate-limit rules removed.")

	default:
		writeJSONOkMsg(w, http.StatusOK, false, "")
	}
}

func domainLimitAsPositiveInt(v interface{}) (int, bool) {
	var n int
	switch val := v.(type) {
	case float64:
		n = int(val)
	case string:
		parsed, err := strconv.Atoi(val)
		if err != nil {
			return 0, false
		}
		n = parsed
	default:
		return 0, false
	}
	if n < 1 {
		return 0, false
	}
	return n, true
}

func writeJSONOkMsg(w http.ResponseWriter, status int, ok bool, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]interface{}{"ok": ok, "msg": msg})
}
