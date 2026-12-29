package handlers

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"strings"
	"time"
)

// emailBulkRun is swapped in tests, the request goes over stdin so a password isn't in the process list
var emailBulkRun = func(request []byte) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, "opencli", "email-bulk")
	cmd.Stdin = bytes.NewReader(request)
	return cmd.Output()
}

// emailBulkApply changes all accounts in one opencli call, ok is false when it can't: an older opencli or a stopped mailserver, both go one by one
func emailBulkApply(action, value string, items []string) ([]BulkResult, bool) {
	switch action {
	case "quota":
		q, valid := normalizeEmailQuota(value)
		if !valid {
			return nil, false
		}
		value = q
	case "password":
		value = strings.TrimSpace(value)
	case "delete":
		if value == "1" {
			action = "delete_data"
		}
		value = ""
	default:
		value = ""
	}
	request, err := json.Marshal(map[string]any{"action": action, "value": value, "emails": items})
	if err != nil {
		return nil, false
	}
	out, err := emailBulkRun(request)
	var answers []struct {
		OK    bool   `json:"ok"`
		Error string `json:"error"`
	}
	if err != nil || json.Unmarshal(out, &answers) != nil || len(answers) != len(items) {
		return nil, false
	}
	resetEmailAccountsCache()
	results := make([]BulkResult, len(items))
	for i, a := range answers {
		results[i] = BulkResult{Item: items[i], OK: a.OK, Message: "Done."}
		if !a.OK {
			results[i].Message = cleanBulkMessage(a.Error)
		}
	}
	return results, true
}
