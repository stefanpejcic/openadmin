package handlers

import (
	"regexp"
	"strings"
)

// the page sends the username when no email was entered
var accountEmailRe = regexp.MustCompile("^[^-\\s[:cntrl:]'\"\\\\<>`][^\\s[:cntrl:]'\"\\\\<>`]*$")

// badOpencliValue is true for line breaks and for options opencli takes out of the command wherever they are
func badOpencliValue(v string) bool {
	return strings.ContainsAny(v, "\x00\r\n") || v == "--local" || v == "--all-servers" || strings.HasPrefix(v, "--server=")
}

// newAccountError checks what was typed in for a new account, "" when it can go to opencli
func newAccountError(username, password, email, plan string) string {
	switch {
	case !bulkUsernameRe.MatchString(username):
		return "Username must start with a letter and contain only letters and numbers."
	case !accountEmailRe.MatchString(email):
		return "Invalid email address."
	case badOpencliValue(password):
		return "Invalid password."
	case badOpencliValue(plan) || strings.HasPrefix(plan, "-"):
		return "Invalid plan name."
	}
	return ""
}
