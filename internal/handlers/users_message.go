// One email to the selected or all accounts, a reseller reaches only their own.

package handlers

import (
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"strings"
	"sync"
	"unicode/utf8"

	"openadmin/internal/activity"
	"openadmin/internal/config"
	"openadmin/internal/paneldb"
	"openadmin/internal/webtemplates"
)

const (
	userMessageMaxAccounts = 500
	userMessageMaxSubject  = 150
	userMessageMaxText     = 10000
)

type userMessage struct {
	Items   []string `json:"items"`
	All     bool     `json:"all"`
	Subject string   `json:"subject"`
	Message string   `json:"message"`
	ReplyTo string   `json:"reply_to"`
}

// check cleans the message and says what's wrong with it
func (m *userMessage) check(reseller bool) string {
	m.Subject = strings.Join(strings.Fields(m.Subject), " ")
	m.Message = strings.TrimSpace(strings.ReplaceAll(m.Message, "\r\n", "\n"))
	m.ReplyTo = strings.TrimSpace(m.ReplyTo)
	switch {
	case m.Subject == "" || m.Message == "":
		return "Enter a subject and a message."
	case utf8.RuneCountInString(m.Subject) > userMessageMaxSubject:
		return fmt.Sprintf("The subject can have at most %d characters.", userMessageMaxSubject)
	case utf8.RuneCountInString(m.Message) > userMessageMaxText:
		return fmt.Sprintf("The message can have at most %d characters.", userMessageMaxText)
	case m.ReplyTo == "" && reseller:
		return "Enter the address your customers can reply to."
	case m.ReplyTo != "" && !isValidEmail(m.ReplyTo):
		return "Enter a valid reply-to address."
	}
	return ""
}

// userMessageReplyTo fills in the address the sender already set for their own notifications
func userMessageReplyTo(r *http.Request) string {
	if reseller := actingReseller(r); reseller != "" {
		return resellerContactEmail(reseller)
	}
	if list := splitEmailList(config.Load(config.OpenpanelConfigPath).Get("DEFAULT", "email", "")); len(list) > 0 {
		return list[0]
	}
	return ""
}

// one message at a time for each sender, so a repeated click doesn't mail everyone twice
var userMessageRunning sync.Map

// HandleMessage handles POST /users/message
func (u *Users) HandleMessage(w http.ResponseWriter, r *http.Request) {
	var m userMessage
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, bulkMaxBody)).Decode(&m); err != nil {
		bulkError(w, "Invalid request body.")
		return
	}
	reseller := u.resellerScope(r)
	if msg := m.check(reseller != ""); msg != "" {
		bulkError(w, msg)
		return
	}
	rows, err := paneldb.GetAllUsers(u.MySQL, reseller)
	if err != nil {
		bulkError(w, "The accounts could not be read, try again.")
		return
	}
	emails := userEmails(rows)
	items := uniqueBulkItems(m.Items)
	if m.All {
		items = items[:0]
		for _, row := range rows {
			name, _ := row["username"].(string)
			items = append(items, stripSuspendedPrefix(name))
		}
	}
	if len(items) == 0 {
		bulkError(w, "Nothing selected.")
		return
	}
	if len(items) > userMessageMaxAccounts {
		bulkError(w, fmt.Sprintf("A message can go to at most %d accounts at once, select fewer.", userMessageMaxAccounts))
		return
	}
	sender := actingUsername(r)
	if _, busy := userMessageRunning.LoadOrStore(sender, true); busy {
		bulkError(w, "Your previous message is still being sent, wait for it to finish.")
		return
	}
	html, err := webtemplates.RenderToString("email_user_notifications.html", map[string]interface{}{
		"Title": m.Subject, "Message": m.Message, "Hostname": generalHostname(),
	})
	if err != nil {
		userMessageRunning.Delete(sender)
		bulkError(w, "The email could not be created.")
		return
	}
	activity.Describe(r.Context(), fmt.Sprintf("Sent the message '%s' to %d user(s)", m.Subject, len(items)))
	cfg := mailerSendConfig()
	cfg.ReplyTo = m.ReplyTo
	serveBulkJob(u.Sessions, w, r, usersMessageAction, len(items), func(progress func()) []BulkResult {
		defer userMessageRunning.Delete(sender)
		return sendUserMessage(cfg, m.Subject, html, items, emails, progress)
	})
}

// userEmails is each account's address, without the suspended prefix in the name
func userEmails(rows []paneldb.RowMap) map[string]string {
	out := make(map[string]string, len(rows))
	for _, row := range rows {
		name, _ := row["username"].(string)
		email, _ := row["email"].(string)
		out[stripSuspendedPrefix(name)] = strings.TrimSpace(email)
	}
	return out
}

// sendUserMessage mails one account after another, accounts with the same address get one email together
func sendUserMessage(cfg mailerSMTPConfig, subject, html string, items []string, emails map[string]string, progress func()) []BulkResult {
	sent := map[string]BulkResult{}
	return runBulkItems(items, 1, func(string) string { return "" }, func(item string) BulkResult {
		defer progress()
		to, own := emails[stripSuspendedPrefix(item)]
		switch {
		case !own:
			return BulkResult{Message: "Account not found."}
		case to == "":
			return BulkResult{Message: "Skipped, the account has no email address."}
		case !isValidEmail(to):
			return BulkResult{Message: "Skipped, the account's email address is not valid."}
		}
		key := strings.ToLower(to)
		if res, ok := sent[key]; ok {
			return res
		}
		res := BulkResult{OK: true, Message: "Sent to " + to + "."}
		if err := mailerSendRun(cfg, to, subject, html); err != nil {
			log.Printf("message to %s: %v", item, err)
			res = BulkResult{Message: "Not sent: " + cleanBulkMessage(err.Error())}
		}
		sent[key] = res
		return res
	})
}
