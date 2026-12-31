// Resellers have their own notifications log, opencli writes only their accounts' alerts and their own limits to it.

package handlers

import (
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"openadmin/internal/auth"
	"openadmin/internal/config"
	"openadmin/internal/webtemplates"
)

// vars so tests can point them at fixtures
var (
	ResellerNotificationsDir = "/var/log/openpanel/admin/resellers"
	ResellerSettingsDir      = "/etc/openpanel/openadmin/resellers"
)

const resellerNotificationSource = "reseller"

// notificationsLogFor is the reseller's own log or the administrators' one
func notificationsLogFor(r *http.Request) string {
	if reseller := actingReseller(r); reseller != "" {
		return filepath.Join(ResellerNotificationsDir, filepath.Base(reseller)+".log")
	}
	return NotificationsLogPath
}

var resellerDomainLineRe = regexp.MustCompile(`(?m)^- ([a-z0-9.-]+\.[a-z0-9-]+): `)

func resellerNotificationLink(n Notification) (text, href string) {
	if n.Category == "ssl" {
		if m := resellerDomainLineRe.FindAllStringSubmatch(n.Message, -1); len(m) == 1 {
			return "SSL", "/domains/" + url.PathEscape(m[0][1]) + "/ssl"
		}
	}
	if n.Details != nil && n.Details.Account != "" {
		return "View user", "/users/" + url.PathEscape(n.Details.Account)
	}
	return "Users", "/users"
}

type resellerNotifChoice struct {
	Key, Label, Desc string
	Checked          bool
}

func resellerSettingsPath(reseller string) string {
	return filepath.Join(ResellerSettingsDir, filepath.Base(reseller)+".notifications.ini")
}

// resellerNotifChoices are all on until the reseller turns one off, opencli reads the same keys
func resellerNotifChoices(data config.Data) []resellerNotifChoice {
	list := []resellerNotifChoice{
		{Key: "disk", Label: "Disk usage", Desc: "An account is close to the disk or inode limit of its plan, or reached it."},
		{Key: "malware", Label: "Malware", Desc: "A malware scan found infected files on an account."},
		{Key: "ssl", Label: "SSL certificates", Desc: "A certificate of an account's domain expires soon, has expired or could not be renewed."},
		{Key: "limits", Label: "Your limits", Desc: "You're close to the number of accounts or the disk space you can use, or reached it."},
	}
	for i := range list {
		list[i].Checked = data.Get("DEFAULT", list[i].Key, "yes") != "no"
	}
	return list
}

func resellerContactEmail(reseller string) string {
	return config.Load(resellerSettingsPath(reseller)).Get("DEFAULT", "email", "")
}

type resellerNotifPage struct {
	webtemplates.Chrome
	Email   string
	Choices []resellerNotifChoice
	Flashes []auth.Flash
}

func (n *NotificationSettings) serveResellerSettings(w http.ResponseWriter, r *http.Request, reseller string) {
	data := config.Load(resellerSettingsPath(reseller))
	_ = webtemplates.Render(w, "notification_settings_reseller.html", resellerNotifPage{
		Chrome:  buildChrome(r, "Notification settings"),
		Email:   data.Get("DEFAULT", "email", ""),
		Choices: resellerNotifChoices(data),
		Flashes: auth.PopFlashes(w, r, n.Sessions),
	})
}

func (n *NotificationSettings) saveResellerSettings(w http.ResponseWriter, r *http.Request, reseller string) {
	msg, category := "Notification settings saved.", "success"
	email := strings.TrimSpace(r.FormValue("email"))
	if email != "" && !isValidEmail(email) {
		msg, category = "Enter a valid email address.", "error"
	} else {
		values := map[string]string{"email": email}
		for _, c := range resellerNotifChoices(config.Data{}) {
			values[c.Key] = map[bool]string{true: "yes", false: "no"}[r.FormValue(c.Key) != ""]
		}
		_ = os.MkdirAll(ResellerSettingsDir, 0755)
		if err := config.Save(resellerSettingsPath(reseller), config.Data{"DEFAULT": values}); err != nil {
			log.Printf("notification settings of %s: %v", reseller, err)
			msg, category = "The settings could not be saved.", "error"
		}
	}
	_ = auth.AddFlash(w, r, n.Sessions, msg, category)
	http.Redirect(w, r, "/settings/notifications", http.StatusSeeOther)
}
