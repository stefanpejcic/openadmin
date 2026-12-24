package cluster

import (
	"strings"
	"testing"
)

func TestPlanApplyOnlyReloadsWhatNeedsIt(t *testing.T) {
	file := func(p, old, new string) Change { return Change{Key: filePrefix + p, Old: old, New: new} }
	for name, tc := range map[string]struct {
		c    Change
		want applyPlan
	}{
		"panel setting":       {Change{Key: "openpanel:USERS.session_duration"}, applyPlan{PanelReload: true}},
		"modules":             {Change{Key: "openpanel:DEFAULT.enabled_modules"}, applyPlan{PanelReload: true}},
		"smtp":                {Change{Key: "openpanel:SMTP.mail_server"}, applyPlan{PanelReload: true}},
		"new unknown key":     {Change{Key: "openpanel:USERS.added_later"}, applyPlan{PanelReload: true}},
		"both panels":         {Change{Key: "openpanel:SECURITY.validate_ip_address_cookie"}, applyPlan{PanelReload: true, AdminReload: true}},
		"autoupdate":          {Change{Key: "openpanel:PANEL.autoupdate"}, applyPlan{}},
		"log rotation":        {Change{Key: "openpanel:LOGS.logrotate_enable"}, applyPlan{}},
		"goaccess":            {Change{Key: "openpanel:STATS.goaccess_enable"}, applyPlan{}},
		"admin login limit":   {Change{Key: "admin:PANEL.login_blocklimit"}, applyPlan{AdminReload: true}},
		"resellers":           {Change{Key: "admin:RESELLERS.enabled"}, applyPlan{}},
		"cloudflare":          {Change{Key: "admin:CLOUDFLARE.cf_key"}, applyPlan{}},
		"features":            {file("/etc/openpanel/openpanel/features/basic.txt", "a", "b"), applyPlan{Features: true}},
		"forbidden usernames": {file("/etc/openpanel/openadmin/config/forbidden_usernames.txt", "a", "b"), applyPlan{}},
		"notifications":       {file("/etc/openpanel/openadmin/config/notifications.ini", "a", "b"), applyPlan{}},
		"zone template":       {file("/etc/openpanel/bind9/zone_template.txt", "a", "b"), applyPlan{}},
		"user agents":         {file("/etc/openpanel/openpanel/conf/blacklist_useragents.txt", "a", "b"), applyPlan{}},
		"css changed":         {file(customCodeDir+"custom.css", "a{}", "b{}"), applyPlan{}},
		"css added":           {file(customCodeDir+"custom.css", "", "b{}"), applyPlan{PanelReload: true}},
		"css emptied":         {file(customCodeDir+"custom.css", "b{}", "\n"), applyPlan{PanelReload: true}},
		"header":              {file(customCodeDir+"in_header.html", "aa", "bb"), applyPlan{PanelReload: true}},
		"welcome email":       {file(customCodeDir+"welcome.html", "", "bb"), applyPlan{}},
		"startup script":      {file(customCodeDir+"run_on_startup", "", "bb"), applyPlan{PanelRestart: true}},
		"imunify patterns":    {file(imunifyPatternsPath, "a", "b"), applyPlan{Imunify: true}},
		"imunify gui list":    {Change{Key: imunifyIgnoreKey}, applyPlan{}},
	} {
		if got := planApply([]Change{tc.c}); got != tc.want {
			t.Errorf("%s: got %+v, want %+v", name, got, tc.want)
		}
	}
}

func TestApplyPlanRun(t *testing.T) {
	oldRun, oldDrop := runDetached, DropFeaturesCache
	defer func() { runDetached, DropFeaturesCache = oldRun, oldDrop }()
	var script string
	runDetached = func(s string) { script = s }
	redis := true
	DropFeaturesCache = func() bool { return redis }

	if got := (applyPlan{}).run(); got != "" || script != "" {
		t.Fatalf("nothing to do ran %q, said %q", script, got)
	}
	if got := (applyPlan{Features: true}).run(); got != "" || script != "" {
		t.Fatalf("features with redis up ran %q, said %q", script, got)
	}
	redis = false
	if got := (applyPlan{Features: true}).run(); !strings.Contains(got, "OpenPanel reloads") || !strings.Contains(script, "kill -HUP 1") {
		t.Fatalf("features without redis ran %q, said %q", script, got)
	}
	if strings.Contains(script, "MainPID") {
		t.Fatal("OpenAdmin was reloaded for a feature set")
	}
	if got := (applyPlan{AdminReload: true}).run(); strings.Contains(script, "openpanel sh") || !strings.Contains(got, "OpenAdmin") {
		t.Fatalf("admin only ran %q, said %q", script, got)
	}
	(applyPlan{PanelReload: true, PanelRestart: true}).run()
	if !strings.HasPrefix(script, "unset INVOCATION_ID NOTIFY_SOCKET;") {
		t.Fatalf("podman would leave conmon in the unit, ran %q", script)
	}
	if strings.Contains(script, "openpanel sh") || !strings.Contains(script, "podman restart openpanel") {
		t.Fatalf("startup script needs a real restart, ran %q", script)
	}
}

func TestSnapshotChanges(t *testing.T) {
	got := snapshotChanges(map[string]string{"a": "1", "b": "1", "c": "1"}, map[string]string{"a": "1", "b": "2", "d": "1"})
	if len(got) != 3 {
		t.Fatalf("got %+v", got)
	}
}
