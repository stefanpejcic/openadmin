package handlers

import (
	"html/template"
	"net/http"
	"os"
	"strings"
	"sync/atomic"

	"github.com/gorilla/csrf"

	"openadmin/internal/auth"
	"openadmin/internal/webtemplates"
)

// chromeSite holds server values computed once at startup by InitChromeSiteInfo
var chromeSite struct {
	PublicIP         string
	ServerHostname   string
	ForceDomainValue string
	PanelVersion     string
	LicenseType      string
	DevMode          bool
	ModulesConfig    string
	CustomCSSEnabled bool
}

// menuStyle is openpanel.config's menu_style, read at startup and refreshed when the OpenPanel settings page saves it
var menuStyle atomic.Value

// readMenuStyle reads menu_style from openpanel.config, anything but "modern" (including a missing file or key) is classic
func readMenuStyle(configPath string) string {
	raw, err := os.ReadFile(configPath)
	if err != nil {
		return "classic"
	}
	for _, line := range strings.Split(string(raw), "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "menu_style=") {
			continue
		}
		if strings.Trim(strings.TrimPrefix(trimmed, "menu_style="), `"' `) == "modern" {
			return "modern"
		}
		return "classic"
	}
	return "classic"
}

// SetMenuStyleFromConfig re-reads menu_style, so a saved change applies without restarting the admin service
func SetMenuStyleFromConfig(configPath string) {
	menuStyle.Store(readMenuStyle(configPath))
}

func currentMenuStyle() string {
	if v, ok := menuStyle.Load().(string); ok && v != "" {
		return v
	}
	return "classic"
}

// checked once at startup, if it exists every page links it, a new file needs a restart
var ChromeCustomCSSPath = "/usr/local/admin/custom.css"

// ChromeTourSkipFilePath marks that the onboarding tour has been dismissed.
var ChromeTourSkipFilePath = "/etc/openpanel/openadmin/tour.skip"

// marks the post-login Quick Start page as dismissed
var ChromeQuickStartSkipFilePath = "/etc/openpanel/openadmin/config/quick_start.dismissed"

// quickStartDismissed reports whether the Quick Start page has been permanently dismissed.
func quickStartDismissed() bool {
	_, err := os.Stat(ChromeQuickStartSkipFilePath)
	return err == nil
}

// restart flag files checked for the restart pending banner
var (
	ChromeOpenpanelRestartFlagPath = "/root/openpanel_restart_needed"
	ChromeOpenadminRestartFlagPath = "/root/openadmin_restart_needed"
)

// ChromeClusterSwitcher returns the script tag for the server switcher, empty unless this server is a master
var ChromeClusterSwitcher = func() string { return "" }

// ChromeSummaryAttention says if the daily summary has issues, set by main since it needs the dashboard's database
var ChromeSummaryAttention func(r *http.Request) bool

// ChromeClusterCount is how many servers the dashboard shows, a standalone server is one
var ChromeClusterCount = func() int { return 1 }

// ChromeLicenseValid says whether the Enterprise key actually checked out, nil on Community
var ChromeLicenseValid func() bool

// licenseType is what the key looks like, except an Enterprise key that failed the check counts as Community
func licenseType() string {
	if chromeSite.LicenseType == "Enterprise" && ChromeLicenseValid != nil && !ChromeLicenseValid() {
		return "Community"
	}
	return chromeSite.LicenseType
}

// InitChromeSiteInfo stores the startup values, modulesConfigPath is read fresh on every request
func InitChromeSiteInfo(publicIP, serverHostname, forceDomainValue, panelVersion, licenseType string, devMode bool, modulesConfigPath string) {
	chromeSite.PublicIP = publicIP
	chromeSite.ServerHostname = serverHostname
	chromeSite.ForceDomainValue = forceDomainValue
	chromeSite.PanelVersion = panelVersion
	chromeSite.LicenseType = licenseType
	chromeSite.DevMode = devMode
	chromeSite.ModulesConfig = modulesConfigPath
	chromeSite.CustomCSSEnabled = isRegularFile(ChromeCustomCSSPath)
	SetMenuStyleFromConfig(modulesConfigPath)
}

// restartFlagCache only rereads the restart flag when the file changes, it's checked on every page
var restartFlagCache fileCache[bool]

func buildChrome(r *http.Request, title string) webtemplates.Chrome {
	user := auth.CurrentUser(r)
	role := ""
	username := ""
	if user != nil {
		role = user.Role
		username = user.Username
	}
	isReseller := role == "reseller"
	isAdmin := role == "admin"
	isUser := role == "user"

	unread := 0
	serviceDown := ""
	var restartMessages []string
	if isReseller {
		entries, _ := readNotificationsOf(notificationsLogFor(r))
		unread, _ = unreadNotificationSummary(entries)
	} else {
		// count every unread one, capping at the last 5 lines made the badge stop making sense, the sidebar still shows 20+ above 30
		entries, _ := readNotifications()
		unread, serviceDown = unreadNotificationSummary(entries)

		openpanelRestart, _ := restartFlagCache.get(ChromeOpenpanelRestartFlagPath, func(p string) bool {
			raw, err := os.ReadFile(p)
			return err == nil && strings.TrimSpace(string(raw)) != ""
		})
		openadminRestart := false
		if _, err := os.Stat(ChromeOpenadminRestartFlagPath); err == nil {
			openadminRestart = true
		}
		switch {
		case openpanelRestart && openadminRestart:
			restartMessages = []string{"Pending changes in both OpenPanel and OpenAdmin. Restart both services."}
		case openpanelRestart:
			restartMessages = []string{"Pending changes for OpenPanel UI. Restart the 'openpanel' container."}
		case openadminRestart:
			restartMessages = []string{"Pending changes for OpenAdmin. Restart the 'admin' service."}
		}
	}

	_, tourSkipErr := os.Stat(ChromeTourSkipFilePath)
	tourShow := user != nil && !isReseller && os.IsNotExist(tourSkipErr)

	version := chromeSite.PanelVersion
	if isReseller {
		version = ""
	}

	c := webtemplates.Chrome{
		Title:               title,
		CurrentPath:         r.URL.Path,
		CurrentUser:         username,
		CSRFToken:           csrf.Token(r),
		IsReseller:          isReseller,
		ResellerAPI:         isReseller && licenseType() == "Enterprise" && apiFeatureEnabled(),
		IsAdmin:             isAdmin,
		IsUser:              isUser,
		PanelVersion:        version,
		PublicIP:            chromeSite.PublicIP,
		ServerHostname:      chromeSite.ServerHostname,
		ForceDomainValue:    chromeSite.ForceDomainValue,
		LicenseType:         licenseType(),
		DevMode:             chromeSite.DevMode,
		EnabledModules:      modulesEnabledList(chromeSite.ModulesConfig),
		UnreadNotifications: unread,
		RestartMessages:     restartMessages,
		TourShow:            tourShow,
		CustomCSSEnabled:    chromeSite.CustomCSSEnabled,
		ClusterSwitcher:     template.HTML(ChromeClusterSwitcher()),
		ClusterCount:        ChromeClusterCount(),
		MenuStyle:           currentMenuStyle(),
	}
	if c.MenuStyle == "modern" {
		c.NavItems, c.PageTabs = webtemplates.BuildModernNav(&c)
		c.HelpURL = webtemplates.HelpURL(c.PageTabs, c.CurrentPath)
	}
	// these pages share a tab bar in both menu styles
	c.SummaryTab = summaryEnabled()
	if tabs := webtemplates.DashboardTabs(&c); tabs != nil {
		if c.SummaryTab && ChromeSummaryAttention != nil {
			c.SummaryAttention = ChromeSummaryAttention(r)
			tabs = webtemplates.DashboardTabs(&c)
		}
		c.PageTabs = tabs
		c.AreaLabel, c.AreaHref = tabs[0].Label, tabs[0].Href
		c.HelpURL = webtemplates.HelpURL(c.PageTabs, c.CurrentPath)
	}
	if c.MenuStyle == "modern" {
		for i, item := range c.NavItems {
			if item.Active && c.AreaLabel == "" {
				c.AreaLabel, c.AreaHref = item.Label, item.Href
			}
			switch {
			case item.MenuID == "services-menu" && serviceDown != "":
				c.NavItems[i].Alert, c.NavItems[i].AlertTitle = "error", serviceDown
			case item.MenuID == "settings-menu" && len(restartMessages) > 0:
				c.NavItems[i].Alert, c.NavItems[i].AlertTitle = "warning", restartMessages[0]
			}
		}
	}
	return c
}

// unreadNotificationSummary counts unread entries and returns the newest unread critical service alert for the banner
func unreadNotificationSummary(newestFirst []Notification) (unread int, serviceDown string) {
	for _, e := range newestFirst {
		if !e.Unread() {
			continue
		}
		unread++
		if serviceDown == "" && e.Category == "service" && e.Severity == "critical" {
			serviceDown = e.Title
		}
	}
	return unread, serviceDown
}

// mergeChrome copies buildChrome's fields into a map so map-based handlers can use the chrome_* templates too
func mergeChrome(data map[string]interface{}, r *http.Request, title string) map[string]interface{} {
	c := buildChrome(r, title)
	data["Title"] = c.Title
	data["CurrentPath"] = c.CurrentPath
	data["CurrentUser"] = c.CurrentUser
	data["CSRFToken"] = c.CSRFToken
	data["IsReseller"] = c.IsReseller
	data["IsAdmin"] = c.IsAdmin
	data["IsUser"] = c.IsUser
	data["PanelVersion"] = c.PanelVersion
	data["PublicIP"] = c.PublicIP
	data["ServerHostname"] = c.ServerHostname
	data["ForceDomainValue"] = c.ForceDomainValue
	data["LicenseType"] = c.LicenseType
	data["DevMode"] = c.DevMode
	data["EnabledModules"] = c.EnabledModules
	data["UnreadNotifications"] = c.UnreadNotifications
	data["RestartMessages"] = c.RestartMessages
	data["TourShow"] = c.TourShow
	data["CustomCSSEnabled"] = c.CustomCSSEnabled
	data["ClusterSwitcher"] = c.ClusterSwitcher
	data["ClusterCount"] = c.ClusterCount
	data["MenuStyle"] = c.MenuStyle
	data["NavItems"] = c.NavItems
	data["PageTabs"] = c.PageTabs
	data["AreaLabel"] = c.AreaLabel
	data["AreaHref"] = c.AreaHref
	data["HelpURL"] = c.HelpURL
	return data
}
