package webtemplates

import (
	"html/template"
	"strings"
)

// NavItem is one modern-menu sidebar link, opening its area's first tab
type NavItem struct {
	Label   string
	Icon    template.HTML
	MenuID  string
	Href    string
	Active  bool
	Section string // heading rendered above this item, set only on the first item of a section

	Alert      string    // "error" or "warning" shows a colored dot next to the label
	AlertTitle string    // tooltip for that dot
	Pages      []NavLink // the other pages of the section, the narrow sidebar opens them beside the icon
}

// NavLink is one tab in the modern menu's page tab bar
type NavLink struct {
	Href   string
	Label  string
	Active bool
	// Dot marks a tab that has something to look at
	Dot bool
	// Icon is a remixicon path, only the views of a page have one
	Icon string
}

// Tab is the view the link opens, "" for the first one
func (l NavLink) Tab() string {
	_, tab, _ := strings.Cut(l.Href, "?tab=")
	return tab
}

type pageView struct{ tab, label, icon string }

// pageViews are the views of a page as ?tab=, the first one opens without it
var pageViews = map[string][]pageView{
	"/backups/user":    {{"settings", "Settings", "M3.33946 17.0002C2.90721 16.2515 2.58277 15.4702 2.36133 14.6741C3.3338 14.1779 3.99972 13.1668 3.99972 12.0002C3.99972 10.8345 3.3348 9.824 2.36353 9.32741C2.81025 7.71651 3.65857 6.21627 4.86474 4.99001C5.7807 5.58416 6.98935 5.65534 7.99972 5.072C9.01009 4.48866 9.55277 3.40635 9.4962 2.31604C11.1613 1.8846 12.8847 1.90004 14.5031 2.31862C14.4475 3.40806 14.9901 4.48912 15.9997 5.072C17.0101 5.65532 18.2187 5.58416 19.1346 4.99007C19.7133 5.57986 20.2277 6.25151 20.66 7.00021C21.0922 7.7489 21.4167 8.53025 21.6381 9.32628C20.6656 9.82247 19.9997 10.8336 19.9997 12.0002C19.9997 13.166 20.6646 14.1764 21.6359 14.673C21.1892 16.2839 20.3409 17.7841 19.1347 19.0104C18.2187 18.4163 17.0101 18.3451 15.9997 18.9284C14.9893 19.5117 14.4467 20.5941 14.5032 21.6844C12.8382 22.1158 11.1148 22.1004 9.49633 21.6818C9.55191 20.5923 9.00929 19.5113 7.99972 18.9284C6.98938 18.3451 5.78079 18.4162 4.86484 19.0103C4.28617 18.4205 3.77172 17.7489 3.33946 17.0002ZM8.99972 17.1964C10.0911 17.8265 10.8749 18.8227 11.2503 19.9659C11.7486 20.0133 12.2502 20.014 12.7486 19.9675C13.1238 18.8237 13.9078 17.8268 14.9997 17.1964C16.0916 16.5659 17.347 16.3855 18.5252 16.6324C18.8146 16.224 19.0648 15.7892 19.2729 15.334C18.4706 14.4373 17.9997 13.2604 17.9997 12.0002C17.9997 10.74 18.4706 9.5632 19.2729 8.6665C19.1688 8.4405 19.0538 8.21822 18.9279 8.00021C18.802 7.78219 18.667 7.57148 18.5233 7.36842C17.3457 7.61476 16.0911 7.43414 14.9997 6.80405C13.9083 6.17395 13.1246 5.17768 12.7491 4.03455C12.2509 3.98714 11.7492 3.98646 11.2509 4.03292C10.8756 5.17671 10.0916 6.17364 8.99972 6.80405C7.9078 7.43447 6.65245 7.61494 5.47428 7.36803C5.18485 7.77641 4.93463 8.21117 4.72656 8.66637C5.52881 9.56311 5.99972 10.74 5.99972 12.0002C5.99972 13.2604 5.52883 14.4372 4.72656 15.3339C4.83067 15.5599 4.94564 15.7822 5.07152 16.0002C5.19739 16.2182 5.3324 16.4289 5.47612 16.632C6.65377 16.3857 7.90838 16.5663 8.99972 17.1964ZM11.9997 15.0002C10.3429 15.0002 8.99972 13.6571 8.99972 12.0002C8.99972 10.3434 10.3429 9.00021 11.9997 9.00021C13.6566 9.00021 14.9997 10.3434 14.9997 12.0002C14.9997 13.6571 13.6566 15.0002 11.9997 15.0002ZM11.9997 13.0002C12.552 13.0002 12.9997 12.5525 12.9997 12.0002C12.9997 11.4479 12.552 11.0002 11.9997 11.0002C11.4474 11.0002 10.9997 11.4479 10.9997 12.0002C10.9997 12.5525 11.4474 13.0002 11.9997 13.0002Z"}, {"configuration", "Configuration", "M3.33946 17.0002C2.90721 16.2515 2.58277 15.4702 2.36133 14.6741C3.3338 14.1779 3.99972 13.1668 3.99972 12.0002C3.99972 10.8345 3.3348 9.824 2.36353 9.32741C2.81025 7.71651 3.65857 6.21627 4.86474 4.99001C5.7807 5.58416 6.98935 5.65534 7.99972 5.072C9.01009 4.48866 9.55277 3.40635 9.4962 2.31604C11.1613 1.8846 12.8847 1.90004 14.5031 2.31862C14.4475 3.40806 14.9901 4.48912 15.9997 5.072C17.0101 5.65532 18.2187 5.58416 19.1346 4.99007C19.7133 5.57986 20.2277 6.25151 20.66 7.00021C21.0922 7.7489 21.4167 8.53025 21.6381 9.32628C20.6656 9.82247 19.9997 10.8336 19.9997 12.0002C19.9997 13.166 20.6646 14.1764 21.6359 14.673C21.1892 16.2839 20.3409 17.7841 19.1347 19.0104C18.2187 18.4163 17.0101 18.3451 15.9997 18.9284C14.9893 19.5117 14.4467 20.5941 14.5032 21.6844C12.8382 22.1158 11.1148 22.1004 9.49633 21.6818C9.55191 20.5923 9.00929 19.5113 7.99972 18.9284C6.98938 18.3451 5.78079 18.4162 4.86484 19.0103C4.28617 18.4205 3.77172 17.7489 3.33946 17.0002ZM8.99972 17.1964C10.0911 17.8265 10.8749 18.8227 11.2503 19.9659C11.7486 20.0133 12.2502 20.014 12.7486 19.9675C13.1238 18.8237 13.9078 17.8268 14.9997 17.1964C16.0916 16.5659 17.347 16.3855 18.5252 16.6324C18.8146 16.224 19.0648 15.7892 19.2729 15.334C18.4706 14.4373 17.9997 13.2604 17.9997 12.0002C17.9997 10.74 18.4706 9.5632 19.2729 8.6665C19.1688 8.4405 19.0538 8.21822 18.9279 8.00021C18.802 7.78219 18.667 7.57148 18.5233 7.36842C17.3457 7.61476 16.0911 7.43414 14.9997 6.80405C13.9083 6.17395 13.1246 5.17768 12.7491 4.03455C12.2509 3.98714 11.7492 3.98646 11.2509 4.03292C10.8756 5.17671 10.0916 6.17364 8.99972 6.80405C7.9078 7.43447 6.65245 7.61494 5.47428 7.36803C5.18485 7.77641 4.93463 8.21117 4.72656 8.66637C5.52881 9.56311 5.99972 10.74 5.99972 12.0002C5.99972 13.2604 5.52883 14.4372 4.72656 15.3339C4.83067 15.5599 4.94564 15.7822 5.07152 16.0002C5.19739 16.2182 5.3324 16.4289 5.47612 16.632C6.65377 16.3857 7.90838 16.5663 8.99972 17.1964ZM11.9997 15.0002C10.3429 15.0002 8.99972 13.6571 8.99972 12.0002C8.99972 10.3434 10.3429 9.00021 11.9997 9.00021C13.6566 9.00021 14.9997 10.3434 14.9997 12.0002C14.9997 13.6571 13.6566 15.0002 11.9997 15.0002ZM11.9997 13.0002C12.552 13.0002 12.9997 12.5525 12.9997 12.0002C12.9997 11.4479 12.552 11.0002 11.9997 11.0002C11.4474 11.0002 10.9997 11.4479 10.9997 12.0002C10.9997 12.5525 11.4474 13.0002 11.9997 13.0002Z"}, {"exclusions", "Exclude accounts", "M12 22C6.47715 22 2 17.5228 2 12C2 6.47715 6.47715 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22ZM12 20C16.4183 20 20 16.4183 20 12C20 7.58172 16.4183 4 12 4C7.58172 4 4 7.58172 4 12C4 16.4183 7.58172 20 12 20ZM8.52313 7.10891L16.8911 15.4769C16.6997 15.7454 16.4836 16.0017 16.2426 16.2426C16.0017 16.4836 15.7454 16.6997 15.4769 16.8911L7.10891 8.52313C7.30029 8.25459 7.51644 7.99828 7.75736 7.75736C7.99828 7.51644 8.25459 7.30029 8.52313 7.10891Z"}, {"runs", "Runs", "M3 12H5V21H3V12ZM19 8H21V21H19V8ZM11 2H13V21H11V2Z"}},
	"/backups/system":  {{"backups", "Backups", "M5 14H19V4H5V14ZM5 16V20H19V16H5ZM4 2H20C20.5523 2 21 2.44772 21 3V21C21 21.5523 20.5523 22 20 22H4C3.44772 22 3 21.5523 3 21V3C3 2.44772 3.44772 2 4 2ZM15 17H17V19H15V17Z"}, {"runs", "Runs", "M3 12H5V21H3V12ZM19 8H21V21H19V8ZM11 2H13V21H11V2Z"}, {"settings", "Settings", "M3.33946 17.0002C2.90721 16.2515 2.58277 15.4702 2.36133 14.6741C3.3338 14.1779 3.99972 13.1668 3.99972 12.0002C3.99972 10.8345 3.3348 9.824 2.36353 9.32741C2.81025 7.71651 3.65857 6.21627 4.86474 4.99001C5.7807 5.58416 6.98935 5.65534 7.99972 5.072C9.01009 4.48866 9.55277 3.40635 9.4962 2.31604C11.1613 1.8846 12.8847 1.90004 14.5031 2.31862C14.4475 3.40806 14.9901 4.48912 15.9997 5.072C17.0101 5.65532 18.2187 5.58416 19.1346 4.99007C19.7133 5.57986 20.2277 6.25151 20.66 7.00021C21.0922 7.7489 21.4167 8.53025 21.6381 9.32628C20.6656 9.82247 19.9997 10.8336 19.9997 12.0002C19.9997 13.166 20.6646 14.1764 21.6359 14.673C21.1892 16.2839 20.3409 17.7841 19.1347 19.0104C18.2187 18.4163 17.0101 18.3451 15.9997 18.9284C14.9893 19.5117 14.4467 20.5941 14.5032 21.6844C12.8382 22.1158 11.1148 22.1004 9.49633 21.6818C9.55191 20.5923 9.00929 19.5113 7.99972 18.9284C6.98938 18.3451 5.78079 18.4162 4.86484 19.0103C4.28617 18.4205 3.77172 17.7489 3.33946 17.0002ZM8.99972 17.1964C10.0911 17.8265 10.8749 18.8227 11.2503 19.9659C11.7486 20.0133 12.2502 20.014 12.7486 19.9675C13.1238 18.8237 13.9078 17.8268 14.9997 17.1964C16.0916 16.5659 17.347 16.3855 18.5252 16.6324C18.8146 16.224 19.0648 15.7892 19.2729 15.334C18.4706 14.4373 17.9997 13.2604 17.9997 12.0002C17.9997 10.74 18.4706 9.5632 19.2729 8.6665C19.1688 8.4405 19.0538 8.21822 18.9279 8.00021C18.802 7.78219 18.667 7.57148 18.5233 7.36842C17.3457 7.61476 16.0911 7.43414 14.9997 6.80405C13.9083 6.17395 13.1246 5.17768 12.7491 4.03455C12.2509 3.98714 11.7492 3.98646 11.2509 4.03292C10.8756 5.17671 10.0916 6.17364 8.99972 6.80405C7.9078 7.43447 6.65245 7.61494 5.47428 7.36803C5.18485 7.77641 4.93463 8.21117 4.72656 8.66637C5.52881 9.56311 5.99972 10.74 5.99972 12.0002C5.99972 13.2604 5.52883 14.4372 4.72656 15.3339C4.83067 15.5599 4.94564 15.7822 5.07152 16.0002C5.19739 16.2182 5.3324 16.4289 5.47612 16.632C6.65377 16.3857 7.90838 16.5663 8.99972 17.1964ZM11.9997 15.0002C10.3429 15.0002 8.99972 13.6571 8.99972 12.0002C8.99972 10.3434 10.3429 9.00021 11.9997 9.00021C13.6566 9.00021 14.9997 10.3434 14.9997 12.0002C14.9997 13.6571 13.6566 15.0002 11.9997 15.0002ZM11.9997 13.0002C12.552 13.0002 12.9997 12.5525 12.9997 12.0002C12.9997 11.4479 12.552 11.0002 11.9997 11.0002C11.4474 11.0002 10.9997 11.4479 10.9997 12.0002C10.9997 12.5525 11.4474 13.0002 11.9997 13.0002Z"}},
	"/services/podman": {{"info", "Info", "M12 22C6.47715 22 2 17.5228 2 12C2 6.47715 6.47715 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22ZM12 20C16.4183 20 20 16.4183 20 12C20 7.58172 16.4183 4 12 4C7.58172 4 4 7.58172 4 12C4 16.4183 7.58172 20 12 20ZM11 7H13V9H11V7ZM11 11H13V17H11V11Z"}, {"images", "Images", "M20.0833 15.1999L21.2854 15.9212C21.5221 16.0633 21.5989 16.3704 21.4569 16.6072C21.4146 16.6776 21.3557 16.7365 21.2854 16.7787L12.5144 22.0412C12.1977 22.2313 11.8021 22.2313 11.4854 22.0412L2.71451 16.7787C2.47772 16.6366 2.40093 16.3295 2.54301 16.0927C2.58523 16.0223 2.64413 15.9634 2.71451 15.9212L3.9166 15.1999L11.9999 20.0499L20.0833 15.1999ZM20.0833 10.4999L21.2854 11.2212C21.5221 11.3633 21.5989 11.6704 21.4569 11.9072C21.4146 11.9776 21.3557 12.0365 21.2854 12.0787L11.9999 17.6499L2.71451 12.0787C2.47772 11.9366 2.40093 11.6295 2.54301 11.3927C2.58523 11.3223 2.64413 11.2634 2.71451 11.2212L3.9166 10.4999L11.9999 15.3499L20.0833 10.4999ZM12.5144 1.30864L21.2854 6.5712C21.5221 6.71327 21.5989 7.0204 21.4569 7.25719C21.4146 7.32757 21.3557 7.38647 21.2854 7.42869L11.9999 12.9999L2.71451 7.42869C2.47772 7.28662 2.40093 6.97949 2.54301 6.7427C2.58523 6.67232 2.64413 6.61343 2.71451 6.5712L11.4854 1.30864C11.8021 1.11864 12.1977 1.11864 12.5144 1.30864ZM11.9999 3.33233L5.88723 6.99995L11.9999 10.6676L18.1126 6.99995L11.9999 3.33233Z"}, {"volumes", "Volumes", "M5 14H19V4H5V14ZM5 16V20H19V16H5ZM4 2H20C20.5523 2 21 2.44772 21 3V21C21 21.5523 20.5523 22 20 22H4C3.44772 22 3 21.5523 3 21V3C3 2.44772 3.44772 2 4 2ZM15 17H17V19H15V17Z"}, {"networks", "Networks", "M12 22C6.47715 22 2 17.5228 2 12C2 6.47715 6.47715 2 12 2C17.5228 2 22 6.47715 22 12C22 17.5228 17.5228 22 12 22ZM9.71002 19.6674C8.74743 17.6259 8.15732 15.3742 8.02731 13H4.06189C4.458 16.1765 6.71639 18.7747 9.71002 19.6674ZM10.0307 13C10.1811 15.4388 10.8778 17.7297 12 19.752C13.1222 17.7297 13.8189 15.4388 13.9693 13H10.0307ZM19.9381 13H15.9727C15.8427 15.3742 15.2526 17.6259 14.29 19.6674C17.2836 18.7747 19.542 16.1765 19.9381 13ZM4.06189 11H8.02731C8.15732 8.62577 8.74743 6.37407 9.71002 4.33256C6.71639 5.22533 4.458 7.8235 4.06189 11ZM10.0307 11H13.9693C13.8189 8.56122 13.1222 6.27025 12 4.24799C10.8778 6.27025 10.1811 8.56122 10.0307 11ZM14.29 4.33256C15.2526 6.37407 15.8427 8.62577 15.9727 11H19.9381C19.542 7.8235 17.2836 5.22533 14.29 4.33256Z"}, {"diskusage", "Disk usage", "M3 12H7V21H3V12ZM17 8H21V21H17V8ZM10 2H14V21H10V2Z"}},
}

// PageViews returns the views of page and the open one, the first when tab isn't one of them
func PageViews(page, tab string) ([]NavLink, string) {
	open := 0
	for i, v := range pageViews[page] {
		if v.tab == tab {
			open = i
		}
	}
	var links []NavLink
	for i, v := range pageViews[page] {
		href := page
		if i > 0 {
			href += "?tab=" + v.tab
		}
		links = append(links, NavLink{Href: href, Label: v.label, Active: i == open, Icon: v.icon})
	}
	if links == nil {
		return nil, ""
	}
	return links, pageViews[page][open].tab
}

// PagesInMenu lists the pages of a section under its item in the modern sidebar, false brings back the tabs in the top bar
const PagesInMenu = true

// Bold is the dark shell, the hero of the dashboard and the page transitions, false turns all of it off
const Bold = true

func pagesInMenu(style string) bool { return PagesInMenu && style == "modern" }

// openPages is what the sidebar lists under the open item, nil when the section has a single page
func openPages(style string, tabs []NavLink) []NavLink {
	if !pagesInMenu(style) || len(tabs) < 2 {
		return nil
	}
	if tabs[0].Href != "/dashboard" {
		return tabs
	}
	// notifications and the license have their own item in the sidebar
	var pages []NavLink
	active := false
	for _, t := range tabs {
		if t.Href != "/notifications" && t.Href != "/license" {
			pages, active = append(pages, t), active || t.Active
		}
	}
	if !active || len(pages) < 2 {
		return nil
	}
	return pages
}

// currentPage is the label of the open tab, title when none of them is open
func currentPage(tabs []NavLink, title string) string {
	for _, t := range tabs {
		if t.Active {
			return t.Label
		}
	}
	return title
}

func hasAnyPrefix(path string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(path, p) {
			return true
		}
	}
	return false
}

func hasModule(modules []string, name string) bool {
	for _, m := range modules {
		if strings.TrimSpace(m) == name {
			return true
		}
	}
	return false
}

// navArea is one modern-menu area: a sidebar link plus the tabs across its pages
type navArea struct {
	label   string
	icon    template.HTML
	menuID  string
	section string
	show    func(c *Chrome) bool
	match   func(c *Chrome, path string) bool
	tabs    func(c *Chrome, path string) []NavLink
}

type tabSpec struct {
	show   bool
	href   string
	label  string
	active bool
}

func buildTabs(specs ...tabSpec) []NavLink {
	var tabs []NavLink
	for _, s := range specs {
		if s.show {
			tabs = append(tabs, NavLink{Href: s.href, Label: s.label, Active: s.active})
		}
	}
	return tabs
}

func isEnterprise(c *Chrome) bool { return c.LicenseType == "Enterprise" }

func adminOnly(c *Chrome) bool { return !c.IsReseller }

// pages whose handler lets only the Super Admin in, hidden from the menu, tabs, search and tour for everyone else
var superAdminPaths = []string{"/security/disable-admin", "/server/root-password"}

func SuperAdminOnly(path string) bool {
	for _, p := range superAdminPaths {
		if path == p || strings.HasPrefix(path, p+"/") {
			return true
		}
	}
	return false
}

func isAccountsPath(c *Chrome, path string) bool {
	return (strings.HasPrefix(path, "/user") && !strings.HasPrefix(path, "/user/import")) ||
		hasAnyPrefix(path, "/resellers", "/administrators", "/account", "/reports/usage", "/containers/", "/php/") ||
		(c.IsReseller && hasAnyPrefix(path, "/security/2fa", "/security/passkeys"))
}

func isServerPath(path string) bool {
	return hasAnyPrefix(path, "/server/", "/terminal", "/tasks") && !strings.HasPrefix(path, "/server/cluster")
}

// modernAreas is the modern sidebar in display order, with the same role/license/module gating as the classic menu
var modernAreas = []navArea{
	{label: "Accounts", icon: accountsIcon, menuID: "accounts-menu",
		show:  func(c *Chrome) bool { return true },
		match: isAccountsPath,
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{true, "/users", "Users", (strings.HasPrefix(path, "/user") && !strings.HasPrefix(path, "/user/import")) || hasAnyPrefix(path, "/containers/", "/php/")},
				tabSpec{isEnterprise(c) && !c.IsReseller, "/resellers", "Resellers", strings.HasPrefix(path, "/resellers")},
				tabSpec{!c.IsReseller, "/administrators", "Administrators", strings.HasPrefix(path, "/administrators")},
				tabSpec{c.IsReseller, "/reports/usage", "Usage report", strings.HasPrefix(path, "/reports/usage")},
				tabSpec{c.IsReseller, "/account", "Reseller account", strings.HasPrefix(path, "/account")},
				tabSpec{c.IsReseller, "/security/2fa", "Two-factor authentication", strings.HasPrefix(path, "/security/2fa")},
				tabSpec{c.IsReseller, "/security/passkeys", "Passkeys", strings.HasPrefix(path, "/security/passkeys")},
			)
		}},
	{label: "Hosting plans", icon: plansIcon, menuID: "plans-menu",
		show:  func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return hasAnyPrefix(path, "/plans", "/plan/", "/features") },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{true, "/plans", "User packages", hasAnyPrefix(path, "/plans", "/plan/") && !strings.HasPrefix(path, "/plans/resellers")},
				tabSpec{isEnterprise(c) && !c.IsReseller, "/plans/resellers", "Reseller packages", strings.HasPrefix(path, "/plans/resellers")},
				tabSpec{true, "/features", "Feature manager", strings.HasPrefix(path, "/features")},
			)
		}},
	{label: "Domains", icon: domainsIcon, menuID: "domains-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return hasAnyPrefix(path, "/domains", "/dns/") },
		tabs: func(c *Chrome, path string) []NavLink {
			dns := hasModule(c.EnabledModules, "dns")
			isDNS := strings.HasPrefix(path, "/domains/dns") && !strings.HasPrefix(path, "/domains/dns-cluster")
			isCluster := hasAnyPrefix(path, "/domains/dns-cluster", "/dns/cluster")
			isZone := hasAnyPrefix(path, "/domains/zone-templates", "/dns/zone-templates")
			isFile := strings.HasPrefix(path, "/domains/file-templates")
			isVhost := strings.HasPrefix(path, "/domains/vhost-templates")
			isRateLimit := strings.HasPrefix(path, "/domains/ratelimit")
			isLog := strings.HasPrefix(path, "/domains/log")
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{true, "/domains", "Domains", !isDNS && !isCluster && !isZone && !isFile && !isVhost && !isRateLimit && !isLog},
				tabSpec{dns, "/domains/dns", "DNS zone editor", isDNS},
				tabSpec{admin && dns && isEnterprise(c), "/domains/dns-cluster", "DNS Cluster", isCluster},
				tabSpec{true, "/domains/ratelimit", "Rate limiting", isRateLimit},
				tabSpec{admin, "/domains/log", "Access logs", isLog},
				tabSpec{admin && dns, "/domains/zone-templates", "Zone templates", isZone},
				tabSpec{admin, "/domains/file-templates", "Domain templates", isFile},
				tabSpec{admin, "/domains/vhost-templates", "VirtualHost Templates", isVhost},
			)
		}},
	{label: "Websites", icon: websitesIcon, menuID: "websites-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/websites") },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(tabSpec{true, "/websites", "Websites", true})
		}},
	{label: "Databases", icon: databaseIcon, menuID: "databases-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/databases") },
		tabs: func(c *Chrome, path string) []NavLink {
			isPG := strings.HasPrefix(path, "/databases/postgresql")
			isMongo := strings.HasPrefix(path, "/databases/mongodb")
			return buildTabs(
				tabSpec{true, "/databases", "MySQL", !isPG && !isMongo},
				tabSpec{true, "/databases/postgresql", "PostgreSQL", isPG},
				tabSpec{true, "/databases/mongodb", "MongoDB", isMongo},
			)
		}},
	{label: "Emails", icon: emailsIcon, menuID: "emails-menu",
		show:  isEnterprise,
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/emails") },
		tabs: func(c *Chrome, path string) []NavLink {
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{true, "/emails/accounts", "Accounts", strings.HasPrefix(path, "/emails/accounts")},
				tabSpec{true, "/emails/queue", "Queue", strings.HasPrefix(path, "/emails/queue")},
				tabSpec{admin, "/emails/reports", "Summary reports", hasAnyPrefix(path, "/emails/reports", "/emails/data")},
				tabSpec{admin, "/emails/domain-limits", "Domain limits", strings.HasPrefix(path, "/emails/domain-limits")},
				tabSpec{true, "/emails/deliverability", "Email deliverability", strings.HasPrefix(path, "/emails/deliverability")},
				tabSpec{true, "/emails/track", "Track delivery", strings.HasPrefix(path, "/emails/track")},
				tabSpec{admin, "/emails/rspamd", "Rspamd", strings.HasPrefix(path, "/emails/rspamd")},
				tabSpec{admin, "/emails/settings", "Settings", strings.HasPrefix(path, "/emails/settings")},
			)
		}},
	{label: "Backups", icon: backupsIcon, menuID: "backups-menu", show: func(c *Chrome) bool { return !c.IsReseller || isEnterprise(c) },
		match: func(c *Chrome, path string) bool {
			return hasAnyPrefix(path, "/backups", "/user/import", "/import/")
		},
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{!c.IsReseller, "/backups/user", "User backups (old)", strings.HasPrefix(path, "/backups/user")},
				tabSpec{true, "/backups/accounts", "Account backups", strings.HasPrefix(path, "/backups/accounts")},
				tabSpec{true, "/backups/settings", "Backup settings", strings.HasPrefix(path, "/backups/settings")},
				tabSpec{!c.IsReseller, "/backups/system", "System backups", strings.HasPrefix(path, "/backups/system")},
				tabSpec{isEnterprise(c), "/user/import", "Import Account", hasAnyPrefix(path, "/user/import", "/import/")},
			)
		}},

	{label: "Services", icon: servicesIcon, menuID: "services-menu", section: "Server", show: func(c *Chrome) bool { return !c.IsReseller || isEnterprise(c) },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/services") },
		tabs: func(c *Chrome, path string) []NavLink {
			isLimits := strings.HasPrefix(path, "/services/limits")
			isLogs := strings.HasPrefix(path, "/services/logs")
			isPodman := strings.HasPrefix(path, "/services/podman")
			isFTP := strings.HasPrefix(path, "/services/ftp")
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{admin, "/services", "Service status", !isLimits && !isLogs && !isPodman && !isFTP},
				tabSpec{admin, "/services/limits", "Service limits", isLimits},
				tabSpec{admin, "/services/logs", "Log files", isLogs},
				tabSpec{admin, "/services/podman", "Podman", isPodman},
				tabSpec{isEnterprise(c), "/services/ftp", "FTP", isFTP},
			)
		}},
	{label: "Security", icon: securityIcon, menuID: "security-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool {
			return strings.HasPrefix(path, "/security/") && !isAccountsPath(c, path)
		},
		tabs: func(c *Chrome, path string) []NavLink {
			admin, reseller := !c.IsReseller, c.IsReseller
			waf := strings.HasPrefix(path, "/security/waf")
			return buildTabs(
				tabSpec{admin, "/security/center", "Security center", strings.HasPrefix(path, "/security/center")},
				tabSpec{admin, "/security/firewall", "Firewall", strings.HasPrefix(path, "/security/firewall")},
				tabSpec{admin, "/security/smtp-restrictions", "SMTP restrictions", strings.HasPrefix(path, "/security/smtp-restrictions")},
				tabSpec{admin, "/security/waf", "Web firewall (Coraza)", waf},
				// resellers don't get the WAF overview, their WAF pages start at their domains
				tabSpec{reseller, "/security/waf/domains", "Web firewall (Coraza)", waf},
				tabSpec{admin || (reseller && hasModule(c.EnabledModules, "bot_control")), "/security/bot-control", "AI & Bot Control", strings.HasPrefix(path, "/security/bot-control")},
				tabSpec{admin, "/security/crowdsec", "CrowdSec", strings.HasPrefix(path, "/security/crowdsec")},
				tabSpec{true, "/security/imunify", "ImunifyAV", strings.HasPrefix(path, "/security/imunify")},
				tabSpec{admin, "/security/basic_auth", "Basic auth", strings.HasPrefix(path, "/security/basic_auth")},
				tabSpec{admin, "/security/2fa", "Two-factor authentication", strings.HasPrefix(path, "/security/2fa")},
				tabSpec{admin, "/security/passkeys", "Passkeys", strings.HasPrefix(path, "/security/passkeys")},
				tabSpec{admin, "/security/blacklist-useragents", "Blocked user agents", strings.HasPrefix(path, "/security/blacklist-useragents")},
				tabSpec{c.IsAdmin, "/security/disable-admin", "Disable OpenAdmin", strings.HasPrefix(path, "/security/disable-admin")},
			)
		}},
	{label: "Server", icon: serverIcon, menuID: "server-menu", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return isServerPath(path) },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(
				tabSpec{true, "/server/resource-usage", "Resource usage", strings.HasPrefix(path, "/server/resource-usage")},
				tabSpec{!c.IsReseller, "/server/processes", "Process manager", strings.HasPrefix(path, "/server/processes")},
				tabSpec{!c.IsReseller, "/server/swap", "Swap", strings.HasPrefix(path, "/server/swap")},
				tabSpec{!c.IsReseller, "/terminal", "Terminal", strings.HasPrefix(path, "/terminal")},
				tabSpec{!c.IsReseller, "/server/ssh", "SSH Access", strings.HasPrefix(path, "/server/ssh")},
				tabSpec{c.IsAdmin, "/server/root-password", "Root password", strings.HasPrefix(path, "/server/root-password")},
				tabSpec{!c.IsReseller, "/server/crons", "Scheduled actions", strings.HasPrefix(path, "/server/crons")},
				tabSpec{!c.IsReseller, "/tasks", "Tasks", strings.HasPrefix(path, "/tasks")},
				tabSpec{!c.IsReseller, "/server/timezone", "Server time", strings.HasPrefix(path, "/server/timezone")},
				tabSpec{!c.IsReseller, "/server/reboot", "Server reboot", strings.HasPrefix(path, "/server/reboot")},
				tabSpec{!c.IsReseller, "/server/migrate", "Migrate", strings.HasPrefix(path, "/server/migrate")},
			)
		}},

	{label: "Settings", icon: settingsIcon, menuID: "settings-menu", section: "Settings", show: func(c *Chrome) bool { return true },
		match: func(c *Chrome, path string) bool { return strings.HasPrefix(path, "/settings/") },
		tabs: func(c *Chrome, path string) []NavLink {
			admin := !c.IsReseller
			return buildTabs(
				tabSpec{admin, "/settings/general", "General", strings.HasPrefix(path, "/settings/general")},
				tabSpec{admin, "/settings/open-panel", "OpenPanel", strings.HasPrefix(path, "/settings/open-panel")},
				tabSpec{admin, "/settings/defaults", "User defaults", strings.HasPrefix(path, "/settings/defaults")},
				tabSpec{admin, "/settings/modules", "Modules", strings.HasPrefix(path, "/settings/modules")},
				tabSpec{admin && isEnterprise(c), "/settings/api", "API Access", strings.HasPrefix(path, "/settings/api")},
				tabSpec{admin, "/settings/php", "PHP", strings.HasPrefix(path, "/settings/php")},
				tabSpec{admin, "/settings/notifications", "Notifications", strings.HasPrefix(path, "/settings/notifications")},
				tabSpec{admin, "/settings/updates", "Updates", strings.HasPrefix(path, "/settings/updates")},
				tabSpec{true, "/settings/locales", "Locales", strings.HasPrefix(path, "/settings/locales")},
				// after Locales, so the Settings menu still opens a page that is always there
				tabSpec{c.ResellerAPI, "/settings/api", "API Access", strings.HasPrefix(path, "/settings/api")},
				tabSpec{c.IsReseller, "/settings/notifications", "Notifications", strings.HasPrefix(path, "/settings/notifications")},
				tabSpec{admin, "/settings/custom-code", "Custom code", strings.HasPrefix(path, "/settings/custom-code")},
			)
		}},
	{label: "License & Support", icon: licenseIcon, menuID: "license-menu", show: adminOnly,
		match: func(c *Chrome, path string) bool { return hasAnyPrefix(path, "/license", "/support/") },
		tabs: func(c *Chrome, path string) []NavLink {
			return buildTabs(tabSpec{true, "/license", "License & Support", true})
		}},
}

// BuildModernNav returns the modern sidebar items and the tab bar for the current page, tabs are nil when the page's area has fewer than two unless that one tab has docs
func BuildModernNav(c *Chrome) ([]NavItem, []NavLink) {
	path := c.CurrentPath
	var items []NavItem
	var tabs []NavLink
	pendingSection := ""
	for _, a := range modernAreas {
		if a.section != "" {
			pendingSection = a.section
		}
		if !a.show(c) {
			continue
		}
		areaTabs := a.tabs(c, path)
		if len(areaTabs) == 0 {
			continue
		}
		active := a.match(c, path)
		items = append(items, NavItem{Label: a.label, Icon: a.icon, MenuID: a.menuID, Href: areaTabs[0].Href, Active: active, Section: pendingSection, Pages: areaTabs})
		pendingSection = ""
		if active && tabs == nil && (len(areaTabs) > 1 || helpDocs[areaTabs[0].Href] != "") {
			tabs = areaTabs
		}
	}
	return items, tabs
}

// ResellerPages is every page a reseller has in the menu, the search box offers only these
func ResellerPages(c *Chrome) map[string]bool {
	pages := map[string]bool{}
	for _, a := range modernAreas {
		if !a.show(c) {
			continue
		}
		for _, tab := range a.tabs(c, "") {
			pages[strings.TrimSuffix(tab.Href, "/")] = true
		}
	}
	return pages
}

// helpDocs maps a tab's href to its docs page (website/docs/<doc>.md), so every page under that tab gets the tab bar's Documentation button
var helpDocs = map[string]string{
	"/users":                         "admin/accounts/users",
	"/reports/usage":                 "admin/accounts/usage-report",
	"/resellers":                     "admin/accounts/resellers",
	"/administrators":                "admin/accounts/administrators",
	"/plans":                         "admin/plans/hosting_plans",
	"/plans/resellers":               "admin/plans/reseller_packages",
	"/features":                      "admin/plans/feature-manager",
	"/domains":                       "admin/domains",
	"/domains/dns":                   "admin/domains/dns",
	"/domains/dns-cluster":           "admin/domains/dns-cluster",
	"/domains/zone-templates":        "admin/domains/dns_templates",
	"/domains/file-templates":        "admin/domains/file_templates",
	"/domains/vhost-templates":       "admin/domains/vhost_templates",
	"/domains/ratelimit":             "admin/domains/ratelimit",
	"/domains/log":                   "admin/domains/access-logs",
	"/websites":                      "admin/websites/websites",
	"/databases":                     "admin/databases/mysql",
	"/databases/postgresql":          "admin/databases/postgresql",
	"/databases/mongodb":             "admin/databases/mongodb",
	"/emails/accounts":               "admin/emails",
	"/emails/queue":                  "admin/emails/queue",
	"/emails/reports":                "admin/emails/summary",
	"/emails/domain-limits":          "admin/emails/domain-limits",
	"/emails/deliverability":         "admin/emails/deliverability",
	"/emails/track":                  "admin/emails/track_delivery",
	"/emails/rspamd":                 "admin/emails/rspamd",
	"/emails/settings":               "admin/emails/settings",
	"/backups/user":                  "admin/backups/user",
	"/backups/accounts":              "admin/backups/accounts",
	"/backups/settings":              "admin/backups/settings",
	"/backups/system":                "admin/backups/system",
	"/user/import":                   "admin/backups/import",
	"/services":                      "admin/services/status",
	"/services/limits":               "admin/services/limits",
	"/services/logs":                 "admin/services/logs",
	"/services/podman":               "admin/services/podman",
	"/services/ftp":                  "admin/services/ftp",
	"/security/center":               "admin/security/center",
	"/security/firewall":             "admin/security/firewall",
	"/security/waf":                  "admin/security/waf",
	"/security/waf/domains":          "admin/security/waf",
	"/security/bot-control":          "admin/security/waf",
	"/security/imunify":              "admin/security/imunify",
	"/security/crowdsec":             "admin/security/crowdsec",
	"/security/smtp-restrictions":    "admin/security/smtp-restrictions",
	"/security/basic_auth":           "admin/security/basic_auth",
	"/security/2fa":                  "admin/security/2fa",
	"/security/passkeys":             "admin/security/passkeys",
	"/security/blacklist-useragents": "admin/security/blacklist-useragents",
	"/security/disable-admin":        "admin/security/disable-admin",
	"/server/resource-usage":         "admin/advanced/resource-usage",
	"/server/crons":                  "admin/advanced/crons",
	"/tasks":                         "admin/advanced/tasks",
	"/account":                       "admin/accounts/resellers",
	"/terminal":                      "admin/advanced/terminal",
	"/server/processes":              "admin/advanced/processes",
	"/server/timezone":               "admin/advanced/timezone",
	"/server/root-password":          "admin/advanced/root-password",
	"/server/ssh":                    "admin/advanced/ssh",
	"/server/reboot":                 "admin/advanced/reboot",
	"/server/swap":                   "admin/advanced/swap",
	"/server/migrate":                "admin/advanced/migrate",
	"/server/cluster":                "admin/multi-server",
	"/settings/general":              "admin/settings/general",
	"/settings/open-panel":           "admin/settings/openpanel",
	"/settings/new-look":             "admin/settings/openpanel",
	"/settings/defaults":             "admin/settings/defaults",
	"/settings/modules":              "admin/settings/modules",
	"/settings/api":                  "admin/settings/api",
	"/settings/php":                  "admin/settings/php",
	"/settings/notifications":        "admin/settings/notifications",
	"/settings/updates":              "admin/settings/updates",
	"/settings/locales":              "admin/settings/locales",
	"/settings/custom-code":          "admin/settings/custom_code",
	"/license":                       "admin/license",
	"/dashboard":                     "admin/dashboard",
	"/notifications":                 "admin/notifications",
	"/dashboard/summary":             "admin/daily-summary",
}

// helpSection is the heading in doc that a page belongs to, "" for the top of the doc
func helpSection(doc, path string) string {
	switch doc {
	case "admin/accounts/resellers":
		if strings.HasPrefix(path, "/account") {
			return "#reseller-account"
		}
	case "admin/accounts/users":
		if strings.HasPrefix(path, "/users/") && strings.Trim(path, "/") != "users" {
			return "#single-user"
		}
	case "admin/security/waf":
		// per-domain and per-user rule pages live under the Domains tab
		switch {
		case strings.HasPrefix(path, "/security/waf/logs"):
			return "#logs"
		case strings.HasPrefix(path, "/security/waf/domains"), strings.HasPrefix(path, "/security/waf/rules/"):
			return "#domains"
		case strings.HasPrefix(path, "/security/waf/rules"):
			return "#rules"
		}
	}
	return ""
}

// HelpURL links the active tab to its page on openpanel.com/docs, "" when there's none
func HelpURL(tabs []NavLink, path string) string {
	for _, t := range tabs {
		if doc := helpDocs[t.Href]; t.Active && doc != "" {
			return "https://openpanel.com/docs/" + doc + "/" + helpSection(doc, path)
		}
	}
	return ""
}

// DashboardTabs puts the dashboard, notifications, daily summary, multi-server and license pages under one tab bar, nil on other pages
func DashboardTabs(c *Chrome) []NavLink {
	path := c.CurrentPath
	if path != "/" && !hasAnyPrefix(path, "/dashboard", "/notifications", "/server/cluster", "/license", "/support/") {
		return nil
	}
	tabs := buildTabs(
		tabSpec{true, "/dashboard", "Dashboard", path == "/" || path == "/dashboard"},
		tabSpec{true, "/notifications", "Notifications", strings.HasPrefix(path, "/notifications")},
		tabSpec{c.SummaryTab, "/dashboard/summary", "Daily summary", strings.HasPrefix(path, "/dashboard/summary")},
		tabSpec{!c.IsReseller && isEnterprise(c), "/server/cluster", "Multi-server", strings.HasPrefix(path, "/server/cluster")},
		tabSpec{!c.IsReseller && isEnterprise(c), "/license", "License", hasAnyPrefix(path, "/license", "/support/")},
		tabSpec{!c.IsReseller && !isEnterprise(c), "/license", "Upgrade", hasAnyPrefix(path, "/license", "/support/")},
	)
	for i := range tabs {
		if tabs[i].Href == "/dashboard/summary" {
			tabs[i].Dot = c.SummaryAttention
		}
	}
	return tabs
}
