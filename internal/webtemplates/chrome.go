package webtemplates

import "html/template"

// Chrome is the sidebar/header/footer data plus user and session, page structs embed it so templates see both
type Chrome struct {
	// SummaryTab shows the Daily summary tab, SummaryAttention its orange dot
	SummaryTab       bool
	SummaryAttention bool

	Title       string
	CurrentPath string
	CurrentUser string
	CSRFToken   string

	IsReseller  bool
	ResellerAPI bool // a reseller on a server with the API on gets the API page
	IsAdmin     bool
	IsUser      bool

	PanelVersion        string
	PublicIP            string
	ServerHostname      string
	ForceDomainValue    string
	LicenseType         string
	DevMode             bool
	EnabledModules      []string
	UnreadNotifications int
	RestartMessages     []string
	TourShow            bool
	CustomCSSEnabled    bool
	ClusterSwitcher     template.HTML
	ClusterCount        int

	// MenuStyle is "classic" (collapsible groups) or "modern" (one link per area, pages as tabs), from openpanel.config's menu_style
	MenuStyle   string
	NavItems    []NavItem // modern sidebar
	PageTabs    []NavLink // modern tab bar above the page content
	AreaLabel   string    // modern breadcrumb's first crumb, the active sidebar area
	AreaHref    string
	HelpURL     string        // page on openpanel.com/docs behind Documentation in the user menu
	BulkActions []BulkAction  // buttons for _bulk.html, set by pages that have bulk selection
	TabExtra    template.HTML // a page's own control at the right of the tab bar, e.g. the summary's day picker
}
