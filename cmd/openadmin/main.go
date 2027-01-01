package main

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime/debug"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/csrf"

	"openadmin/internal/admindb"
	"openadmin/internal/apidocs"
	"openadmin/internal/auth"
	"openadmin/internal/bootstrap"
	"openadmin/internal/cluster"
	"openadmin/internal/config"
	"openadmin/internal/handlers"
	"openadmin/internal/iplookup"
	"openadmin/internal/license"
	"openadmin/internal/mysqldb"
	"openadmin/internal/server"
	"openadmin/internal/webtemplates"
	"openadmin/static"
)

// defaultMemoryLimit makes the GC give memory back after a heavy page instead of keeping it, GOMEMLIMIT in the service overrides it
const defaultMemoryLimit = 64 << 20

// version is set by the release build with -ldflags "-X main.version=..."
var version = "dev"

func main() {
	// opencli update runs this on a downloaded binary before swapping it in
	if len(os.Args) > 1 && (os.Args[1] == "--version" || os.Args[1] == "-v") {
		fmt.Println(version)
		return
	}
	// podman keeps conmon in the calling unit's cgroup when it sees these, so restarting admin killed every container it had (re)created
	os.Unsetenv("INVOCATION_ID")
	server.TakeHandoverEnv()
	// prints a join code so a server can be added to a cluster from ssh too
	if len(os.Args) > 1 && os.Args[1] == "cluster-join-code" {
		code, err := cluster.GenerateJoinCode(adminPortAtStartup())
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Println(code)
		return
	}

	// opencli docker-update on a slave gets images from the master with info and pull, exit 3 means this is no slave and it uses the registry
	if len(os.Args) > 2 && os.Args[1] == "cluster-image" {
		os.Exit(clusterImage(os.Args[2:]))
	}

	// opencli on a master uses this to list slaves, find where an account lives and run commands there
	if len(os.Args) > 2 && os.Args[1] == "cluster-exec" {
		cluster.CLILicensed = license.CachedValid
		os.Exit(clusterExec(os.Args[2:]))
	}

	// install script runs this to add the new server to the master named in the invite
	if len(os.Args) > 2 && os.Args[1] == "cluster-enroll" {
		name := ""
		if len(os.Args) > 3 {
			name = os.Args[3]
		}
		port := adminPortAtStartup()
		self := ""
		if ip := detectPublicIP(); ip != "Unknown" {
			self = "https://" + net.JoinHostPort(ip, port)
		}
		res, err := cluster.Enroll(os.Args[2], port, self, name)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Printf("Added to %s as %s.\n", res.Master, res.Name)
		if res.SyncErr != "" {
			fmt.Fprintln(os.Stderr, "Settings sync failed: "+res.SyncErr)
		} else if res.Synced != "" {
			fmt.Println("Settings synced: " + res.Synced)
		}
		return
	}

	// cron runs this every morning, the daily summary page only reads the file it saves
	if len(os.Args) > 1 && os.Args[1] == "daily-summary" {
		os.Exit(dailySummaryCLI(os.Args[2:]))
	}

	// started by OpenAdmin itself every 10 minutes, counts the new requests in the access logs
	if len(os.Args) > 1 && os.Args[1] == "domain-traffic" {
		db, err := mysqldb.Open()
		if err != nil {
			fmt.Fprintln(os.Stderr, "MySQL is not available:", err)
			os.Exit(1)
		}
		if err := handlers.CollectDomainTraffic(db); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}

	// opencli api list, prints the endpoints and exits before anything starts
	if len(os.Args) > 1 && os.Args[1] == "api-endpoints" {
		base := "https://localhost:2087"
		if len(os.Args) > 2 {
			base = os.Args[2]
		}
		text, err := apidocs.Text(base)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		fmt.Print(text)
		return
	}

	if os.Getenv("GOMEMLIMIT") == "" {
		debug.SetMemoryLimit(defaultMemoryLimit)
	}
	handlers.EnsureErrorLogDirs()

	devMode := bootstrap.IsDevMode()

	appLog, err := bootstrap.SetupLogging(devMode)
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to set up logging: %v\n", err)
		os.Exit(1)
	}

	bootstrap.RemoveRestartFlag(appLog)
	bootstrap.ExitIfDisabled(appLog)
	bootstrap.RunStartupHousekeeping(appLog)
	webtemplates.LoadEmailOverrides(appLog)
	go handlers.DomainTrafficLoop()
	go handlers.LimitsSuggestionsLoop()
	go handlers.NewLookLoop()

	hostname := bootstrap.ReadHostnameBlock(appLog)
	host := hostname.Domain
	if host == "" {
		host = hostname.IP
	}

	disabled := server.Disable2087PortPresent()
	var certPaths bootstrap.CertPaths

	switch {
	case disabled:
		appLog.Println("Skipping SSL setup on port 2087 as /root/disable_2087_port exists.")
	case host != "":
		var found bool
		certPaths, found = bootstrap.CheckSSLExists(host)
		switch {
		case found:
			appLog.Printf("HTTPS - %s certificate is configured.", certPaths.CertType)
		case hostname.Domain != "":
			appLog.Println("HTTP - Domain is set but no certificate exists, point domain A record to issue LetsEncrypt SSL or add custom cert: https://openpanel.com/docs/articles/server/how-to-set-custom-ssl-openpanel-webmail/")
		default:
			appLog.Println("HTTP - IP is set but no certificate exists.")
		}
	default:
		appLog.Println("HTTP - Using IP address for panel access, use 'opencli domain <DOMAIN_NAME>' to set a domain or  'opencli domain ip' to set IP.")
	}

	if hostname.Port != bootstrap.DefaultPort {
		appLog.Printf("Custom port will be used for OpenAdmin service: %d", hostname.Port)
	}

	useTLS := server.UseTLS(certPaths.CertFile, certPaths.KeyFile, disabled)

	secretKey, err := auth.LoadSecretKey()
	if err != nil {
		appLog.Printf("%v", err)
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}

	adminDB, err := admindb.Open()
	if err != nil {
		appLog.Printf("failed to open admin database: %v", err)
		fmt.Fprintf(os.Stderr, "failed to open admin database: %v\n", err)
		os.Exit(1)
	}

	// dovecot master pass is fatal at startup too, same as LoadSecretKey above
	dovecotMasterPass, err := handlers.LoadDovecotMasterPass()
	if err != nil {
		appLog.Printf("%v", err)
		fmt.Fprintf(os.Stderr, "%v\n", err)
		os.Exit(1)
	}
	// Runs once at startup, best-effort (failures are logged, never fatal).
	handlers.EnsureMasterUser(dovecotMasterPass)
	handlers.StartGavran()
	handlers.StartBrandApps()
	handlers.StartPhpMyAdmin()

	// mysql connects lazily per query, so a down/unconfigured db at boot isn't fatal here
	mysqlDB, err := mysqldb.Open()
	if err != nil {
		appLog.Printf("MySQL not available yet (%v) -- dashboard panel data will show its error fallback until it is.", err)
	}

	publicIP := detectPublicIP()
	licenseKey := config.Openpanel().Get("LICENSE", "key", "")
	licType := license.Type(licenseKey)

	// nil checker means Community install, RequireEnterprise treats nil as not-licensed so it fails closed by default
	var licenseChecker *license.Checker
	if licType == "Enterprise" {
		licenseChecker = license.NewChecker(licenseKey, publicIP)
		licenseChecker.StartBackgroundRecheck()
		if !licenseChecker.Valid() {
			appLog.Println("Enterprise license key is set but could not be validated.")
		}
	}

	handler, err := newHandler(appDeps{
		AdminDB:           adminDB,
		MySQL:             mysqlDB,
		SecretKey:         secretKey,
		DovecotMasterPass: dovecotMasterPass,
		UseTLS:            useTLS,
		ForceDomainValue:  hostname.Domain,
		LoginBlockLimit:   atoiDefault(config.Admin().Get("PANEL", "login_blocklimit", "20"), 20),
		LoginRatePerMin:   atoiDefault(config.Admin().Get("PANEL", "login_ratelimit", "5"), 5),
		ValidateSessionIP: config.Openpanel().Get("SECURITY", "validate_ip_address_cookie", "yes") == "yes",
		BasicAuthEnabled:  config.Admin().Get("SECURITY", "basic_auth", "no") == "yes",
		BasicAuthUsername: config.Admin().Get("SECURITY", "basic_auth_username", ""),
		BasicAuthPassword: config.Admin().Get("SECURITY", "basic_auth_password", ""),
		PublicIP:          publicIP,
		ServerHostname:    osHostname(),
		PanelVersion:      openpanelVersion(),
		LicenseType:       licType,
		LicenseChecker:    licenseChecker,
		DevMode:           devMode,
		AdminPortValue:    adminPortAtStartup(),
		SearchJSONPath:    handlers.ResolveSearchJSONFilePath(),
		Logger:            appLog,
	})
	if err != nil {
		appLog.Printf("failed to build request handler: %v", err)
		fmt.Fprintf(os.Stderr, "failed to build request handler: %v\n", err)
		os.Exit(1)
	}

	handlers.WarmSystemInfo()
	// a minute in, so the security check doesn't compete with startup
	handlers.WarmSecurityCenter(time.Minute)

	accessLog, err := server.NewAccessLogger()
	if err != nil {
		fmt.Fprintf(os.Stderr, "failed to open access log: %v\n", err)
		os.Exit(1)
	}
	handler = server.AccessLogMiddleware(accessLog, handler)
	// disable_2087_port setups serve admin through caddy on 443 on purpose
	if !disabled {
		handler = server.RequireAdminPort(hostname.Port, handler)
	}

	if err := server.Run(server.Options{
		Port:     hostname.Port,
		CertFile: certPaths.CertFile,
		KeyFile:  certPaths.KeyFile,
		CertSource: func() (string, string, bool) {
			p, ok := bootstrap.CheckSSLExists(host)
			return p.CertFile, p.KeyFile, ok
		},
		Handler: handler,
		Logger:  appLog,
		Busy: func() string {
			if handlers.ClusterManager != nil && handlers.ClusterManager.MoveRunning() {
				return "an account is being moved between servers"
			}
			return ""
		},
		OnHandover: func() {
			if handlers.ClusterManager != nil {
				handlers.ClusterManager.Retire()
			}
		},
	}); err != nil {
		appLog.Printf("server error: %v", err)
		fmt.Fprintf(os.Stderr, "server error: %v\n", err)
		os.Exit(1)
	}
}

// appDeps bundles what newHandler needs, split out of main() so tests can build it with mocks instead of real system paths
type appDeps struct {
	AdminDB *admindb.DB
	MySQL   *sql.DB

	SecretKey         string
	DovecotMasterPass string
	UseTLS            bool

	ForceDomainValue string
	PublicIP         string
	ServerHostname   string
	PanelVersion     string
	LicenseType      string
	LicenseChecker   *license.Checker
	DevMode          bool
	AdminPortValue   string
	SearchJSONPath   string
	Logger           *log.Logger

	LoginBlockLimit   int
	LoginRatePerMin   int
	ValidateSessionIP bool

	BasicAuthEnabled  bool
	BasicAuthUsername string
	BasicAuthPassword string

	BackupsCLI handlers.BackupsCLI // opencli when nil
}

func newHandler(d appDeps) (http.Handler, error) {
	handlers.InitChromeSiteInfo(d.PublicIP, d.ServerHostname, d.ForceDomainValue, d.PanelVersion, d.LicenseType, d.DevMode, handlers.ModulesConfigFilePath)
	// the topbar, login page and enterprise menus follow the check, not just the key's prefix
	if d.LicenseChecker != nil {
		handlers.ChromeLicenseValid = d.LicenseChecker.Valid
	}

	sessions := auth.NewManager(d.SecretKey, d.UseTLS)
	if err := auth.LoadLoggedOut(); err != nil && d.Logger != nil {
		d.Logger.Printf("the list of logged out sessions could not be read: %v", err)
	}
	if d.AdminDB != nil {
		if err := auth.LoadOldLogins(d.AdminDB); err != nil && d.Logger != nil {
			d.Logger.Printf("logins from before the update have to log in again: %v", err)
		}
	}
	loginRateLimiter := auth.NewPerIPLimiter(d.LoginRatePerMin, 5)

	login := handlers.NewLogin(d.AdminDB, sessions, loginRateLimiter, d.LoginBlockLimit)
	login.PublicIP = d.PublicIP
	login.ServerHostname = d.ServerHostname
	login.ForceDomainValue = d.ForceDomainValue
	login.LicenseType = d.LicenseType

	autologin := &handlers.Autologin{MySQL: d.MySQL, Sessions: sessions, PublicIP: d.PublicIP, AdminPort: d.AdminPortValue}

	dash := &handlers.Dashboard{MySQL: d.MySQL, Sessions: sessions, AdminDB: d.AdminDB}
	admins := &handlers.Administrators{DB: d.AdminDB, Sessions: sessions, LicenseChecker: d.LicenseChecker}
	plans := &handlers.Plans{MySQL: d.MySQL, Sessions: sessions, LicenseChecker: d.LicenseChecker}
	twofa := &handlers.TwoFA{DB: d.AdminDB, Sessions: sessions}
	passkeys := &handlers.Passkeys{DB: d.AdminDB, Sessions: sessions}
	notifications := &handlers.Notifications{Sessions: sessions, MySQL: d.MySQL}
	notificationSettings := &handlers.NotificationSettings{Sessions: sessions, MySQL: d.MySQL}
	serverUtils := &handlers.ServerUtils{Sessions: sessions}
	cronjobs := &handlers.Cronjobs{Sessions: sessions}
	securityToggles := &handlers.SecurityToggles{Sessions: sessions}
	users := &handlers.Users{MySQL: d.MySQL, Sessions: sessions, AdminDB: d.AdminDB}
	domains := &handlers.Domains{MySQL: d.MySQL, Sessions: sessions}
	rateLimit := &handlers.DomainsRateLimit{MySQL: d.MySQL, Sessions: sessions}
	websites := &handlers.Websites{MySQL: d.MySQL, Sessions: sessions}
	databases := &handlers.Databases{MySQL: d.MySQL, Sessions: sessions}
	handlers.WarmWebsitesCaches()
	handlers.WarmPHPWatch()
	handlers.WatchHeroDates(d.MySQL)
	dnsZoneEditor := &handlers.DNSZoneEditor{MySQL: d.MySQL, Sessions: sessions}
	caddyFileEditor := &handlers.CaddyFileEditor{MySQL: d.MySQL, Sessions: sessions}
	vhostFileEditor := &handlers.VHostFileEditor{MySQL: d.MySQL, Sessions: sessions}
	configFileEditor := &handlers.ConfigFileEditor{MySQL: d.MySQL, Sessions: sessions}
	sslPage := &handlers.SSLPage{Sessions: sessions}
	accessLogs := &handlers.AccessLogs{MySQL: d.MySQL, Sessions: sessions}
	goAccessStats := &handlers.GoAccessStats{Sessions: sessions}
	services := &handlers.Services{MySQL: d.MySQL, Sessions: sessions}
	ftp := &handlers.FTP{MySQL: d.MySQL, Sessions: sessions}
	limits := &handlers.Limits{Sessions: sessions, MySQL: d.MySQL}
	logs := &handlers.Logs{Sessions: sessions}
	reboot := &handlers.Reboot{Sessions: sessions}
	swap := &handlers.Swap{Sessions: sessions}
	caddySettings := &handlers.Caddy{Sessions: sessions}
	phpSettings := &handlers.PHP{Sessions: sessions, MySQL: d.MySQL}
	migrate := &handlers.Migrate{Sessions: sessions}
	customCode := &handlers.CustomCode{Sessions: sessions, LicenseChecker: d.LicenseChecker}
	general := &handlers.General{Sessions: sessions, DevMode: d.DevMode}
	locales := &handlers.Locales{Sessions: sessions, PublicIP: d.PublicIP}
	modules := &handlers.Modules{Sessions: sessions, MySQL: d.MySQL}
	updates := &handlers.Updates{Sessions: sessions, PanelVersion: d.PanelVersion}
	features := &handlers.Features{MySQL: d.MySQL, Sessions: sessions}
	resellers := &handlers.Resellers{DB: d.AdminDB, MySQL: d.MySQL, Sessions: sessions}
	resellerPlans := &handlers.ResellerPlans{Resellers: resellers}
	openpanelSettings := &handlers.OpenpanelSettings{Sessions: sessions, LicenseChecker: d.LicenseChecker, MySQL: d.MySQL}
	defaultsSettings := &handlers.Defaults{MySQL: d.MySQL, Sessions: sessions}
	generalStatic := &handlers.GeneralStatic{Static: static.Files}
	licensePage := &handlers.LicensePage{Sessions: sessions, MySQL: d.MySQL}
	dnsTemplates := &handlers.DNSTemplates{Sessions: sessions}
	firewall := &handlers.Firewall{Sessions: sessions}
	domainTemplates := &handlers.DomainTemplates{Sessions: sessions}
	mailer := &handlers.Mailer{PublicIP: d.PublicIP, Logger: d.Logger, MySQL: d.MySQL}
	processManager := &handlers.ProcessManager{Sessions: sessions}
	tasks := &handlers.Tasks{Sessions: sessions}
	imunify := &handlers.Imunify{Sessions: sessions, MySQL: d.MySQL}
	imunifyScan := &handlers.ImunifyScan{MySQL: d.MySQL, Sessions: sessions}
	waf := &handlers.WAF{Sessions: sessions, MySQL: d.MySQL}
	botControl := &handlers.BotControl{Sessions: sessions, MySQL: d.MySQL}
	crowdsec := &handlers.CrowdSec{Sessions: sessions}
	smtpRestrictions := &handlers.SMTPRestrictions{Sessions: sessions, MySQL: d.MySQL}
	securityCenter := &handlers.SecurityCenter{Sessions: sessions, DB: d.AdminDB, MySQL: d.MySQL}
	sshHandlers := &handlers.SSH{Sessions: sessions}
	podmanHandlers := &handlers.Podman{Sessions: sessions, MySQL: d.MySQL}
	backupsHandlers := &handlers.Backups{Sessions: sessions, MySQL: d.MySQL}
	backupsV2 := &handlers.BackupsV2{Sessions: sessions, MySQL: d.MySQL, CLI: d.BackupsCLI}
	search := &handlers.Search{MySQL: d.MySQL, Sessions: sessions, JSONFilePath: d.SearchJSONPath}
	dnsCluster := &handlers.DNSCluster{Sessions: sessions, PublicIP: d.PublicIP}
	emails := &handlers.Emails{Sessions: sessions, PublicIP: d.PublicIP, MasterPass: d.DovecotMasterPass, MySQL: d.MySQL}
	terminal := &handlers.Terminal{Sessions: sessions, MySQL: d.MySQL}
	importer := &handlers.Importer{Sessions: sessions, MySQL: d.MySQL}

	apiAuth := &handlers.APIAuth{DB: d.AdminDB, MySQL: d.MySQL, SecretKey: d.SecretKey}
	apiWelcome := &handlers.APIWelcome{DB: d.AdminDB, SecretKey: d.SecretKey, Limiter: loginRateLimiter}
	apiLogin := &handlers.APILogin{DB: d.AdminDB, Sessions: sessions, Limiter: loginRateLimiter}
	apiSettings := &handlers.APISettings{Sessions: sessions, SecretKey: d.SecretKey}
	apiUsers := &handlers.APIUsers{MySQL: d.MySQL, PublicIP: d.PublicIP}
	apiDomains := &handlers.APIDomains{MySQL: d.MySQL}
	apiPlans := &handlers.APIPlans{MySQL: d.MySQL, LicenseChecker: d.LicenseChecker}
	apiContainers := &handlers.APIContainers{MySQL: d.MySQL}
	apiDNS := &handlers.APIDNS{PublicIP: d.PublicIP, MySQL: d.MySQL}
	apiServices := &handlers.APIServices{}
	apiSystem := &handlers.APISystem{MySQL: d.MySQL}
	apiNotifications := &handlers.APINotifications{MySQL: d.MySQL}
	apiDomainFiles := &handlers.APIDomainFiles{MySQL: d.MySQL}
	apiDomainStats := &handlers.APIDomainStats{}
	apiEmails := &handlers.APIEmails{PublicIP: d.PublicIP, MySQL: d.MySQL}
	apiSecurity := &handlers.APISecurity{}
	apiSecurity2FA := &handlers.APISecurity2FA{Auth: apiAuth}
	apiServerCrons := &handlers.APIServerCrons{}
	apiServerSSH := &handlers.APIServerSSH{}
	apiServerOps := &handlers.APIServerOps{}
	apiServerProcesses := &handlers.APIServerProcesses{}
	apiServerMigrate := &handlers.APIServerMigrate{}
	apiServerSwap := &handlers.APIServerSwap{}
	apiServicesPodman := &handlers.APIServicesPodman{MySQL: d.MySQL}
	apiBackups := &handlers.APIBackups{}
	apiUserExport := &handlers.APIUserExport{Users: users}
	apiSettingsAdministrators := &handlers.APISettingsAdministrators{DB: d.AdminDB, LicenseChecker: d.LicenseChecker}
	apiSettingsResellers := &handlers.APISettingsResellers{DB: d.AdminDB, Auth: apiAuth}
	apiSettingsGeneral := &handlers.APISettingsGeneral{DevMode: d.DevMode}
	apiSettingsDefaults := &handlers.APISettingsDefaults{MySQL: d.MySQL}
	apiSettingsFeatures := &handlers.APISettingsFeatures{MySQL: d.MySQL, Auth: apiAuth}
	apiSettingsLocales := &handlers.APISettingsLocales{}
	apiSettingsModules := &handlers.APISettingsModules{}
	apiSettingsCustomCode := &handlers.APISettingsCustomCode{}
	apiSettingsPHP := &handlers.APISettingsPHP{}
	apiSettingsCaddy := &handlers.APISettingsCaddy{}
	apiSettingsUpdates := &handlers.APISettingsUpdates{}
	apiSettingsNotifications := &handlers.APISettingsNotifications{}
	apiLicense := &handlers.APILicense{}
	apiSupport := &handlers.APISupport{}
	apiImport := &handlers.APIImport{MySQL: d.MySQL}

	authOpts := auth.Options{
		ValidateSessionIP: d.ValidateSessionIP,
	}

	mux := http.NewServeMux()

	mux.Handle("GET /static/", http.StripPrefix("/static/", handlers.StaticHandler(static.Files)))

	mux.HandleFunc("GET /login", login.ServeLoginPage)
	mux.HandleFunc("GET /login/", login.ServeLoginPage)
	mux.HandleFunc("POST /login", login.HandleLoginSubmit)
	mux.HandleFunc("POST /login/", login.HandleLoginSubmit)
	mux.HandleFunc("GET /login/2fa", login.ServeTwoFAPage)
	mux.HandleFunc("POST /login/2fa", login.HandleTwoFASubmit)
	mux.HandleFunc("POST /login/passkey/begin", login.HandlePasskeyBegin)
	mux.HandleFunc("POST /login/passkey/complete", login.HandlePasskeyComplete)
	mux.HandleFunc("GET /logout", auth.RequireLogin(sessions, authOpts, login.HandleLogout))
	mux.HandleFunc("POST /api/tour/complete", auth.RequireLogin(sessions, authOpts, login.HandleTourComplete))
	mux.HandleFunc("GET /api/", handlers.RequireAPIFeatureEnabled(apiWelcome.ServeWelcome))
	mux.HandleFunc("POST /api/", handlers.RequireAPIFeatureEnabled(apiWelcome.ServeWelcome))
	mux.HandleFunc("GET /api/whoami", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiWelcome.ServeWhoami)))
	mux.HandleFunc("POST /api/login", handlers.RequireAPIFeatureEnabled(apiLogin.HandleAPILogin))

	mux.HandleFunc("GET /api/users", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeUsers)))
	mux.HandleFunc("POST /api/users", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeUsers)))
	mux.HandleFunc("GET /api/users/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeUsers)))
	mux.HandleFunc("POST /api/users/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeUsers)))
	mux.HandleFunc("PUT /api/users/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeUsers)))
	mux.HandleFunc("PATCH /api/users/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeUsers)))
	mux.HandleFunc("DELETE /api/users/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeUsers)))
	mux.HandleFunc("POST /api/users/{username}/autologin", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServeAutologin)))
	mux.HandleFunc("POST /api/users/{username}/permissions/reset", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUsers.ServePermissionsReset)))
	mux.HandleFunc("GET /api/users/{username}/export/status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUserExport.ServeStatus)))
	mux.HandleFunc("POST /api/users/{username}/export/create", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUserExport.ServeCreate)))
	mux.HandleFunc("GET /api/users/{username}/export/download/{filename...}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUserExport.ServeDownload)))
	mux.HandleFunc("POST /api/users/{username}/export/delete", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiUserExport.ServeDelete)))

	mux.HandleFunc("GET /api/domains", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiDomains.ServeDomains)))
	mux.HandleFunc("POST /api/domains/new", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiDomains.HandleAddDomain)))
	// these routes overlap at URLs like /api/domains/docroot/dns so ServeMux can't register them separately, dispatch manually like the HTML /domains/{seg2}/{seg3} routes above
	mux.HandleFunc("GET /api/domains/{seg2}/{seg3}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(func(w http.ResponseWriter, r *http.Request) {
		seg2, seg3 := r.PathValue("seg2"), r.PathValue("seg3")
		// resellers only get docroot, dns and the row actions, each checks domain ownership
		if (seg3 == "caddy" || seg3 == "ssl" || seg3 == "log") && handlers.DenyReseller(w, r) {
			return
		}
		switch {
		case seg2 == "docroot":
			r.SetPathValue("domain", seg3)
			apiDomains.ServeDomainDocroot(w, r)
		case seg3 == "dns":
			r.SetPathValue("domain_name", seg2)
			apiDNS.ServeDomainDNSZone(w, r)
		case seg3 == "caddy":
			r.SetPathValue("domain_name", seg2)
			apiDomainFiles.ServeDomainCaddyConfig(w, r)
		case seg3 == "ssl":
			r.SetPathValue("domain_name", seg2)
			apiDomainStats.ServeDomainSSL(w, r)
		case seg3 == "log":
			r.SetPathValue("domain_name", seg2)
			apiDomainStats.ServeDomainAccessLog(w, r)
		case seg3 == "php":
			r.SetPathValue("value", seg2)
			handlers.APIUI(phpSettings.ServePHPVersion)(w, r)
		default:
			http.NotFound(w, r)
		}
	})))
	mux.HandleFunc("POST /api/domains/{seg2}/{seg3}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(func(w http.ResponseWriter, r *http.Request) {
		seg2, seg3 := r.PathValue("seg2"), r.PathValue("seg3")
		// resellers only get docroot, dns and the row actions, each checks domain ownership
		if (seg3 == "caddy" || seg3 == "ssl" || seg3 == "log") && handlers.DenyReseller(w, r) {
			return
		}
		switch {
		case seg2 == "docroot":
			r.SetPathValue("domain", seg3)
			apiDomains.ServeDomainDocroot(w, r)
		case seg3 == "dns":
			r.SetPathValue("domain_name", seg2)
			apiDNS.ServeDomainDNSZone(w, r)
		case seg3 == "caddy":
			r.SetPathValue("domain_name", seg2)
			apiDomainFiles.ServeDomainCaddyConfig(w, r)
		case seg3 == "ssl":
			r.SetPathValue("domain_name", seg2)
			apiDomainStats.ServeDomainSSL(w, r)
		case seg3 == "php":
			r.SetPathValue("value", seg2)
			handlers.APIUI(phpSettings.ServePHPVersion)(w, r)
		default:
			r.SetPathValue("action", seg2)
			r.SetPathValue("domain", seg3)
			apiDomains.HandleDomainAction(w, r)
		}
	})))
	mux.HandleFunc("GET /api/domains/{domain_name}/vhost/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiDomainFiles.ServeDomainVHostConfig)))
	mux.HandleFunc("POST /api/domains/{domain_name}/vhost/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiDomainFiles.ServeDomainVHostConfig)))
	mux.HandleFunc("GET /api/domains/{domain_name}/stats/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiDomainStats.ServeDomainStats)))
	mux.HandleFunc("GET /api/domains/file-templates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDomainFiles.ServeDomainFileTemplates)))
	mux.HandleFunc("POST /api/domains/file-templates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDomainFiles.ServeDomainFileTemplates)))
	mux.HandleFunc("GET /api/domains/vhost-templates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDomainFiles.ServeVhostTemplates)))
	mux.HandleFunc("POST /api/domains/vhost-templates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDomainFiles.ServeVhostTemplates)))

	mux.HandleFunc("GET /api/plans/resellers", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(handlers.ServeAPIResellerPlans)))
	mux.HandleFunc("POST /api/plans/resellers", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(handlers.ServeAPIResellerPlans)))
	mux.HandleFunc("GET /api/plans", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiPlans.ServeList)))
	mux.HandleFunc("POST /api/plans", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiPlans.ServeList)))
	mux.HandleFunc("GET /api/plans/{plan_id}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiPlans.ServeDetail)))
	mux.HandleFunc("PUT /api/plans/{plan_id}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiPlans.ServeDetail)))
	mux.HandleFunc("PATCH /api/plans/{plan_id}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiPlans.ServeDetail)))
	mux.HandleFunc("DELETE /api/plans/{plan_id}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiPlans.ServeDetail)))

	mux.HandleFunc("GET /api/users/{username}/containers", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiContainers.ServeUserContainers)))
	mux.HandleFunc("POST /api/users/{username}/containers/{action}/{container_name}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiContainers.ServeManageContainer)))

	mux.HandleFunc("GET /api/dns/cluster", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDNS.ServeDNSCluster)))
	mux.HandleFunc("POST /api/dns/cluster", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDNS.ServeDNSCluster)))
	mux.HandleFunc("GET /api/dns/cluster/{ip}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDNS.ServeDNSClusterNodeInfo)))
	mux.HandleFunc("GET /api/dns/zone-templates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDNS.ServeDNSZoneTemplates)))
	mux.HandleFunc("POST /api/dns/zone-templates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiDNS.ServeDNSZoneTemplates)))

	mux.HandleFunc("GET /api/emails/settings", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiEmails.ServeSettings)))
	mux.HandleFunc("POST /api/emails/settings", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiEmails.ServeSettings)))
	mux.HandleFunc("GET /api/emails/accounts", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiEmails.ServeAccounts)))
	mux.HandleFunc("POST /api/emails/accounts", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiEmails.ServeAccounts)))
	mux.HandleFunc("DELETE /api/emails/accounts", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiEmails.ServeAccounts)))
	mux.HandleFunc("GET /api/emails/queue", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiEmails.ServeQueue)))
	mux.HandleFunc("POST /api/emails/queue", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiEmails.ServeQueue)))
	mux.HandleFunc("GET /api/emails/domain-limits", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiEmails.ServeDomainLimits)))
	mux.HandleFunc("POST /api/emails/domain-limits", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiEmails.ServeDomainLimits)))

	mux.HandleFunc("GET /api/security/basic-auth", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeBasicAuth)))
	mux.HandleFunc("POST /api/security/basic-auth", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeBasicAuth)))
	mux.HandleFunc("GET /api/security/blacklist-useragents", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeBlacklistUseragents)))
	mux.HandleFunc("POST /api/security/blacklist-useragents", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeBlacklistUseragents)))
	mux.HandleFunc("POST /api/security/disable-admin", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.HandleDisableAdmin)))
	mux.HandleFunc("GET /api/security/firewall", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeFirewall)))
	mux.HandleFunc("POST /api/security/firewall", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeFirewall)))
	mux.HandleFunc("GET /api/security/bot-control", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(botControl.ServeAPI)))
	mux.HandleFunc("POST /api/security/bot-control", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(botControl.ServeAPI)))
	mux.HandleFunc("GET /api/security/waf", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeWAFStatus)))
	mux.HandleFunc("POST /api/security/waf", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeWAFStatus)))
	mux.HandleFunc("GET /api/security/waf/rules", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeWAFRules)))
	mux.HandleFunc("POST /api/security/waf/rules", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSecurity.ServeWAFRules)))
	mux.HandleFunc("GET /api/security/2fa", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSecurity2FA.ServeStatus)))
	mux.HandleFunc("POST /api/security/2fa/enable", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSecurity2FA.HandleEnable)))
	mux.HandleFunc("POST /api/security/2fa/disable", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSecurity2FA.HandleDisable)))
	mux.HandleFunc("GET /api/security/passkeys", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSecurity2FA.ServePasskeys)))
	mux.HandleFunc("POST /api/security/passkeys", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSecurity2FA.ServePasskeys)))
	mux.HandleFunc("DELETE /api/security/passkeys", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSecurity2FA.ServePasskeys)))

	mux.HandleFunc("GET /api/services", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServices.ServeServicesFile)))
	mux.HandleFunc("PUT /api/services", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServices.ServeServicesFile)))
	mux.HandleFunc("GET /api/services/status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServices.ServeServicesStatus)))
	mux.HandleFunc("POST /api/service/{action}/{service_name}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServices.HandleManageService)))

	mux.HandleFunc("GET /api/docker/info", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSystem.ServeDockerInfo)))
	mux.HandleFunc("GET /api/ips", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSystem.ServeIPs)))
	mux.HandleFunc("GET /api/system", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSystem.ServeSystemInfo)))
	mux.HandleFunc("GET /api/usage/cpu", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSystem.ServeCPUUsage)))
	mux.HandleFunc("GET /api/usage/memory", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSystem.ServeMemoryUsage)))
	mux.HandleFunc("GET /api/usage/server", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSystem.ServeDiskUsage)))

	mux.HandleFunc("GET /api/notifications", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiNotifications.ServeNotifications)))
	mux.HandleFunc("POST /api/notifications/{line_number}/read", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiNotifications.HandleMarkRead)))
	mux.HandleFunc("DELETE /api/notifications/{line_number}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiNotifications.HandleDelete)))
	mux.HandleFunc("GET /api/notifications/pause", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiNotifications.ServePauseStatus)))
	mux.HandleFunc("POST /api/notifications/pause", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiNotifications.HandlePause)))
	mux.HandleFunc("POST /api/notifications/resume", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiNotifications.HandleResume)))
	// resellers get only their own users, the handler filters
	mux.HandleFunc("GET /api/usage/disk", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiNotifications.ServeDiskUsage)))

	mux.HandleFunc("GET /api/server/crons", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerCrons.ServeCrons)))
	mux.HandleFunc("POST /api/server/crons", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerCrons.ServeCrons)))
	mux.HandleFunc("GET /api/server/ssh", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerSSH.ServeSSH)))
	mux.HandleFunc("POST /api/server/ssh", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerSSH.ServeSSH)))
	mux.HandleFunc("GET /api/server/ssh/config", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerSSH.ServeSSHConfig)))
	mux.HandleFunc("POST /api/server/ssh/config", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerSSH.ServeSSHConfig)))
	mux.HandleFunc("GET /api/server/timezone", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerOps.ServeTimezone)))
	mux.HandleFunc("POST /api/server/timezone", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerOps.ServeTimezone)))
	mux.HandleFunc("POST /api/server/memory/drop-cache", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(serverUtils.HandleDropMemoryCache)))
	mux.HandleFunc("POST /api/server/memory/drop-swap", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(serverUtils.HandleDropSwapCache)))
	mux.HandleFunc("GET /api/server/processes", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerProcesses.ServeProcesses)))
	mux.HandleFunc("POST /api/server/processes/{pid}/{action}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerProcesses.ServeProcessAction)))
	mux.HandleFunc("POST /api/server/root-password", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPISuperAdmin(apiServerOps.ServeRootPassword)))
	mux.HandleFunc("POST /api/server/reboot", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPISuperAdmin(apiServerOps.ServeReboot)))
	mux.HandleFunc("GET /api/server/reboot/status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(reboot.ServeRebootStatus)))
	mux.HandleFunc("GET /api/server/migrate", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerMigrate.ServeMigrate)))
	mux.HandleFunc("POST /api/server/migrate", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerMigrate.ServeMigrate)))

	mux.HandleFunc("GET /api/server/swap", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerSwap.ServeSwap)))
	mux.HandleFunc("POST /api/server/swap/action/{action}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerSwap.ServeSwapAction)))
	mux.HandleFunc("GET /api/server/swap/action-status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServerSwap.ServeSwapActionStatus)))

	mux.HandleFunc("GET /api/services/podman", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeInfo)))
	mux.HandleFunc("GET /api/services/podman/images", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeImages)))
	mux.HandleFunc("GET /api/services/podman/volumes", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeVolumes)))
	mux.HandleFunc("GET /api/services/podman/networks", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeNetworks)))
	mux.HandleFunc("GET /api/services/podman/disk-usage", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeDiskUsage)))
	mux.HandleFunc("POST /api/services/podman/images/{action}/{id...}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeImageAction)))
	mux.HandleFunc("GET /api/services/podman/images/action-status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeImageActionStatus)))
	mux.HandleFunc("GET /api/services/podman/images/check-update", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeImageCheckUpdate)))
	mux.HandleFunc("POST /api/services/podman/images/bulk/{action}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeImagesBulkAction)))
	mux.HandleFunc("GET /api/services/podman/images/bulk-status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeImagesBulkStatus)))
	mux.HandleFunc("GET /api/services/podman/images/vulnerabilities", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiServicesPodman.ServeImageVulnerabilities)))

	mux.HandleFunc("GET /api/backups/system", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeSystemBackups)))
	mux.HandleFunc("POST /api/backups/system/settings", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeSystemBackupsSettings)))
	mux.HandleFunc("POST /api/backups/system/run", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeSystemBackupsRun)))
	mux.HandleFunc("POST /api/backups/system/restore/{filename...}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeSystemBackupsRestore)))
	mux.HandleFunc("POST /api/backups/system/delete/{filename...}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeSystemBackupsDelete)))
	mux.HandleFunc("GET /api/backups/system/action-status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeSystemBackupsActionStatus)))
	mux.HandleFunc("GET /api/backups/user", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeUserBackups)))
	mux.HandleFunc("POST /api/backups/user/settings", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeUserBackupsSettings)))
	mux.HandleFunc("GET /api/backups/user/configuration", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeUserBackupsConfiguration)))
	mux.HandleFunc("POST /api/backups/user/configuration", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeUserBackupsConfiguration)))
	mux.HandleFunc("POST /api/backups/user/run", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeUserBackupsRun)))
	mux.HandleFunc("GET /api/backups/user/action-status", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiBackups.ServeUserBackupsActionStatus)))

	mux.HandleFunc("GET /api/settings/administrators", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsAdministrators.ServeSettingsAdministrators)))
	mux.HandleFunc("POST /api/settings/administrators", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsAdministrators.ServeSettingsAdministrators)))
	mux.HandleFunc("GET /api/settings/resellers", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSettingsResellers.ServeSettingsResellers)))
	mux.HandleFunc("GET /api/settings/resellers/enabled", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsResellers.ServeSettingsResellersEnabled)))
	mux.HandleFunc("POST /api/settings/resellers/enabled", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsResellers.ServeSettingsResellersEnabled)))
	mux.HandleFunc("POST /api/settings/resellers", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSettingsResellers.ServeSettingsResellers)))
	mux.HandleFunc("GET /api/settings/resellers/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsResellers.ServeReseller)))
	mux.HandleFunc("POST /api/settings/resellers/{username}/login", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiLogin.ServeResellerLogin)))
	mux.HandleFunc("GET /api/settings/general", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsGeneral.ServeSettingsGeneral)))
	mux.HandleFunc("POST /api/settings/general", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsGeneral.ServeSettingsGeneral)))
	mux.HandleFunc("GET /api/settings/defaults", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsDefaults.ServeSettingsDefaults)))
	mux.HandleFunc("POST /api/settings/defaults", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsDefaults.ServeSettingsDefaults)))
	mux.HandleFunc("GET /api/settings/defaults/files", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsDefaults.ServeSettingsDefaultsFiles)))
	mux.HandleFunc("POST /api/settings/defaults/files", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsDefaults.ServeSettingsDefaultsFiles)))
	mux.HandleFunc("DELETE /api/settings/defaults/files", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsDefaults.ServeSettingsDefaultsFiles)))
	mux.HandleFunc("GET /api/settings/defaults/files/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiSettingsDefaults.ServeSettingsDefaultsFilesForUser)))
	mux.HandleFunc("POST /api/settings/defaults/files/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiSettingsDefaults.ServeSettingsDefaultsFilesForUser)))
	mux.HandleFunc("GET /api/settings/features", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSettingsFeatures.ServeSettingsFeatures)))
	mux.HandleFunc("POST /api/settings/features", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSettingsFeatures.ServeSettingsFeatures)))
	mux.HandleFunc("GET /api/settings/features/{plan}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSettingsFeatures.ServeSettingsFeatures)))
	mux.HandleFunc("POST /api/settings/features/{plan}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIToken(apiSettingsFeatures.ServeSettingsFeatures)))

	mux.HandleFunc("GET /api/settings/locales", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiSettingsLocales.Serve)))
	mux.HandleFunc("POST /api/settings/locales", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiSettingsLocales.Serve)))
	mux.HandleFunc("GET /api/settings/modules", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsModules.Serve)))
	mux.HandleFunc("POST /api/settings/modules", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsModules.Serve)))
	mux.HandleFunc("GET /api/settings/custom-code", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsCustomCode.Serve)))
	mux.HandleFunc("POST /api/settings/custom-code", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsCustomCode.Serve)))
	mux.HandleFunc("GET /api/settings/php", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsPHP.Serve)))
	mux.HandleFunc("POST /api/settings/php", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsPHP.Serve)))
	mux.HandleFunc("GET /api/settings/caddy/metrics", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsCaddy.ServeMetrics)))
	mux.HandleFunc("GET /api/settings/updates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsUpdates.Serve)))
	mux.HandleFunc("POST /api/settings/updates", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsUpdates.Serve)))
	mux.HandleFunc("POST /api/settings/updates/now", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsUpdates.ServeUpdateNow)))
	mux.HandleFunc("GET /api/settings/updates/tags", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsUpdates.ServeTags)))
	mux.HandleFunc("POST /api/settings/updates/tags", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsUpdates.ServeTags)))
	mux.HandleFunc("GET /api/settings/notifications", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsNotifications.Serve)))
	mux.HandleFunc("POST /api/settings/notifications", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSettingsNotifications.Serve)))

	mux.HandleFunc("GET /api/license", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiLicense.ServeLicense)))
	mux.HandleFunc("POST /api/license", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiLicense.ServeLicense)))
	mux.HandleFunc("DELETE /api/license", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiLicense.ServeLicense)))
	mux.HandleFunc("GET /api/license/info", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(licensePage.ServeLicenseInfo)))
	mux.HandleFunc("POST /api/license/verify", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(licensePage.ServeLicenseVerify)))
	mux.HandleFunc("GET /api/support/report", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiSupport.ServeSupportReport)))
	mux.HandleFunc("GET /api/import/{panel_type}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiImport.ServeImportFromBackup)))
	mux.HandleFunc("POST /api/import/{panel_type}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiImport.ServeImportFromBackup)))
	mux.HandleFunc("GET /api/import/logs/account/{log_filename...}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiImport.ServeAccountImportLog)))
	mux.HandleFunc("POST /api/import/upload", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiImport.ServeUpload)))
	mux.HandleFunc("GET /api/import/backup-files", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(apiImport.ServeListBackupFiles)))
	mux.HandleFunc("GET /api/import/transfers", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiImport.ServeTransfers)))
	mux.HandleFunc("POST /api/import/transfers", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiImport.ServeTransfers)))
	mux.HandleFunc("GET /api/import/transfers/{username}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin("username", apiImport.ServeTransfersForUser)))
	mux.HandleFunc("GET /api/import/logs/transfer/{log_filename...}", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(apiImport.ServeTransferImportLog)))

	mux.HandleFunc("GET /{$}", auth.RequireLogin(sessions, authOpts, dash.ServeDashboard))
	mux.HandleFunc("GET /dashboard", auth.RequireLogin(sessions, authOpts, dash.ServeDashboard))
	mux.HandleFunc("POST /dashboard/layout", auth.RequireLogin(sessions, authOpts, dash.HandleLayout))
	handlers.UIPrefDB = d.AdminDB
	mux.HandleFunc("POST /ui/pref", auth.RequireLogin(sessions, authOpts, handlers.HandleUIPref))
	mux.HandleFunc("GET /dashboard/summary", auth.RequireLogin(sessions, authOpts, dash.ServeSummary))
	handlers.ChromeSummaryAttention = dash.SummaryNeedsAttention
	// TODO: upgrade nag, not used yet, see UpgradeNotice in dashboard.go
	// mux.HandleFunc("POST /dashboard/upgrade-dismiss", auth.RequireAdmin(sessions, authOpts, dash.HandleUpgradeDismiss))
	mux.HandleFunc("POST /api/quickstart/dismiss", auth.RequireLogin(sessions, authOpts, dash.HandleQuickStartDismiss))

	// API routes that reuse the HTML pages' handlers, see handlers/api_ui_bridge.go
	apiAdmin := func(h http.HandlerFunc) http.HandlerFunc {
		return handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(handlers.APIUI(h)))
	}
	apiScoped := func(h http.HandlerFunc) http.HandlerFunc {
		return handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdminOrReseller(handlers.APIUI(h)))
	}
	apiOwner := func(param string, h http.HandlerFunc) http.HandlerFunc {
		return handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIOwnerOrAdmin(param, handlers.APIUI(h)))
	}
	mux.HandleFunc("POST /api/users/{username}/edit", apiOwner("username", handlers.WithPathValue("action", "edit", users.HandleManage)))
	mux.HandleFunc("POST /api/users/{username}/permissions", apiOwner("username", handlers.APIUserPermissions(handlers.WithPathValue("action", "permissions", users.HandleManage))))
	mux.HandleFunc("POST /api/users/{username}/account-setting/{field}", apiOwner("username", users.ServeUserAccountSetting))
	mux.HandleFunc("POST /api/users/{username}/tasks-max", apiAdmin(users.ServeTasksMax))
	mux.HandleFunc("POST /api/users/{username}/slice-limit/{kind}", apiAdmin(users.ServeSliceLimit))
	mux.HandleFunc("GET /api/users/{username}/php", apiOwner("username", phpSettings.ServePHPDefaultVersion))
	mux.HandleFunc("POST /api/users/{username}/php", apiOwner("username", phpSettings.ServePHPDefaultVersion))
	mux.HandleFunc("GET /api/users/{username}/php/available", apiOwner("username", phpSettings.ServePHPAvailableVersions))
	mux.HandleFunc("GET /api/users/{username}/notes", apiOwner("username", users.HandleNotes))
	mux.HandleFunc("POST /api/users/{username}/notes", apiOwner("username", users.HandleNotes))
	mux.HandleFunc("GET /api/users/{username}/custom-message", apiOwner("username", users.HandleCustomMessage))
	mux.HandleFunc("POST /api/users/{username}/custom-message", apiOwner("username", users.HandleCustomMessage))
	mux.HandleFunc("GET /api/users/{username}/service-config/{service}", apiOwner("username", users.ServeServiceConfig))
	mux.HandleFunc("POST /api/users/{username}/service-config/{service}", apiOwner("username", users.ServeServiceConfig))
	mux.HandleFunc("GET /api/domains/ratelimit", apiScoped(handlers.WithQuery("output", "json", rateLimit.ServeRateLimit)))
	mux.HandleFunc("POST /api/domains/ratelimit", apiScoped(rateLimit.ServeRateLimit))
	mux.HandleFunc("GET /api/domains/ratelimit/stats", apiScoped(rateLimit.ServeRateLimitStats))
	mux.HandleFunc("POST /api/domains/bulk-add", apiAdmin(domains.HandleBulkAdd))
	mux.HandleFunc("GET /api/domains/bulk-add/status", apiAdmin(domains.ServeBulkAddStatus))
	mux.HandleFunc("POST /api/emails/accounts/create", apiScoped(emails.ServeEmailsNew))
	mux.HandleFunc("GET /api/emails/filter", apiScoped(emails.ServeFilter))
	mux.HandleFunc("POST /api/emails/filter", apiScoped(emails.ServeFilter))
	mux.HandleFunc("POST /api/emails/install", apiAdmin(emails.ServeEmailsInstall))
	mux.HandleFunc("GET /api/emails/install/status", apiAdmin(emails.ServeEmailsInstallStatus))
	mux.HandleFunc("GET /api/databases", apiScoped(handlers.WithQuery("output", "json", databases.ServeMySQL)))
	mux.HandleFunc("GET /api/databases/postgresql", apiScoped(handlers.WithQuery("output", "json", databases.ServePostgreSQL)))
	mux.HandleFunc("GET /api/databases/mongodb", apiScoped(handlers.WithQuery("output", "json", databases.ServeMongoDB)))
	mux.HandleFunc("POST /api/databases/export", apiScoped(databases.ServeExport))
	mux.HandleFunc("POST /api/databases/import", apiScoped(databases.ServeImport))
	mux.HandleFunc("POST /api/backups/user/exclusions", apiAdmin(backupsHandlers.ServeUserBackupsExclusions))
	mux.HandleFunc("GET /api/backups/servers", apiAdmin(backupsV2.ServeServers))
	mux.HandleFunc("GET /api/backups/recover", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPISuperAdmin(handlers.WithQuery("output", "json", backupsV2.ServeRecover))))
	mux.HandleFunc("POST /api/backups/recover", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPISuperAdmin(backupsV2.HandleRecover)))
	mux.HandleFunc("GET /api/backups/accounts", apiScoped(handlers.WithQuery("output", "json", backupsV2.ServeAccounts)))
	mux.HandleFunc("POST /api/backups/accounts", apiScoped(backupsV2.HandleMany))
	mux.HandleFunc("GET /api/backups/accounts/{username}", apiOwner("username", handlers.WithQuery("output", "json", backupsV2.ServeAccount)))
	mux.HandleFunc("POST /api/backups/accounts/{username}/{action}", apiOwner("username", backupsV2.HandleAction))
	mux.HandleFunc("GET /api/backups/accounts/{username}/snapshots", apiOwner("username", backupsV2.ServeSnapshots))
	mux.HandleFunc("GET /api/backups/accounts/{username}/files", apiOwner("username", backupsV2.ServeFiles))
	mux.HandleFunc("GET /api/backups/accounts/{username}/download", apiOwner("username", backupsV2.ServeDownload))
	mux.HandleFunc("GET /api/backups/accounts/{username}/stats", apiOwner("username", backupsV2.ServeStats))
	mux.HandleFunc("GET /api/backups/accounts/{username}/log", apiOwner("username", backupsV2.ServeLog))
	mux.HandleFunc("POST /api/backups/accounts/{username}/restore", apiOwner("username", backupsV2.HandleRestore))
	mux.HandleFunc("POST /api/backups/accounts/{username}/delete", apiOwner("username", backupsV2.HandleDelete))
	mux.HandleFunc("GET /api/backups/settings", apiScoped(handlers.WithQuery("output", "json", backupsV2.ServeSettings)))
	mux.HandleFunc("POST /api/backups/settings", apiScoped(backupsV2.HandleSettings))
	mux.HandleFunc("POST /api/backups/settings/test", apiScoped(backupsV2.HandleSettingsTest))
	mux.HandleFunc("POST /api/backups/settings/host-key", apiScoped(backupsV2.HandleHostKey))
	mux.HandleFunc("POST /api/backups/settings/ssh-key", apiScoped(backupsV2.HandleSSHKey))
	mux.HandleFunc("POST /api/backups/settings/ssh-install", apiScoped(backupsV2.HandleSSHInstall))
	mux.HandleFunc("POST /api/backups/keys/export", apiAdmin(backupsV2.HandleKeyExport))
	mux.HandleFunc("POST /api/import/transfers/test", apiAdmin(importer.ServeImportTransferTest))
	mux.HandleFunc("GET /api/security/crowdsec", apiAdmin(handlers.WithQuery("output", "json", crowdsec.ServeCrowdSec)))
	mux.HandleFunc("POST /api/security/crowdsec", apiAdmin(crowdsec.ServeCrowdSec))
	mux.HandleFunc("POST /api/security/crowdsec/install", apiAdmin(crowdsec.ServeCrowdSecInstall))
	mux.HandleFunc("GET /api/security/crowdsec/install/status", apiAdmin(crowdsec.ServeCrowdSecInstallStatus))
	mux.HandleFunc("POST /api/security/imunify/install", apiAdmin(imunify.ServeImunifyInstall))
	mux.HandleFunc("GET /api/security/imunify/install/status", apiAdmin(imunify.ServeImunifyInstallStatus))
	mux.HandleFunc("POST /api/security/imunify/scan/{user}", apiOwner("user", imunifyScan.HandleScanUser))
	mux.HandleFunc("POST /api/security/firewall/smtp-block", apiAdmin(smtpRestrictions.HandleSMTPRestrictions))
	mux.HandleFunc("GET /api/security/waf/rules/{target}", apiScoped(handlers.WithQuery("output", "json", waf.ServeWAFTargetRules)))
	mux.HandleFunc("POST /api/security/waf/rules/{target}", apiScoped(waf.ServeWAFTargetRules))
	mux.HandleFunc("GET /api/security/waf/logs/{target}", apiScoped(handlers.WithQuery("output", "json", waf.ServeWAFLogs)))
	mux.HandleFunc("POST /api/security/waf/logs/{target}", apiScoped(waf.ServeWAFLogs))
	mux.HandleFunc("GET /api/services/ftp", apiScoped(handlers.WithQuery("output", "json", ftp.ServeAccounts)))
	mux.HandleFunc("POST /api/services/ftp/quota", apiScoped(ftp.ServeQuota))
	mux.HandleFunc("POST /api/services/ftp/refresh", apiScoped(ftp.ServeRefresh))
	mux.HandleFunc("GET /api/services/ftp/settings", apiAdmin(ftp.ServeAPIFTPSettings))
	mux.HandleFunc("POST /api/services/ftp/settings", apiAdmin(ftp.ServeSettings))
	mux.HandleFunc("GET /api/services/limits", apiAdmin(handlers.WithQuery("output", "json", limits.ServeLimits)))
	mux.HandleFunc("POST /api/services/limits", apiAdmin(limits.ServeLimits))
	mux.HandleFunc("POST /api/services/limits/recreate", apiAdmin(limits.ServeRecreate))
	mux.HandleFunc("GET /api/services/logs/settings", apiAdmin(handlers.WithQuery("json", "1", logs.ServeEditLogs)))
	mux.HandleFunc("POST /api/services/logs/settings", apiAdmin(logs.ServeEditLogs))
	mux.HandleFunc("GET /api/settings/openpanel", apiAdmin(openpanelSettings.ServeAPIOpenpanelSettings))
	mux.HandleFunc("POST /api/settings/openpanel", apiAdmin(handlers.APIOpenpanelSettingsPatch(openpanelSettings.ServeOpenpanelSettings)))
	mux.HandleFunc("POST /api/settings/openpanel/themes/install", apiAdmin(handlers.WithFormAlias("theme", "install_theme", openpanelSettings.ServeInstallTheme)))
	mux.HandleFunc("POST /api/settings/openpanel/themes/uninstall", apiAdmin(openpanelSettings.ServeUninstallTheme))
	mux.HandleFunc("POST /api/settings/openpanel/themes/update", apiAdmin(openpanelSettings.ServeUpdateTheme))
	mux.HandleFunc("POST /api/settings/openpanel/themes/{theme}/customize", apiAdmin(openpanelSettings.ServeThemeSettings))
	mux.HandleFunc("POST /api/settings/modules/plugins/install", apiAdmin(modules.ServeInstallPlugin))
	mux.HandleFunc("POST /api/settings/modules/plugins/uninstall", apiAdmin(modules.ServeUninstallPlugin))
	mux.HandleFunc("POST /api/settings/modules/plugins/update", apiAdmin(modules.ServeUpdatePlugin))
	mux.HandleFunc("POST /api/settings/notifications/test-smtp", apiAdmin(notificationSettings.TestSMTP))
	mux.HandleFunc("POST /api/settings/notifications/test-webhook", apiAdmin(notificationSettings.TestWebhook))
	mux.HandleFunc("POST /api/notifications/{line_number}/snooze", apiAdmin(notifications.HandleSnooze))
	mux.HandleFunc("POST /api/notifications/{line_number}/unsnooze", apiAdmin(notifications.HandleUnsnooze))
	mux.HandleFunc("GET /api/websites", apiScoped(handlers.WithQuery("output", "json", websites.ServeList)))
	mux.HandleFunc("POST /api/websites/scan", apiScoped(websites.HandleScan))
	mux.HandleFunc("POST /api/websites/detach", apiScoped(websites.HandleDetach))
	mux.HandleFunc("POST /api/websites/git/{action}", apiScoped(websites.HandleGit))
	mux.HandleFunc("POST /api/websites/{check}", apiScoped(websites.HandleCheck))
	setup := &handlers.Setup{MySQL: d.MySQL, DB: d.AdminDB, Sessions: sessions, PublicIP: d.PublicIP, UseTLS: d.UseTLS}
	handlers.SetupHasAccounts = setup.HasAccounts
	mux.HandleFunc("GET /onboarding", auth.RequireLogin(sessions, authOpts, setup.ServePage))
	// opened on the new address without a login, the token in the link is checked instead
	mux.HandleFunc("GET /onboarding/login/{token}", setup.ServeLogin)
	for path, h := range map[string]http.HandlerFunc{
		"GET /onboarding/status": setup.ServeStatus, "GET /onboarding/backups": setup.ServeBackupFiles,
		"POST /onboarding/save": setup.ServeSave, "POST /onboarding/close": setup.ServeClose, "POST /onboarding/hide": setup.ServeHideCard, "POST /onboarding/finish": setup.ServeFinish,
		"POST /onboarding/license": setup.ServeLicense, "POST /onboarding/dns": setup.ServeDNS, "POST /onboarding/domain/retry": setup.ServeDomainRetry, "POST /onboarding/join": setup.ServeJoin,
		"POST /onboarding/ptr": setup.ServePTR, "POST /onboarding/2fa": setup.ServeTwoFA, "POST /onboarding/brand": setup.ServeBrand,
		"POST /onboarding/test-email": setup.ServeTestEmail, "POST /onboarding/test-backup": setup.ServeTestBackup,
		"POST /onboarding/import": setup.ServeImport, "POST /onboarding/billing": setup.ServeBilling,
	} {
		mux.HandleFunc(path, auth.RequireAdmin(sessions, authOpts, h))
	}
	mux.HandleFunc("GET /json/system", auth.RequireLogin(sessions, authOpts, dash.ServeSystemInfo))
	mux.HandleFunc("GET /json/os-eol", auth.RequireLogin(sessions, authOpts, dash.ServeOSEOL))
	mux.HandleFunc("GET /json/{resource}", auth.RequireLogin(sessions, authOpts, dash.ServeResourceUsage))
	mux.HandleFunc("GET /json/user_activity_status", auth.RequireLogin(sessions, authOpts, dash.ServeUserActivityStatus))
	mux.HandleFunc("GET /json/combined_activity", auth.RequireLogin(sessions, authOpts, dash.ServeCombinedActivity))
	mux.HandleFunc("GET /server/resource-usage", auth.RequireLogin(sessions, authOpts, dash.ServeResourceUsagePage))
	mux.HandleFunc("GET /server/resource-usage/folders", auth.RequireAdmin(sessions, authOpts, dash.ServeDiskFolders))
	mux.HandleFunc("POST /server/resource-usage/folders", auth.RequireAdmin(sessions, authOpts, dash.HandleDiskMeasure))
	mux.HandleFunc("GET /server/resource-usage/disks", auth.RequireAdmin(sessions, authOpts, dash.ServeDisks))
	mux.HandleFunc("GET /server/resource-usage/memory", auth.RequireAdmin(sessions, authOpts, dash.ServeMemoryModules))
	mux.HandleFunc("GET /server/resource-usage/cpu", auth.RequireAdmin(sessions, authOpts, dash.ServeCPUDetails))
	mux.HandleFunc("GET /server/resource-usage/history", auth.RequireLogin(sessions, authOpts, dash.ServeResourceUsageHistory))
	mux.HandleFunc("GET /server/resource-usage/history/data", auth.RequireLogin(sessions, authOpts, dash.ServeResourceUsageHistoryData))

	mux.HandleFunc("GET /administrators", auth.RequireAdmin(sessions, authOpts, admins.ServeAdministrators))
	mux.HandleFunc("POST /administrators", auth.RequireAdmin(sessions, authOpts, admins.ServeAdministrators))
	mux.HandleFunc("GET /administrators/{action}/{username}", auth.RequireAdmin(sessions, authOpts, admins.ServeEditForm))
	accountActivity := &handlers.AccountActivity{DB: d.AdminDB, Sessions: sessions}
	mux.HandleFunc("GET /administrators/activity/{username}", auth.RequireAdmin(sessions, authOpts, accountActivity.Serve("/administrators")))
	mux.HandleFunc("GET /resellers/activity/{username}", auth.RequireLogin(sessions, authOpts, accountActivity.Serve("/resellers")))

	mux.HandleFunc("GET /plans", auth.RequireLogin(sessions, authOpts, plans.ServeList))
	mux.HandleFunc("POST /plans", auth.RequireLogin(sessions, authOpts, plans.ServeList))
	mux.HandleFunc("GET /plans/resellers", auth.RequireAdmin(sessions, authOpts, resellerPlans.ServeList))
	mux.HandleFunc("POST /plans/resellers", auth.RequireAdmin(sessions, authOpts, resellerPlans.ServeList))
	mux.HandleFunc("GET /plans/resellers/{name}", auth.RequireAdmin(sessions, authOpts, resellerPlans.ServeEdit))
	mux.HandleFunc("GET /plans/new", auth.RequireLogin(sessions, authOpts, plans.ServeNewForm))
	mux.HandleFunc("POST /plans/new", auth.RequireLogin(sessions, authOpts, plans.HandleCreate))
	mux.HandleFunc("GET /plans/{plan_id}", auth.RequireLogin(sessions, authOpts, plans.ServeEdit))
	mux.HandleFunc("POST /plans/{plan_id}", auth.RequireLogin(sessions, authOpts, plans.ServeEdit))
	mux.HandleFunc("POST /plan/delete/{plan_name}", auth.RequireLogin(sessions, authOpts, plans.HandleDelete))
	mux.HandleFunc("GET /plan/apply/{filename}", auth.RequireAdmin(sessions, authOpts, plans.ServeApplyLog))
	mux.HandleFunc("GET /system/ips/{username}", auth.RequireLogin(sessions, authOpts, plans.ServeIPAddresses))

	mux.HandleFunc("GET /security/2fa", auth.RequireLogin(sessions, authOpts, twofa.ServeSettings))
	mux.HandleFunc("POST /security/2fa/enable", auth.RequireLogin(sessions, authOpts, twofa.HandleEnable))
	mux.HandleFunc("POST /security/2fa/disable", auth.RequireLogin(sessions, authOpts, twofa.HandleDisable))

	mux.HandleFunc("GET /security/passkeys", auth.RequireLogin(sessions, authOpts, passkeys.ServeSettings))
	mux.HandleFunc("POST /security/passkeys/register/begin", auth.RequireLogin(sessions, authOpts, passkeys.HandleRegisterBegin))
	mux.HandleFunc("POST /security/passkeys/register/complete", auth.RequireLogin(sessions, authOpts, passkeys.HandleRegisterComplete))
	mux.HandleFunc("POST /security/passkeys/rename", auth.RequireLogin(sessions, authOpts, passkeys.HandleRename))
	mux.HandleFunc("POST /security/passkeys/delete", auth.RequireLogin(sessions, authOpts, passkeys.HandleDelete))

	mux.HandleFunc("GET /notifications", auth.RequireLogin(sessions, authOpts, notifications.ServeView))
	mux.HandleFunc("GET /notifications/now/{line_number}", auth.RequireAdmin(sessions, authOpts, notifications.ServeNow))
	mux.HandleFunc("POST /notifications/delete/{line_number}", auth.RequireLogin(sessions, authOpts, notifications.HandleDelete))
	mux.HandleFunc("POST /notifications/mark_as_read/{line_number}", auth.RequireLogin(sessions, authOpts, notifications.HandleMarkAsRead))
	mux.HandleFunc("POST /notifications/mark_as_unread/{line_number}", auth.RequireLogin(sessions, authOpts, notifications.HandleMarkAsUnread))
	mux.HandleFunc("POST /notifications/block_ip/{line_number}", auth.RequireAdmin(sessions, authOpts, notifications.HandleBlockIP))
	mux.HandleFunc("POST /notifications/pause", auth.RequireAdmin(sessions, authOpts, notifications.PauseNotifications))
	mux.HandleFunc("POST /notifications/resume", auth.RequireAdmin(sessions, authOpts, notifications.ResumeNotifications))
	mux.HandleFunc("POST /notifications/snooze/{line_number}", auth.RequireAdmin(sessions, authOpts, notifications.HandleSnooze))
	mux.HandleFunc("POST /notifications/unsnooze/{line_number}", auth.RequireAdmin(sessions, authOpts, notifications.HandleUnsnooze))

	mux.HandleFunc("GET /reports/usage", auth.RequireLogin(sessions, authOpts, users.ServeUsageReport))

	mux.HandleFunc("GET /settings/notifications", auth.RequireLogin(sessions, authOpts, notificationSettings.ServeSettings))
	mux.HandleFunc("POST /settings/notifications", auth.RequireLogin(sessions, authOpts, notificationSettings.HandleUpdate))
	mux.HandleFunc("POST /settings/notifications/test-smtp", auth.RequireAdmin(sessions, authOpts, notificationSettings.TestSMTP))
	mux.HandleFunc("POST /settings/notifications/test-webhook", auth.RequireAdmin(sessions, authOpts, notificationSettings.TestWebhook))

	mux.HandleFunc("GET /server/timezone", auth.RequireAdmin(sessions, authOpts, serverUtils.ServeTimezone))
	mux.HandleFunc("POST /server/timezone", auth.RequireAdmin(sessions, authOpts, serverUtils.ServeTimezone))
	mux.HandleFunc("GET /server/root-password", auth.RequireAdmin(sessions, authOpts, serverUtils.ServeRootPassword))
	mux.HandleFunc("POST /server/root-password", auth.RequireAdmin(sessions, authOpts, serverUtils.ServeRootPassword))
	mux.HandleFunc("POST /server/memory_usage/drop", auth.RequireAdmin(sessions, authOpts, serverUtils.HandleDropMemoryCache))
	mux.HandleFunc("POST /server/memory_usage/drop-swap", auth.RequireAdmin(sessions, authOpts, serverUtils.HandleDropSwapCache))

	mux.HandleFunc("GET /server/crons", auth.RequireAdmin(sessions, authOpts, cronjobs.ServeCrons))
	mux.HandleFunc("POST /server/crons", auth.RequireAdmin(sessions, authOpts, cronjobs.ServeCrons))

	mux.HandleFunc("GET /security/disable-admin", auth.RequireAdmin(sessions, authOpts, securityToggles.ServeDisableAdmin))
	mux.HandleFunc("POST /security/disable-admin", auth.RequireAdmin(sessions, authOpts, securityToggles.ServeDisableAdmin))
	mux.HandleFunc("GET /security/basic_auth", auth.RequireAdmin(sessions, authOpts, securityToggles.ServeBasicAuth))
	mux.HandleFunc("POST /security/basic_auth", auth.RequireAdmin(sessions, authOpts, securityToggles.ServeBasicAuth))
	mux.HandleFunc("GET /security/blacklist-useragents", auth.RequireAdmin(sessions, authOpts, securityToggles.ServeBlacklistUseragents))
	mux.HandleFunc("POST /security/blacklist-useragents", auth.RequireAdmin(sessions, authOpts, securityToggles.ServeBlacklistUseragents))

	mux.HandleFunc("GET /users", auth.RequireLogin(sessions, authOpts, users.ServeList))
	mux.HandleFunc("GET /users/", auth.RequireLogin(sessions, authOpts, users.ServeList))
	mux.HandleFunc("GET /user/new", auth.RequireLogin(sessions, authOpts, users.ServeCreateUser))
	mux.HandleFunc("POST /user/new", auth.RequireLogin(sessions, authOpts, users.ServeCreateUser))
	mux.HandleFunc("GET /users/{username}", auth.RequireLogin(sessions, authOpts, users.ServeDetail))
	mux.HandleFunc("POST /user/{action}/{username}", auth.RequireLogin(sessions, authOpts, users.HandleManage))
	mux.HandleFunc("GET /get_user_notes/{username}", auth.RequireLogin(sessions, authOpts, users.HandleNotes))
	mux.HandleFunc("POST /get_user_notes/{username}", auth.RequireLogin(sessions, authOpts, users.HandleNotes))
	mux.HandleFunc("GET /json/ips", auth.RequireLogin(sessions, authOpts, users.ServeIPs))
	mux.HandleFunc("GET /get_resource_usage_history/{username}", auth.RequireLogin(sessions, authOpts, users.ServeResourceUsageHistory))
	mux.HandleFunc("GET /client/disk/{username}", auth.RequireLogin(sessions, authOpts, users.ServeUserDiskInfo))
	mux.HandleFunc("GET /client/volumes/{username}", auth.RequireLogin(sessions, authOpts, users.ServeUserVolumes))
	mux.HandleFunc("GET /client/networks/{username}", auth.RequireLogin(sessions, authOpts, users.ServeUserNetworks))
	// wildcard segment instead of a literal "user-" prefix, see ServeUserLog's comment; one more path segment than /json/{resource} above so they don't collide
	mux.HandleFunc("GET /json/{userLogType}/{username}", auth.RequireLogin(sessions, authOpts, users.ServeUserLog))
	mux.HandleFunc("GET /get_custom_message_for_user/{username}", auth.RequireLogin(sessions, authOpts, users.HandleCustomMessage))
	mux.HandleFunc("POST /get_custom_message_for_user/{username}", auth.RequireLogin(sessions, authOpts, users.HandleCustomMessage))
	mux.HandleFunc("POST /containers/{username}/{action}/{container_name}", auth.RequireLogin(sessions, authOpts, users.ServeManageContainer))
	mux.HandleFunc("POST /users/{username}/account-setting/{field}", auth.RequireLogin(sessions, authOpts, users.ServeUserAccountSetting))
	mux.HandleFunc("POST /users/{username}/tasks-max", auth.RequireAdmin(sessions, authOpts, users.ServeTasksMax))
	mux.HandleFunc("POST /users/{username}/slice-limit/{kind}", auth.RequireAdmin(sessions, authOpts, users.ServeSliceLimit))
	mux.HandleFunc("GET /containers/stats/{username}", auth.RequireLogin(sessions, authOpts, users.ServeContainersStats))
	mux.HandleFunc("GET /containers/{username}/inspect/{container_name}", auth.RequireLogin(sessions, authOpts, users.ServeContainerInspect))
	mux.HandleFunc("GET /containers/{username}/config/{service}", auth.RequireLogin(sessions, authOpts, users.ServeServiceConfig))
	mux.HandleFunc("POST /containers/{username}/config/{service}", auth.RequireLogin(sessions, authOpts, users.ServeServiceConfig))
	mux.HandleFunc("GET /containers/{username}/config/{service}/tags", auth.RequireLogin(sessions, authOpts, users.ServeServiceTags))

	mux.HandleFunc("GET /databases", auth.RequireLogin(sessions, authOpts, databases.ServeMySQL))
	mux.HandleFunc("GET /databases/postgresql", auth.RequireLogin(sessions, authOpts, databases.ServePostgreSQL))
	mux.HandleFunc("GET /databases/mongodb", auth.RequireLogin(sessions, authOpts, databases.ServeMongoDB))
	mux.HandleFunc("POST /databases/export", auth.RequireLogin(sessions, authOpts, databases.ServeExport))
	mux.HandleFunc("POST /databases/import", auth.RequireLogin(sessions, authOpts, databases.ServeImport))
	mux.HandleFunc("GET /websites", auth.RequireLogin(sessions, authOpts, websites.ServeList))
	mux.HandleFunc("GET /websites/login/{id}", auth.RequireLogin(sessions, authOpts, websites.ServeLogin))
	mux.HandleFunc("GET /websites/vulnerabilities/{id}", auth.RequireLogin(sessions, authOpts, websites.ServeVulnerabilities))
	mux.HandleFunc("POST /websites/scan", auth.RequireLogin(sessions, authOpts, websites.HandleScan))
	mux.HandleFunc("POST /websites/detach", auth.RequireLogin(sessions, authOpts, websites.HandleDetach))
	mux.HandleFunc("POST /websites/git/{action}", auth.RequireLogin(sessions, authOpts, websites.HandleGit))
	mux.HandleFunc("POST /websites/update", auth.RequireLogin(sessions, authOpts, websites.HandleUpdate))
	mux.HandleFunc("POST /websites/{check}", auth.RequireLogin(sessions, authOpts, websites.HandleCheck))
	mux.HandleFunc("POST /websites/bulk", auth.RequireLogin(sessions, authOpts, func(w http.ResponseWriter, r *http.Request) {
		handlers.ServeBulkDispatch(sessions, mux, w, r, handlers.WebsitesBulkActions(handlers.ImunifyInstalled(), handlers.GitModuleEnabled()), websites.BulkRoute(r))
	}))

	mux.HandleFunc("GET /domains", auth.RequireLogin(sessions, authOpts, domains.ServeList))
	mux.HandleFunc("GET /domains/", auth.RequireLogin(sessions, authOpts, domains.ServeList))
	mux.HandleFunc("POST /domains/add", auth.RequireLogin(sessions, authOpts, domains.HandleAdd))
	mux.HandleFunc("POST /domains/bulk-add", auth.RequireAdmin(sessions, authOpts, domains.HandleBulkAdd))
	mux.HandleFunc("GET /domains/bulk-add-status", auth.RequireAdmin(sessions, authOpts, domains.ServeBulkAddStatus))
	mux.HandleFunc("GET /domains/dns", auth.RequireLogin(sessions, authOpts, dnsZoneEditor.ServeEditDNSZone))
	mux.HandleFunc("GET /domains/dns/{domain_name}", auth.RequireLogin(sessions, authOpts, dnsZoneEditor.ServeEditDNSZone))
	mux.HandleFunc("GET /domains/caddy", auth.RequireAdmin(sessions, authOpts, caddyFileEditor.ServeEditCaddyFile))
	mux.HandleFunc("GET /domains/caddy/{domain_name}", auth.RequireAdmin(sessions, authOpts, caddyFileEditor.ServeEditCaddyFile))
	mux.HandleFunc("GET /domains/vhost", auth.RequireAdmin(sessions, authOpts, vhostFileEditor.ServeEditVHostFile))
	mux.HandleFunc("GET /domains/vhost/{username}/{domain_name}", auth.RequireAdmin(sessions, authOpts, vhostFileEditor.ServeEditVHostFile))
	mux.HandleFunc("POST /domains/vhost/{username}/{domain_name}", auth.RequireAdmin(sessions, authOpts, vhostFileEditor.ServeEditVHostFile))
	mux.HandleFunc("GET /domains/config", auth.RequireAdmin(sessions, authOpts, configFileEditor.ServeEditConfigFile))
	mux.HandleFunc("GET /domains/config/{username}", auth.RequireAdmin(sessions, authOpts, configFileEditor.ServeEditConfigFile))
	mux.HandleFunc("GET /domains/ssl/{domain_name}", auth.RequireAdmin(sessions, authOpts, sslPage.ServeSSL))
	mux.HandleFunc("POST /domains/ssl/{domain_name}", auth.RequireAdmin(sessions, authOpts, sslPage.ServeSSL))
	mux.HandleFunc("GET /domains/transfer/{domain_name}", auth.RequireAdmin(sessions, authOpts, domains.ServeTransfer))
	mux.HandleFunc("GET /domains/transfer/{domain_name}/check", auth.RequireAdmin(sessions, authOpts, domains.ServeTransferCheck))
	mux.HandleFunc("POST /domains/transfer/{domain_name}", auth.RequireAdmin(sessions, authOpts, domains.HandleTransfer))
	mux.HandleFunc("POST /domains/transfer/{domain_name}/delete-source", auth.RequireAdmin(sessions, authOpts, domains.HandleTransferDeleteSource))
	mux.HandleFunc("POST /domains/transfer/{domain_name}/undo", auth.RequireAdmin(sessions, authOpts, domains.HandleTransferUndo))
	mux.HandleFunc("POST /domains/transfer/{domain_name}/finish", auth.RequireAdmin(sessions, authOpts, domains.HandleTransferFinish))
	mux.HandleFunc("GET /domains/log", auth.RequireAdmin(sessions, authOpts, accessLogs.ServeAccessLog))
	mux.HandleFunc("GET /domains/log/", auth.RequireAdmin(sessions, authOpts, accessLogs.ServeAccessLog))
	mux.HandleFunc("GET /domains/log/{domain_name}", auth.RequireAdmin(sessions, authOpts, accessLogs.ServeAccessLog))
	mux.HandleFunc("POST /domains/log/{domain_name}", auth.RequireAdmin(sessions, authOpts, accessLogs.HandleClear))
	mux.HandleFunc("GET /domains/log/{domain_name}/raw", auth.RequireAdmin(sessions, authOpts, accessLogs.ServeRaw))
	mux.HandleFunc("GET /domains/stats/{current_username}/{domain_name}", auth.RequireAdmin(sessions, authOpts, goAccessStats.ServeStats))
	mux.HandleFunc("GET /domains/ratelimit", auth.RequireLogin(sessions, authOpts, rateLimit.ServeRateLimit))
	mux.HandleFunc("POST /domains/ratelimit", auth.RequireLogin(sessions, authOpts, rateLimit.ServeRateLimit))
	mux.HandleFunc("GET /domains/ratelimit/stats", auth.RequireLogin(sessions, authOpts, rateLimit.ServeRateLimitStats))
	// dns/caddy/config/ssl are also valid {feature} values so five patterns would clash, dispatch by hand, resellers get toggle and dns for their own domains, raw config editors stay admin only
	mux.HandleFunc("POST /domains/{seg2}/{seg3}", auth.RequireLogin(sessions, authOpts, func(w http.ResponseWriter, r *http.Request) {
		seg2, seg3 := r.PathValue("seg2"), r.PathValue("seg3")
		if seg3 != "toggle" && seg2 != "dns" && handlers.DenyReseller(w, r) {
			return
		}
		switch {
		case seg3 == "toggle":
			r.SetPathValue("feature", seg2)
			domains.HandleToggleFeature(w, r)
		case seg2 == "dns":
			r.SetPathValue("domain_name", seg3)
			dnsZoneEditor.ServeEditDNSZone(w, r)
		case seg2 == "caddy":
			r.SetPathValue("domain_name", seg3)
			caddyFileEditor.ServeEditCaddyFile(w, r)
		case seg2 == "config":
			r.SetPathValue("username", seg3)
			configFileEditor.ServeEditConfigFile(w, r)
		case seg2 == "ssl":
			r.SetPathValue("domain_name", seg3)
			sslPage.ServeSSL(w, r)
		default:
			http.NotFound(w, r)
		}
	}))

	mux.HandleFunc("GET /services", auth.RequireAdmin(sessions, authOpts, services.ServeStatus))
	mux.HandleFunc("POST /services", auth.RequireAdmin(sessions, authOpts, services.ServeStatus))
	mux.HandleFunc("GET /services/admin/status", auth.RequireAdmin(sessions, authOpts, services.ServeAdminStatus))
	mux.HandleFunc("GET /services/action-status", auth.RequireAdmin(sessions, authOpts, services.ServeActionStatus))
	mux.HandleFunc("GET /services/monitored", auth.RequireAdmin(sessions, authOpts, services.ServeMonitored))
	// SECURITY: /services/edit needs the same guard as its siblings, don't leave a config-write endpoint unauthenticated
	mux.HandleFunc("GET /services/edit", auth.RequireAdmin(sessions, authOpts, services.ServeEdit))
	mux.HandleFunc("POST /services/edit", auth.RequireAdmin(sessions, authOpts, services.ServeEdit))
	mux.HandleFunc("POST /service/{action}/{service_name}", auth.RequireAdmin(sessions, authOpts, services.HandleManageService))
	mux.HandleFunc("GET /services/ftp/refresh", auth.RequireLogin(sessions, authOpts, ftp.ServeRefresh))
	mux.HandleFunc("POST /services/ftp/refresh", auth.RequireLogin(sessions, authOpts, ftp.ServeRefresh))
	mux.HandleFunc("GET /services/ftp", auth.RequireLogin(sessions, authOpts, ftp.ServeAccounts))
	mux.HandleFunc("POST /services/ftp", auth.RequireLogin(sessions, authOpts, ftp.ServeAccounts))
	mux.HandleFunc("POST /services/ftp/install", auth.RequireAdmin(sessions, authOpts, ftp.ServeInstall))
	mux.HandleFunc("GET /services/ftp/install/status", auth.RequireAdmin(sessions, authOpts, ftp.ServeInstallStatus))
	mux.HandleFunc("POST /services/ftp/quota", auth.RequireLogin(sessions, authOpts, ftp.ServeQuota))
	mux.HandleFunc("GET /services/ftp/settings", auth.RequireAdmin(sessions, authOpts, ftp.ServeSettings))
	mux.HandleFunc("POST /services/ftp/settings", auth.RequireAdmin(sessions, authOpts, ftp.ServeSettings))
	mux.HandleFunc("GET /services/podman", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodman))
	mux.HandleFunc("GET /services/podman/disk-usage", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodmanDiskUsage))
	mux.HandleFunc("POST /services/podman/images/bulk/{action}", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodmanImagesBulkAction))
	mux.HandleFunc("GET /services/podman/images/bulk-status", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodmanImagesBulkStatus))
	mux.HandleFunc("POST /services/podman/images/{action}/{id...}", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodmanImageAction))
	mux.HandleFunc("GET /services/podman/images/action-status", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodmanImageActionStatus))
	mux.HandleFunc("GET /services/podman/images/check-update", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodmanImageCheckUpdate))
	mux.HandleFunc("GET /services/podman/images/vulnerabilities", auth.RequireAdmin(sessions, authOpts, podmanHandlers.ServePodmanImageVulnerabilities))
	mux.HandleFunc("GET /backups/user", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeUserBackups))
	mux.HandleFunc("POST /backups/user/settings", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeUserBackupsSettings))
	mux.HandleFunc("POST /backups/user/configuration", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeUserBackupsConfiguration))
	mux.HandleFunc("POST /backups/user/exclusions", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeUserBackupsExclusions))
	mux.HandleFunc("POST /backups/user/run", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeUserBackupsRun))
	mux.HandleFunc("GET /backups/user/action-status", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeUserBackupsActionStatus))
	mux.HandleFunc("GET /backups/system", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeSystemBackups))
	mux.HandleFunc("POST /backups/system", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeSystemBackups))
	mux.HandleFunc("POST /backups/system/run", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeSystemBackupsRun))
	mux.HandleFunc("POST /backups/system/restore/{filename...}", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeSystemBackupsRestore))
	mux.HandleFunc("POST /backups/system/delete/{filename...}", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeSystemBackupsDelete))
	mux.HandleFunc("GET /backups/system/action-status", auth.RequireAdmin(sessions, authOpts, backupsHandlers.ServeSystemBackupsActionStatus))
	// resellers too, every handler checks who owns the account
	mux.HandleFunc("GET /backups/recover", auth.RequireAdmin(sessions, authOpts, backupsV2.ServeRecover))
	mux.HandleFunc("POST /backups/recover", auth.RequireAdmin(sessions, authOpts, backupsV2.HandleRecover))
	mux.HandleFunc("GET /backups/accounts", auth.RequireLogin(sessions, authOpts, backupsV2.ServeAccounts))
	mux.HandleFunc("GET /backups/accounts/{username}", auth.RequireLogin(sessions, authOpts, backupsV2.ServeAccount))
	mux.HandleFunc("POST /backups/accounts/{username}/{action}", auth.RequireLogin(sessions, authOpts, backupsV2.HandleAction))
	mux.HandleFunc("GET /backups/accounts/{username}/snapshots", auth.RequireLogin(sessions, authOpts, backupsV2.ServeSnapshots))
	mux.HandleFunc("GET /backups/accounts/{username}/files", auth.RequireLogin(sessions, authOpts, backupsV2.ServeFiles))
	mux.HandleFunc("GET /backups/accounts/{username}/download", auth.RequireLogin(sessions, authOpts, backupsV2.ServeDownload))
	mux.HandleFunc("GET /backups/accounts/{username}/stats", auth.RequireLogin(sessions, authOpts, backupsV2.ServeStats))
	mux.HandleFunc("GET /backups/accounts/{username}/log", auth.RequireLogin(sessions, authOpts, backupsV2.ServeLog))
	mux.HandleFunc("POST /backups/accounts/{username}/restore", auth.RequireLogin(sessions, authOpts, backupsV2.HandleRestore))
	mux.HandleFunc("POST /backups/accounts/{username}/delete", auth.RequireLogin(sessions, authOpts, backupsV2.HandleDelete))
	backupsV2.BulkRoutes(mux, authOpts)
	mux.HandleFunc("GET /backups/settings", auth.RequireLogin(sessions, authOpts, backupsV2.ServeSettings))
	mux.HandleFunc("POST /backups/settings", auth.RequireLogin(sessions, authOpts, backupsV2.HandleSettings))
	mux.HandleFunc("POST /backups/settings/test", auth.RequireLogin(sessions, authOpts, backupsV2.HandleSettingsTest))
	mux.HandleFunc("POST /backups/settings/host-key", auth.RequireLogin(sessions, authOpts, backupsV2.HandleHostKey))
	mux.HandleFunc("POST /backups/settings/ssh-key", auth.RequireLogin(sessions, authOpts, backupsV2.HandleSSHKey))
	mux.HandleFunc("POST /backups/settings/ssh-install", auth.RequireLogin(sessions, authOpts, backupsV2.HandleSSHInstall))
	mux.HandleFunc("POST /backups/keys/export", auth.RequireAdmin(sessions, authOpts, backupsV2.HandleKeyExport))
	mux.HandleFunc("GET /services/limits", auth.RequireAdmin(sessions, authOpts, limits.ServeLimits))
	mux.HandleFunc("POST /services/limits", auth.RequireAdmin(sessions, authOpts, limits.ServeLimits))
	mux.HandleFunc("POST /services/limits/recreate", auth.RequireAdmin(sessions, authOpts, limits.ServeRecreate))
	mux.HandleFunc("POST /services/limits/dismiss", auth.RequireAdmin(sessions, authOpts, limits.ServeSuggestionDismiss))
	mux.HandleFunc("POST /services/limits/caddy-gogc", auth.RequireAdmin(sessions, authOpts, limits.ServeCaddyGOGC))
	mux.HandleFunc("GET /services/limits/usage", auth.RequireAdmin(sessions, authOpts, limits.ServeUsage))
	mux.HandleFunc("GET /services/limits/tags", auth.RequireAdmin(sessions, authOpts, limits.ServeTags))
	mux.HandleFunc("GET /services/logs", auth.RequireAdmin(sessions, authOpts, logs.ServeIndex))
	mux.HandleFunc("GET /services/logs/edit", auth.RequireAdmin(sessions, authOpts, logs.ServeEditLogs))
	mux.HandleFunc("POST /services/logs/edit", auth.RequireAdmin(sessions, authOpts, logs.ServeEditLogs))
	mux.HandleFunc("GET /services/logs/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewLog))
	mux.HandleFunc("POST /services/logs/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewLog))
	mux.HandleFunc("DELETE /services/logs/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewLog))
	mux.HandleFunc("GET /settings/updates/log/", auth.RequireAdmin(sessions, authOpts, logs.ServeUpdateLogsSettings))
	mux.HandleFunc("POST /settings/updates/log/", auth.RequireAdmin(sessions, authOpts, logs.ServeUpdateLogsSettings))
	mux.HandleFunc("GET /services/updates/log/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewUpdateLog))
	mux.HandleFunc("POST /services/updates/log/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewUpdateLog))
	mux.HandleFunc("DELETE /services/updates/log/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewUpdateLog))
	mux.HandleFunc("GET /services/crashlogs/log/", auth.RequireAdmin(sessions, authOpts, logs.ServeCrashlogsSettings))
	mux.HandleFunc("POST /services/crashlogs/log/", auth.RequireAdmin(sessions, authOpts, logs.ServeCrashlogsSettings))
	mux.HandleFunc("GET /services/crashlogs/log/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewCrashlogsLog))
	mux.HandleFunc("POST /services/crashlogs/log/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewCrashlogsLog))
	mux.HandleFunc("DELETE /services/crashlogs/log/raw", auth.RequireAdmin(sessions, authOpts, logs.ServeViewCrashlogsLog))
	mux.HandleFunc("GET /server/reboot", auth.RequireAdmin(sessions, authOpts, reboot.ServeReboot))
	mux.HandleFunc("POST /server/reboot", auth.RequireAdmin(sessions, authOpts, reboot.ServeReboot))
	mux.HandleFunc("GET /server/reboot/status", auth.RequireAdmin(sessions, authOpts, reboot.ServeRebootStatus))

	mux.HandleFunc("GET /server/swap", auth.RequireAdmin(sessions, authOpts, swap.ServeSwap))
	mux.HandleFunc("POST /server/swap/action/{action}", auth.RequireAdmin(sessions, authOpts, swap.ServeSwapAction))
	mux.HandleFunc("GET /server/swap/action-status", auth.RequireAdmin(sessions, authOpts, swap.ServeSwapActionStatus))
	mux.HandleFunc("GET /settings/caddy", auth.RequireAdmin(sessions, authOpts, caddySettings.ServeSettings))
	mux.HandleFunc("POST /settings/caddy", auth.RequireAdmin(sessions, authOpts, caddySettings.ServeSettings))
	mux.HandleFunc("GET /settings/caddy/metrics", auth.RequireAdmin(sessions, authOpts, caddySettings.ServeMetrics))
	mux.HandleFunc("GET /settings/php", auth.RequireAdmin(sessions, authOpts, phpSettings.ServePHP))
	mux.HandleFunc("GET /json/php/default_version/{username}", auth.RequireLogin(sessions, authOpts, phpSettings.ServePHPDefaultVersion))
	mux.HandleFunc("POST /json/php/default_version/{username}", auth.RequireLogin(sessions, authOpts, phpSettings.ServePHPDefaultVersion))
	mux.HandleFunc("POST /settings/php", auth.RequireAdmin(sessions, authOpts, phpSettings.ServePHP))
	mux.HandleFunc("GET /php/{username}/available", auth.RequireLogin(sessions, authOpts, phpSettings.ServePHPAvailableVersions))
	mux.HandleFunc("GET /php/{value}", auth.RequireLogin(sessions, authOpts, phpSettings.ServePHPVersion))
	mux.HandleFunc("POST /php/{value}", auth.RequireLogin(sessions, authOpts, phpSettings.ServePHPVersion))
	mux.HandleFunc("GET /server/migrate", auth.RequireAdmin(sessions, authOpts, migrate.ServeMigrate))
	mux.HandleFunc("POST /server/migrate", auth.RequireAdmin(sessions, authOpts, migrate.ServeMigrate))
	mux.HandleFunc("GET /server/migrate/status", auth.RequireAdmin(sessions, authOpts, migrate.ServeMigrateStatus))
	mux.HandleFunc("GET /server/migrate/logs", auth.RequireAdmin(sessions, authOpts, migrate.ServeMigrateLogs))
	mux.HandleFunc("GET /server/migrate/logs/{log_filename...}", auth.RequireAdmin(sessions, authOpts, migrate.ServeMigrateLog))
	mux.HandleFunc("GET /settings/custom-code", auth.RequireAdmin(sessions, authOpts, customCode.ServeCustomCode))
	mux.HandleFunc("POST /settings/custom-code", auth.RequireAdmin(sessions, authOpts, customCode.ServeCustomCode))
	mux.HandleFunc("POST /dashboard/usage-consent", auth.RequireAdmin(sessions, authOpts, general.HandleUsageConsent))
	mux.HandleFunc("GET /settings/general/usage-report", auth.RequireAdmin(sessions, authOpts, general.ServeUsageReportPreview))
	mux.HandleFunc("GET /settings/general", auth.RequireAdmin(sessions, authOpts, general.ServeGeneral))
	mux.HandleFunc("POST /settings/general", auth.RequireAdmin(sessions, authOpts, general.ServeGeneral))
	mux.HandleFunc("GET /settings/locales", auth.RequireLogin(sessions, authOpts, locales.ServeLocales))
	mux.HandleFunc("POST /settings/locales", auth.RequireLogin(sessions, authOpts, locales.ServeLocales))
	mux.HandleFunc("GET /settings/new-look", auth.RequireAdmin(sessions, authOpts, modules.ServeNewLook))
	mux.HandleFunc("POST /settings/new-look", auth.RequireAdmin(sessions, authOpts, modules.ServeNewLookApply))
	mux.HandleFunc("GET /settings/new-look/status", auth.RequireAdmin(sessions, authOpts, modules.ServeNewLookStatus))
	mux.HandleFunc("GET /settings/modules", auth.RequireAdmin(sessions, authOpts, modules.ServeModules))
	mux.HandleFunc("POST /settings/modules", auth.RequireAdmin(sessions, authOpts, modules.ServeModules))
	mux.HandleFunc("POST /settings/modules/plugins/install", auth.RequireAdmin(sessions, authOpts, modules.ServeInstallPlugin))
	mux.HandleFunc("POST /settings/modules/plugins/update", auth.RequireAdmin(sessions, authOpts, modules.ServeUpdatePlugin))
	mux.HandleFunc("POST /settings/modules/plugins/uninstall", auth.RequireAdmin(sessions, authOpts, modules.ServeUninstallPlugin))
	mux.HandleFunc("GET /api/docker-tags", auth.RequireAdmin(sessions, authOpts, updates.ServeDockerTags))
	mux.HandleFunc("POST /api/docker-tags", auth.RequireAdmin(sessions, authOpts, updates.ServeDockerTags))
	mux.HandleFunc("POST /settings/updates/update_now", auth.RequireAdmin(sessions, authOpts, updates.ServeUpdateNow))
	mux.HandleFunc("GET /settings/updates/update_now/status", auth.RequireAdmin(sessions, authOpts, updates.ServeUpdateNowStatus))
	mux.HandleFunc("GET /settings/updates", auth.RequireAdmin(sessions, authOpts, updates.ServeUpdates))
	mux.HandleFunc("POST /settings/updates", auth.RequireAdmin(sessions, authOpts, updates.ServeUpdates))
	mux.HandleFunc("GET /features", auth.RequireLogin(sessions, authOpts, features.ServeFeatures))
	mux.HandleFunc("POST /features", auth.RequireLogin(sessions, authOpts, features.ServeFeatures))
	mux.HandleFunc("GET /features/", auth.RequireLogin(sessions, authOpts, features.ServeFeatures))
	mux.HandleFunc("POST /features/", auth.RequireLogin(sessions, authOpts, features.ServeFeatures))
	mux.HandleFunc("GET /features/{plan}", auth.RequireLogin(sessions, authOpts, features.ServeFeatures))
	mux.HandleFunc("POST /features/{plan}", auth.RequireLogin(sessions, authOpts, features.ServeFeatures))
	mux.HandleFunc("GET /resellers", auth.RequireLogin(sessions, authOpts, resellers.ServeResellers))
	mux.HandleFunc("POST /resellers", auth.RequireLogin(sessions, authOpts, resellers.ServeResellers))
	mux.HandleFunc("GET /resellers/{action}/{username}", auth.RequireAdmin(sessions, authOpts, resellers.ServeEditForm))
	mux.HandleFunc("GET /account", auth.RequireLogin(sessions, authOpts, resellers.ServeAccount))
	mux.HandleFunc("GET /settings/open-panel", auth.RequireAdmin(sessions, authOpts, openpanelSettings.ServeOpenpanelSettings))
	mux.HandleFunc("POST /settings/open-panel", auth.RequireAdmin(sessions, authOpts, openpanelSettings.ServeOpenpanelSettings))
	mux.HandleFunc("GET /brand/{file}", auth.RequireAdmin(sessions, authOpts, handlers.ServeBrandFile))
	mux.HandleFunc("GET /settings/open-panel/country", auth.RequireAdmin(sessions, authOpts, handlers.ServeServerCountry))
	mux.HandleFunc("GET /settings/open-panel/theme-screenshot/{theme}", auth.RequireLogin(sessions, authOpts, handlers.ServeThemeScreenshot))
	mux.HandleFunc("POST /settings/open-panel/themes/install", auth.RequireAdmin(sessions, authOpts, openpanelSettings.ServeInstallTheme))
	mux.HandleFunc("POST /settings/open-panel/themes/uninstall", auth.RequireAdmin(sessions, authOpts, openpanelSettings.ServeUninstallTheme))
	mux.HandleFunc("POST /settings/open-panel/themes/update", auth.RequireAdmin(sessions, authOpts, openpanelSettings.ServeUpdateTheme))
	mux.HandleFunc("GET /settings/open-panel/themes/{theme}/customize", auth.RequireAdmin(sessions, authOpts, openpanelSettings.ServeThemeSettings))
	mux.HandleFunc("POST /settings/open-panel/themes/{theme}/customize", auth.RequireAdmin(sessions, authOpts, openpanelSettings.ServeThemeSettings))
	mux.HandleFunc("GET /settings/defaults", auth.RequireAdmin(sessions, authOpts, defaultsSettings.ServeDefaults))
	mux.HandleFunc("POST /settings/defaults", auth.RequireAdmin(sessions, authOpts, defaultsSettings.ServeDefaults))
	mux.HandleFunc("GET /settings/defaults/files", auth.RequireAdmin(sessions, authOpts, defaultsSettings.ServeDefaultsFiles))
	mux.HandleFunc("POST /settings/defaults/files", auth.RequireAdmin(sessions, authOpts, defaultsSettings.ServeDefaultsFiles))
	mux.HandleFunc("PUT /settings/defaults/files", auth.RequireAdmin(sessions, authOpts, defaultsSettings.ServeDefaultsFiles))
	mux.HandleFunc("DELETE /settings/defaults/files", auth.RequireAdmin(sessions, authOpts, defaultsSettings.ServeDefaultsFiles))
	mux.HandleFunc("GET /settings/defaults/files/{username}", auth.RequireLogin(sessions, authOpts, defaultsSettings.ServeUserFiles))
	mux.HandleFunc("POST /settings/defaults/files/{username}", auth.RequireLogin(sessions, authOpts, defaultsSettings.ServeUserFiles))
	mux.HandleFunc("GET /settings/api/endpoints", auth.RequireLogin(sessions, authOpts, apiSettings.ServeAPIEndpointsList))
	mux.HandleFunc("GET /settings/api/openapi.yaml", auth.RequireLogin(sessions, authOpts, apiSettings.ServeResellerSpec))
	mux.HandleFunc("GET /settings/api", auth.RequireLogin(sessions, authOpts, apiSettings.ServeAPISettings))
	mux.HandleFunc("POST /settings/api", auth.RequireAdmin(sessions, authOpts, apiSettings.ServeAPISettings))
	mux.HandleFunc("GET /settings/api/", auth.RequireLogin(sessions, authOpts, apiSettings.ServeAPISettings))
	mux.HandleFunc("POST /settings/api/", auth.RequireAdmin(sessions, authOpts, apiSettings.ServeAPISettings))
	mux.HandleFunc("GET /license", auth.RequireAdmin(sessions, authOpts, licensePage.ServeLicense))
	licenseOrder := &handlers.LicenseOrder{}
	go licenseOrder.Watch(context.Background(), 2*time.Minute)
	for path, h := range map[string]http.HandlerFunc{
		"GET /license/order": licenseOrder.ServeState, "POST /license/order/start": licenseOrder.ServeStart, "POST /license/order/confirm": licenseOrder.ServeConfirm,
		"POST /license/order/check": licenseOrder.ServeCheck, "POST /license/order/pay": licenseOrder.ServePay, "POST /license/order/forget": licenseOrder.ServeForget,
	} {
		mux.HandleFunc(path, auth.RequireAdmin(sessions, authOpts, h))
	}
	mux.HandleFunc("GET /license/key", auth.RequireAdmin(sessions, authOpts, licensePage.ServeLicenseKey))
	mux.HandleFunc("POST /license/key", auth.RequireAdmin(sessions, authOpts, licensePage.ServeLicenseKey))
	mux.HandleFunc("GET /license/info", auth.RequireAdmin(sessions, authOpts, licensePage.ServeLicenseInfo))
	mux.HandleFunc("POST /license/verify", auth.RequireAdmin(sessions, authOpts, licensePage.ServeLicenseVerify))
	mux.HandleFunc("DELETE /license/delete", auth.RequireAdmin(sessions, authOpts, licensePage.ServeLicenseDelete))
	mux.HandleFunc("GET /support/report", auth.RequireAdmin(sessions, authOpts, licensePage.ServeSupportReport))
	mux.HandleFunc("GET /domains/zone-templates", auth.RequireAdmin(sessions, authOpts, dnsTemplates.ServeDNSZoneTemplates))
	mux.HandleFunc("POST /domains/zone-templates", auth.RequireAdmin(sessions, authOpts, dnsTemplates.ServeDNSZoneTemplates))
	mux.HandleFunc("GET /configservercsf/iframe/", auth.RequireAdmin(sessions, authOpts, firewall.ServeCSFIframe))
	mux.HandleFunc("POST /configservercsf/iframe/", auth.RequireAdmin(sessions, authOpts, firewall.ServeCSFIframe))
	mux.HandleFunc("GET /security/center", auth.RequireAdmin(sessions, authOpts, securityCenter.ServeSecurityCenter))
	mux.HandleFunc("GET /security/center/system", auth.RequireAdmin(sessions, authOpts, securityCenter.ServeSystemSummary))
	mux.HandleFunc("POST /security/center", auth.RequireAdmin(sessions, authOpts, securityCenter.ServeSecurityCenter))
	mux.HandleFunc("POST /security/realtime", auth.RequireAdmin(sessions, authOpts, securityCenter.ServeRealtimeScan))
	mux.HandleFunc("GET /security/firewall", auth.RequireAdmin(sessions, authOpts, firewall.ServeFirewallSettings))
	mux.HandleFunc("GET /security/smtp-restrictions", auth.RequireAdmin(sessions, authOpts, smtpRestrictions.ServeSMTPRestrictions))
	mux.HandleFunc("POST /security/smtp-restrictions", auth.RequireAdmin(sessions, authOpts, smtpRestrictions.HandleSMTPRestrictions))
	// csf.pl's UI hardcodes this exact image URL, ServeMux matches it ahead of the general "/static/" pattern since it's more specific
	mux.HandleFunc("GET /static/configservercsf/{filename...}", auth.RequireAdmin(sessions, authOpts, firewall.ServeCSFImages))
	mux.HandleFunc("GET /login/token/{username}", auth.RequireLogin(sessions, authOpts, autologin.ServeLoginToken))
	mux.HandleFunc("GET /login/sso/{token}", apiLogin.HandleSSOLogin)
	mux.HandleFunc("GET /domains/file-templates", auth.RequireAdmin(sessions, authOpts, domainTemplates.ServeDomainTemplates))
	mux.HandleFunc("POST /domains/file-templates", auth.RequireAdmin(sessions, authOpts, domainTemplates.ServeDomainTemplates))
	mux.HandleFunc("GET /domains/vhost-templates", auth.RequireAdmin(sessions, authOpts, domainTemplates.ServeVhostTemplates))
	mux.HandleFunc("POST /domains/vhost-templates", auth.RequireAdmin(sessions, authOpts, domainTemplates.ServeVhostTemplates))
	// no auth wrapper, checks its own one-time HMAC code against openpanel.config instead
	mux.HandleFunc("POST /send_email", mailer.ServeSendEmail)
	mux.HandleFunc("GET /server/processes", auth.RequireAdmin(sessions, authOpts, processManager.ServeProcesses))
	mux.HandleFunc("GET /server/processes/{pid}/{action}", auth.RequireAdmin(sessions, authOpts, processManager.ServeProcessAction))
	mux.HandleFunc("POST /server/processes/{pid}/{action}", auth.RequireAdmin(sessions, authOpts, processManager.ServeProcessAction))
	mux.HandleFunc("GET /tasks", auth.RequireAdmin(sessions, authOpts, tasks.ServeTasks))
	mux.HandleFunc("GET /security/crowdsec", auth.RequireAdmin(sessions, authOpts, crowdsec.ServeCrowdSec))
	mux.HandleFunc("POST /security/crowdsec", auth.RequireAdmin(sessions, authOpts, crowdsec.ServeCrowdSec))
	mux.HandleFunc("POST /security/crowdsec/install", auth.RequireAdmin(sessions, authOpts, crowdsec.ServeCrowdSecInstall))
	mux.HandleFunc("GET /security/crowdsec/install/status", auth.RequireAdmin(sessions, authOpts, crowdsec.ServeCrowdSecInstallStatus))
	mux.HandleFunc("GET /security/imunify/", auth.RequireLogin(sessions, authOpts, imunify.ServeImunifyGUI))
	mux.HandleFunc("GET /security/imunify/assets/static/{filename...}", auth.RequireLogin(sessions, authOpts, imunify.ServeImunifyStatic))
	mux.HandleFunc("POST /security/imunify/install", auth.RequireAdmin(sessions, authOpts, imunify.ServeImunifyInstall))
	mux.HandleFunc("POST /security/imunify/{user}", auth.RequireLogin(sessions, authOpts, imunifyScan.HandleScanUser))
	mux.HandleFunc("GET /security/imunify/gui/status", auth.RequireLogin(sessions, authOpts, imunify.ServeImunifyGUIStatus))
	mux.HandleFunc("GET /security/imunify/install/status", auth.RequireAdmin(sessions, authOpts, imunify.ServeImunifyInstallStatus))
	// exempt from CSRF, proxies to a PHP app that handles its own CSRF
	mux.HandleFunc("GET /imav/{path...}", auth.RequireLogin(sessions, authOpts, imunify.ServeImunifyPHP))
	mux.HandleFunc("POST /imav/{path...}", auth.RequireLogin(sessions, authOpts, imunify.ServeImunifyPHP))
	mux.HandleFunc("GET /security/waf", auth.RequireAdmin(sessions, authOpts, waf.ServeWAFStatus))
	mux.HandleFunc("POST /security/waf", auth.RequireAdmin(sessions, authOpts, waf.ServeWAFStatus))
	mux.HandleFunc("GET /security/waf/rules", auth.RequireAdmin(sessions, authOpts, waf.ServeWAFRules))
	mux.HandleFunc("POST /security/waf/rules", auth.RequireAdmin(sessions, authOpts, waf.ServeWAFRules))
	mux.HandleFunc("GET /security/waf/view-rules", auth.RequireAdmin(sessions, authOpts, waf.ServeWAFViewRules))
	mux.HandleFunc("GET /security/waf/domains", auth.RequireLogin(sessions, authOpts, waf.ServeWAFDomains))
	mux.HandleFunc("GET /security/waf/rules/{target}", auth.RequireLogin(sessions, authOpts, waf.ServeWAFTargetRules))
	mux.HandleFunc("POST /security/waf/rules/{target}", auth.RequireLogin(sessions, authOpts, waf.ServeWAFTargetRules))
	mux.HandleFunc("GET /security/waf/logs", auth.RequireLogin(sessions, authOpts, waf.ServeWAFLogs))
	mux.HandleFunc("GET /security/waf/logs/{target}", auth.RequireLogin(sessions, authOpts, waf.ServeWAFLogs))
	mux.HandleFunc("POST /security/waf/logs/{target}", auth.RequireLogin(sessions, authOpts, waf.ServeWAFLogs))
	// resellers get their own users' domains, the module toggle and the rate limit stay admin only inside the handler
	mux.HandleFunc("GET /security/bot-control", auth.RequireLogin(sessions, authOpts, botControl.ServeBotControl))
	mux.HandleFunc("POST /security/bot-control", auth.RequireLogin(sessions, authOpts, botControl.ServeBotControl))
	mux.HandleFunc("GET /server/ssh", auth.RequireAdmin(sessions, authOpts, sshHandlers.ServeSSH))
	mux.HandleFunc("POST /server/ssh", auth.RequireAdmin(sessions, authOpts, sshHandlers.ServeSSH))
	mux.HandleFunc("GET /server/ssh/config", auth.RequireAdmin(sessions, authOpts, sshHandlers.ServeSSHFullConfig))
	mux.HandleFunc("POST /server/ssh/config", auth.RequireAdmin(sessions, authOpts, sshHandlers.ServeSSHFullConfig))
	mux.HandleFunc("GET /search/pages", auth.RequireLogin(sessions, authOpts, search.ServeSearchFilter))
	mux.HandleFunc("GET /search/websites", auth.RequireLogin(sessions, authOpts, search.ServeSearchWebsites))
	mux.HandleFunc("GET /search/websites/{site_name}", auth.RequireLogin(sessions, authOpts, search.ServeSearchWebsites))
	mux.HandleFunc("GET /search/domains/{query}", auth.RequireLogin(sessions, authOpts, search.ServeSearchDomains))
	mux.HandleFunc("GET /search/users", auth.RequireLogin(sessions, authOpts, search.ServeSearchUsers))
	mux.HandleFunc("GET /search/users/{username}", auth.RequireLogin(sessions, authOpts, search.ServeSearchUsers))
	mux.HandleFunc("GET /search/emails/{query}", license.RequireEnterprise(d.LicenseChecker, auth.RequireLogin(sessions, authOpts, emails.ServeSearchEmails)))
	// one segment only, ServeMux can't tell a wildcard for the rest from the exact "/domains/" route
	mux.HandleFunc("GET /domains/{domain_name}", auth.RequireAdmin(sessions, authOpts, search.ServeDomainOwner))
	mux.HandleFunc("GET /domains/dns-cluster", auth.RequireAdmin(sessions, authOpts, dnsCluster.ServeDNSCluster))
	mux.HandleFunc("POST /domains/dns-cluster", auth.RequireAdmin(sessions, authOpts, dnsCluster.ServeDNSCluster))
	mux.HandleFunc("GET /domains/dns-cluster/{ip}", auth.RequireAdmin(sessions, authOpts, dnsCluster.ServeDNSClusterInfo))
	mux.HandleFunc("POST /emails/install", auth.RequireAdmin(sessions, authOpts, emails.ServeEmailsInstall))
	mux.HandleFunc("GET /emails/install/status", auth.RequireAdmin(sessions, authOpts, emails.ServeEmailsInstallStatus))
	mux.HandleFunc("GET /emails/settings", auth.RequireAdmin(sessions, authOpts, emails.ServeEmailsSettings))
	mux.HandleFunc("POST /emails/settings", auth.RequireAdmin(sessions, authOpts, emails.ServeEmailsSettings))
	mux.HandleFunc("GET /emails/rspamd", auth.RequireAdmin(sessions, authOpts, emails.ServeRspamd))
	mux.HandleFunc("POST /emails/rspamd", auth.RequireAdmin(sessions, authOpts, emails.ServeRspamd))
	mux.HandleFunc("GET /emails/rspamd/status", auth.RequireAdmin(sessions, authOpts, emails.ServeRspamdStatus))
	mux.HandleFunc("GET /emails/rspamd/gui/{path...}", auth.RequireAdmin(sessions, authOpts, emails.ServeRspamdGUI))
	mux.HandleFunc("POST /emails/rspamd/gui/{path...}", auth.RequireAdmin(sessions, authOpts, emails.ServeRspamdGUI))
	// SECURITY: these 5 routes had no auth decorator before, see the comment above ServeUpdatePassword in emails.go, RequireLogin closes that gap
	mux.HandleFunc("POST /emails/api/update-password", auth.RequireLogin(sessions, authOpts, emails.ServeUpdatePassword))
	mux.HandleFunc("POST /emails/api/quota-set", auth.RequireLogin(sessions, authOpts, emails.ServeQuotaSet))
	mux.HandleFunc("POST /emails/api/quota-del", auth.RequireLogin(sessions, authOpts, emails.ServeQuotaDel))
	mux.HandleFunc("POST /emails/api/restrict", auth.RequireLogin(sessions, authOpts, emails.ServeRestrict))
	mux.HandleFunc("POST /emails/api/delete", auth.RequireLogin(sessions, authOpts, emails.ServeDeleteEmails))
	mux.HandleFunc("POST /emails/api/orphan-delete", auth.RequireLogin(sessions, authOpts, emails.ServeDeleteEmailOrphans))
	mux.HandleFunc("GET /emails/api/orphans", auth.RequireLogin(sessions, authOpts, emails.ServeEmailOrphans))
	mux.HandleFunc("GET /emails/api/permissions", auth.RequireLogin(sessions, authOpts, emails.ServeEmailPermissions))
	mux.HandleFunc("POST /emails/api/fix-permissions", auth.RequireLogin(sessions, authOpts, emails.ServeFixEmailPermissions))
	mux.HandleFunc("GET /emails/api/filter", auth.RequireLogin(sessions, authOpts, emails.ServeFilter))
	mux.HandleFunc("POST /emails/api/filter", auth.RequireLogin(sessions, authOpts, emails.ServeFilter))
	mux.HandleFunc("GET /emails/accounts", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsAccounts))
	mux.HandleFunc("POST /emails/accounts", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsAccounts))
	mux.HandleFunc("POST /emails/new", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsNew))
	mux.HandleFunc("GET /emails/queue", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsQueue))
	mux.HandleFunc("POST /emails/queue", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsQueue))
	mux.HandleFunc("POST /emails/queue/action", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsQueueAction))
	mux.HandleFunc("GET /emails/reports", auth.RequireAdmin(sessions, authOpts, emails.ServeEmailsReports))
	mux.HandleFunc("GET /emails/reports/view", auth.RequireAdmin(sessions, authOpts, emails.ServeReportsIndex))
	mux.HandleFunc("GET /emails/data/{filename}", auth.RequireAdmin(sessions, authOpts, emails.ServeShowReport))
	mux.HandleFunc("GET /emails/webmail/{email}", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsWebmailLink))
	mux.HandleFunc("GET /emails/configuration/{type}/{email}", auth.RequireLogin(sessions, authOpts, emails.ServeEmailsConfiguration))
	mux.HandleFunc("GET /emails/domain-limits", auth.RequireAdmin(sessions, authOpts, emails.ServeDomainLimits))
	mux.HandleFunc("GET /emails/deliverability", auth.RequireLogin(sessions, authOpts, emails.ServeDeliverability))
	mux.HandleFunc("GET /emails/track", auth.RequireLogin(sessions, authOpts, emails.ServeTrack))
	mux.HandleFunc("POST /emails/track/days", auth.RequireAdmin(sessions, authOpts, emails.ServeTrackDays))
	mux.HandleFunc("POST /emails/domain-limits/save-raw", auth.RequireAdmin(sessions, authOpts, emails.ServeDomainLimitsSaveRaw))
	mux.HandleFunc("GET /emails/domain-limits/hits", auth.RequireAdmin(sessions, authOpts, emails.ServeDomainLimitsHits))
	mux.HandleFunc("POST /emails/domain-limits/api", auth.RequireAdmin(sessions, authOpts, emails.ServeDomainLimitsAPI))
	mux.HandleFunc("GET /terminal", auth.RequireAdmin(sessions, authOpts, terminal.ServeHostTerminalPage))
	mux.HandleFunc("GET /terminal/{username}/{container_name}", auth.RequireAdmin(sessions, authOpts, terminal.ServeUserTerminalPage))
	mux.HandleFunc("POST /terminal/authorize", auth.RequireAdmin(sessions, authOpts, terminal.ServeTerminalAuthorize))
	mux.HandleFunc("GET /ws/terminal", auth.RequireAdmin(sessions, authOpts, terminal.ServeHostTerminalWS))
	mux.HandleFunc("GET /ws/terminal/{username}/{container_name}", auth.RequireAdmin(sessions, authOpts, terminal.ServeUserTerminalWS))
	mux.HandleFunc("GET /user/import", auth.RequireLogin(sessions, authOpts, importer.ServeImportUser))
	mux.HandleFunc("GET /import/{panel_type}", auth.RequireLogin(sessions, authOpts, importer.ServeImportFromBackup))
	mux.HandleFunc("POST /import/{panel_type}", auth.RequireLogin(sessions, authOpts, importer.ServeImportFromBackup))
	mux.HandleFunc("GET /import/user/log/{log_filename...}", auth.RequireAdmin(sessions, authOpts, importer.ServeViewTransferImportLog))
	mux.HandleFunc("GET /import/account/log/{log_filename...}", auth.RequireLogin(sessions, authOpts, importer.ServeViewAccountImportLog))
	mux.HandleFunc("POST /import/upload", auth.RequireLogin(sessions, authOpts, importer.ServeImportUpload))
	mux.HandleFunc("GET /json/backup-files", auth.RequireLogin(sessions, authOpts, importer.ServeListBackupFiles))
	mux.HandleFunc("GET /json/transfers", auth.RequireAdmin(sessions, authOpts, importer.ServeListTransfers))
	mux.HandleFunc("GET /json/transfers/{username}", auth.RequireLogin(sessions, authOpts, importer.ServeListTransfersFor))

	mux.HandleFunc("GET /user/export/status/{username}", auth.RequireLogin(sessions, authOpts, users.ServeUserExportStatus))
	mux.HandleFunc("POST /user/export/create/{username}", auth.RequireLogin(sessions, authOpts, users.ServeUserExportCreate))
	mux.HandleFunc("GET /user/export/download/{username}/{filename...}", auth.RequireLogin(sessions, authOpts, users.ServeUserExportDownload))
	mux.HandleFunc("POST /user/export/delete/{username}", auth.RequireLogin(sessions, authOpts, users.ServeUserExportDelete))
	mux.HandleFunc("GET /import/transfer/", auth.RequireAdmin(sessions, authOpts, importer.ServeImportTransfer))
	mux.HandleFunc("POST /import/transfer/", auth.RequireAdmin(sessions, authOpts, importer.ServeImportTransfer))
	mux.HandleFunc("POST /import/transfer/test", auth.RequireAdmin(sessions, authOpts, importer.ServeImportTransferTest))
	mux.HandleFunc("POST /import/transfer/bulk", auth.RequireAdmin(sessions, authOpts, importer.ServeImportTransferBulk))
	// no auth wrapper, these are public files
	mux.HandleFunc("GET /{filename}", generalStatic.ServeFile)

	handlers.BulkRoutes(mux, sessions, authOpts, users, domains)

	licensed := func() bool { return d.LicenseChecker != nil && d.LicenseChecker.Valid() }
	clusterManager := &cluster.Manager{
		Sessions: sessions, DB: d.AdminDB, MySQL: d.MySQL, Licensed: licensed, AdminPort: d.AdminPortValue,
		UIPref:          handlers.UIPref,
		DashboardLayout: func(userID int64) string { return handlers.DashboardLayoutJSON(d.AdminDB, userID) },
		PublicIP:        d.PublicIP, Hostname: d.ServerHostname, Version: d.PanelVersion, ValidateSessionIP: d.ValidateSessionIP,
		Notifications: handlers.ClusterNotifications, LatestSource: handlers.ClusterLatestVersion,
		Summaries:     handlers.ClusterSummaries(d.MySQL),
		SummariesDay:  handlers.ClusterSummariesDay(d.MySQL),
		SummaryHealth: handlers.ClusterSummaryHealth(d.MySQL),
		DashCounts:    handlers.ClusterDashCounts(d.MySQL),
		RspamdOn:      handlers.RspamdOn,
		Backups:       backupsV2.Commands(),
	}
	backupsV2.Cluster = clusterManager
	cluster.DropFeaturesCache = handlers.DropFeaturesCache
	cluster.LowPrio = handlers.LowPrio
	server.TrustedProxy = clusterManager.IsMasterAddr
	go clusterManager.LearnMasterAddr()
	clusterManager.RunBackground()
	clusterManager.ResumeMoves()
	handlers.ChromeClusterSwitcher = clusterManager.SwitcherTag
	handlers.ChromeClusterCount = clusterManager.ClusterCount
	handlers.ClusterManager = clusterManager
	clusterPage := &handlers.Cluster{Sessions: sessions, Manager: clusterManager, Licensed: licensed}
	licensePage.Servers = func() (out []handlers.LicenseServer) {
		for _, h := range clusterManager.HealthByIP() {
			out = append(out, handlers.LicenseServer{IP: h.Address, Name: h.Name, Version: h.Version, Accounts: h.Users, Domains: h.Domains, Online: h.Online, Here: h.ID == cluster.LocalNode, Paused: h.Paused})
		}
		return out
	}
	handlers.SecurityClusterManager = clusterManager
	clusterAdmin := func(h http.HandlerFunc) http.HandlerFunc { return auth.RequireAdmin(sessions, authOpts, h) }
	mux.HandleFunc("GET /server/cluster", clusterAdmin(clusterPage.ServePage))
	mux.HandleFunc("GET /server/cluster/health", clusterAdmin(clusterPage.ServeHealth))
	mux.HandleFunc("GET /server/cluster/diff", clusterAdmin(clusterPage.ServeDiff))
	mux.HandleFunc("POST /server/cluster/join-code", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleJoinCode)))
	mux.HandleFunc("POST /server/cluster/invite", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleInvite)))
	mux.HandleFunc("POST /server/cluster/add", clusterAdmin(clusterPage.SuperAdmin(clusterPage.RequireLicense(clusterPage.HandleAdd))))
	mux.HandleFunc("POST /server/cluster/remove", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleRemove)))
	mux.HandleFunc("POST /server/cluster/sync", clusterAdmin(clusterPage.SuperAdmin(clusterPage.RequireLicense(clusterPage.HandleSync))))
	mux.HandleFunc("POST /server/cluster/pull", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandlePull)))
	mux.HandleFunc("POST /server/cluster/settings", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleSlaveSettings)))
	mux.HandleFunc("POST /server/cluster/rollback", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleRollback)))
	mux.HandleFunc("POST /server/cluster/leave", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleLeave)))
	mux.HandleFunc("POST /server/cluster/pause", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandlePause)))
	mux.HandleFunc("POST /server/cluster/color", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleColor)))
	mux.HandleFunc("POST /server/cluster/promote", clusterAdmin(clusterPage.SuperAdmin(clusterPage.RequireLicense(clusterPage.HandlePromote))))
	mux.HandleFunc("POST /server/cluster/update", clusterAdmin(clusterPage.SuperAdmin(clusterPage.RequireLicense(clusterPage.HandleUpdate))))
	mux.HandleFunc("POST /server/cluster/move", clusterAdmin(clusterPage.SuperAdmin(clusterPage.RequireLicense(clusterPage.HandleMove))))
	mux.HandleFunc("POST /server/cluster/move/{id}/{action}", clusterAdmin(clusterPage.SuperAdmin(clusterPage.HandleMoveFinish)))
	apiCluster := func(h http.HandlerFunc) http.HandlerFunc {
		return handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPISuperAdmin(handlers.APIUI(clusterPage.SuperAdmin(h))))
	}
	mux.HandleFunc("GET /api/server/cluster", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(handlers.APIUI(clusterPage.ServeHealth))))
	mux.HandleFunc("GET /api/server/cluster/diff", handlers.RequireAPIFeatureEnabled(apiAuth.RequireAPIAdmin(handlers.APIUI(clusterPage.ServeDiff))))
	mux.HandleFunc("POST /api/server/cluster/join-code", apiCluster(clusterPage.HandleJoinCode))
	mux.HandleFunc("POST /api/server/cluster/invite", apiCluster(clusterPage.HandleInvite))
	mux.HandleFunc("POST /api/server/cluster/add", apiCluster(clusterPage.RequireLicense(clusterPage.HandleAdd)))
	mux.HandleFunc("POST /api/server/cluster/remove", apiCluster(clusterPage.HandleRemove))
	mux.HandleFunc("POST /api/server/cluster/sync", apiCluster(clusterPage.RequireLicense(clusterPage.HandleSync)))
	mux.HandleFunc("POST /api/server/cluster/pull", apiCluster(clusterPage.HandlePull))
	mux.HandleFunc("POST /api/server/cluster/settings", apiCluster(clusterPage.HandleSlaveSettings))
	mux.HandleFunc("POST /api/server/cluster/rollback", apiCluster(clusterPage.HandleRollback))
	mux.HandleFunc("POST /api/server/cluster/leave", apiCluster(clusterPage.HandleLeave))
	mux.HandleFunc("POST /api/server/cluster/pause", apiCluster(clusterPage.HandlePause))
	mux.HandleFunc("POST /api/server/cluster/color", apiCluster(clusterPage.HandleColor))
	mux.HandleFunc("POST /api/server/cluster/promote", apiCluster(clusterPage.RequireLicense(clusterPage.HandlePromote)))
	mux.HandleFunc("POST /api/server/cluster/update", apiCluster(clusterPage.RequireLicense(clusterPage.HandleUpdate)))
	mux.HandleFunc("POST /api/server/cluster/move", apiCluster(clusterPage.RequireLicense(clusterPage.HandleMove)))
	mux.HandleFunc("POST /api/server/cluster/move/check", apiCluster(clusterPage.RequireLicense(clusterPage.HandleMoveCheck)))
	mux.HandleFunc("POST /api/server/cluster/move/{id}/{action}", apiCluster(clusterPage.HandleMoveFinish))

	csrfMiddleware := csrf.Protect(deriveCSRFKey(d.SecretKey),
		csrf.FieldName("csrf_token"),
		csrf.RequestHeader("X-CSRFToken"),
		csrf.Secure(d.UseTLS),
		csrf.Path("/"),
		csrf.ErrorHandler(handlers.CSRFErrorHandler()),
	)

	auth.WriteGuard = handlers.SuspendedGuard(d.MySQL, sessions)

	var handler http.Handler = handlers.NotFoundHandler(mux)
	handler = handlers.SecurityRecheckMiddleware(handler)
	handler = handlers.ActivityMiddleware(handler)
	handler = handlers.ErrorPageMiddleware(handler)
	handler = handlers.RecoverMiddleware(handler)
	handler = auth.ValidateSessionIPMiddleware(sessions, authOpts)(handler)
	handler = auth.WithUserLoader(sessions, d.AdminDB)(handler)

	// gorilla/csrf can't skip single routes, so the chain splits here: /send_email, /imav/, the Rspamd interface and the token routes under /api/ have their own auth
	apiCSRFExemptExceptions := map[string]bool{
		"/api/tour/complete":      true,
		"/api/quickstart/dismiss": true,
		"/api/docker-tags":        true,
	}
	withoutCSRF := handler
	handler = csrfMiddleware(handler)
	handler = func(csrfProtected, exempt http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/send_email" || strings.HasPrefix(r.URL.Path, "/imav/") || strings.HasPrefix(r.URL.Path, "/emails/rspamd/gui/") ||
				(strings.HasPrefix(r.URL.Path, "/api/") && !apiCSRFExemptExceptions[r.URL.Path]) {
				exempt.ServeHTTP(w, r)
				return
			}
			csrfProtected.ServeHTTP(w, r)
		})
	}(handler, withoutCSRF)
	if !d.UseTLS {
		// without this a panel still on plain HTTP would reject every POST that has no referer
		next := handler
		handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			next.ServeHTTP(w, csrf.PlaintextHTTPRequest(r))
		})
	}

	// inside gzip so proxied pages get compressed for the browser, outside csrf and sessions since the target server runs its own
	handler = clusterManager.Middleware(handler)

	handler = handlers.GzipMiddleware(handler)

	// outermost: optional network-level Basic Auth gate, checked before sessions, CSRF, or routing
	handler = auth.BasicAuthMiddleware(d.BasicAuthEnabled, d.BasicAuthUsername, d.BasicAuthPassword)(handler)

	return handler, nil
}

// deriveCSRFKey derives the CSRF key from the same on-disk secret as the session key but independently (see auth.deriveKey for why), hashed to the 32 bytes gorilla/csrf's AES-256 needs
func deriveCSRFKey(secret string) []byte {
	sum := sha256.Sum256([]byte("csrf:" + secret))
	return sum[:]
}

func atoiDefault(s string, fallback int) int {
	if s == "" {
		return fallback
	}
	n := 0
	for _, c := range s {
		if c < '0' || c > '9' {
			return fallback
		}
		n = n*10 + int(c-'0')
	}
	return n
}

func osHostname() string {
	h, err := os.Hostname()
	if err != nil {
		return "OpenPanel"
	}
	return h
}

// detectPublicIP asks the IP services, and when none answers dials a UDP "connection" to learn the local address
func detectPublicIP() string {
	if ip := iplookup.PublicIP(context.Background(), config.Openpanel().Get("PANEL", iplookup.IPKey, "")); ip != "" {
		return ip
	}
	conn, err := net.Dial("udp", "8.8.8.8:80")
	if err != nil {
		return "Unknown"
	}
	defer conn.Close()
	addr, ok := conn.LocalAddr().(*net.UDPAddr)
	if !ok {
		return "Unknown"
	}
	return addr.IP.String()
}

func openpanelVersion() string {
	out, err := exec.Command("opencli", "version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

// adminPortAtStartup computes the admin port once at process startup, not re-queried per request
func adminPortAtStartup() string {
	out, err := exec.Command("opencli", "admin", "port").Output()
	if err != nil {
		return "2087"
	}
	port := strings.TrimSpace(string(out))
	n, err := strconv.Atoi(port)
	if err != nil || n < 0 || n > 65535 {
		return "2087"
	}
	return port
}

// clusterExec is "servers", "find user|domain NAME" or "run all|SERVER, opencli args"
func clusterImage(args []string) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, err)
		if errors.Is(err, cluster.ErrNotSlave) {
			return 3
		}
		return 1
	}
	switch {
	case args[0] == "info" && len(args) == 2:
		info, err := cluster.MasterImageInfo(args[1])
		if err != nil {
			return fail(err)
		}
		fmt.Println(info.Digest, info.ID)
		return 0
	case args[0] == "pull" && len(args) == 3:
		if err := cluster.PullFromMaster(args[1], args[2]); err != nil {
			return fail(err)
		}
		return 0
	case args[0] == "file" && (len(args) == 3 || len(args) == 2):
		// file <url> <dest> downloads, file <url> only checks it exists; exit 4 when it doesn't
		dest := ""
		if len(args) == 3 {
			dest = args[2]
		}
		if err := cluster.FileFromMaster(args[1], dest); err != nil {
			if errors.Is(err, cluster.ErrFileNotFound) {
				return 4
			}
			return fail(err)
		}
		return 0
	}
	fmt.Fprintln(os.Stderr, "usage: openadmin cluster-image info <image> | pull <image> <skopeo destination> | file <url> [dest]")
	return 2
}

func clusterExec(args []string) int {
	fail := func(err error) int {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	switch {
	case args[0] == "servers":
		for _, name := range cluster.Servers() {
			fmt.Println(name)
		}
		return 0
	case args[0] == "find" && len(args) == 3:
		names, err := cluster.Find(args[1], args[2])
		if err != nil {
			return fail(err)
		}
		for _, name := range names {
			fmt.Println(name)
		}
		return 0
	case args[0] == "forget-admin" && len(args) == 2:
		failed, err := cluster.ForgetAdmin(args[1])
		if err != nil {
			return fail(err)
		}
		for name, msg := range failed {
			fmt.Fprintf(os.Stderr, "%s: %s\n", name, msg)
		}
		if len(failed) > 0 {
			return 1
		}
		return 0
	case args[0] == "run" && len(args) > 3 && args[2] == "--":
		results, err := cluster.Exec(args[1], args[3:])
		if err != nil {
			return fail(err)
		}
		if err := json.NewEncoder(os.Stdout).Encode(results); err != nil {
			return fail(err)
		}
		return 0
	}
	return fail(errors.New("usage: openadmin cluster-exec servers | find user|domain NAME | forget-admin NAME | run all|SERVER -- COMMAND [ARGS]"))
}

// dailySummaryCLI saves the admin daily summary of a day, yesterday by default, a master asks every member for its part
func dailySummaryCLI(args []string) int {
	day := ""
	for i := 0; i < len(args); i++ {
		switch {
		case args[i] == "--date" && i+1 < len(args):
			day = args[i+1]
			i++
		case strings.HasPrefix(args[i], "--date="):
			day = strings.TrimPrefix(args[i], "--date=")
		default:
			fmt.Fprintln(os.Stderr, "usage: openadmin daily-summary [--date YYYY-MM-DD]")
			return 1
		}
	}
	db, err := mysqldb.Open()
	if err != nil {
		fmt.Fprintln(os.Stderr, "MySQL is not available:", err)
		return 1
	}
	cluster.CLILicensed = license.CachedValid
	handlers.ClusterManager = cluster.CLIManager(db, 2*time.Minute)
	path, err := handlers.GenerateDailySummary(db, day, osHostname())
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		return 1
	}
	fmt.Println("Daily summary saved to " + path)
	return 0
}
