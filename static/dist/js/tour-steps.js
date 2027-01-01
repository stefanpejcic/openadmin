/* OpenPanel UI product tour - step definitions, grouped by page in walkthrough order.
   Add new pages by appending more entries with the matching `path`. */
window.TOUR_HOOKS = {
    openProfileMenu: function () {
        var btn = document.getElementById('user-btn-info');
        var menu = document.getElementById('popup-menu');
        if (btn && menu && menu.classList.contains('hidden')) btn.click();
    },
    closeProfileMenu: function () {
        var btn = document.getElementById('user-btn-info');
        var menu = document.getElementById('popup-menu');
        if (btn && menu && !menu.classList.contains('hidden')) btn.click();
    }
};

// not in the menu without an Enterprise license
window.TOUR_ENTERPRISE_PATHS = ['/resellers', '/user/import', '/domains/dns-cluster', '/services/ftp'];

// the only pages of the tour a reseller can open
window.TOUR_RESELLER_PATHS = ['/dashboard', '/account', '/plans', '/features', '/users', '/user/new', '/user/import', '/domains', '/domains/dns', '/services/ftp', '/security/2fa', '/security/passkeys', '/server/resource-usage', '/settings/locales'];

// reseller is the text resellers get instead, false leaves the step out for them
// resellerOnly is a page administrators don't have
// element can list several targets, the first one that shows on the page is used
window.TOUR_STEPS = [
    {
        path: '/dashboard',
        element: '.op-hero-say',
        title: 'What needs you first',
        description: 'The most urgent thing on this server right now, with a button that takes you to it. If more is waiting, it is listed under the button.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#tour-resource-usage',
        title: 'Resource usage',
        description: 'Updated periodically. Hover over it to see details like CPU cores or partition names. Click it to jump to Process Manager, sorted by that resource so you can see exactly what’s using it.',
        reseller: 'Load, CPU, RAM and disk of the server, updated periodically.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/dashboard',
        element: '#tour-quick-summary',
        title: 'Quick summary',
        description: 'How many servers, containers, users, domains, websites and packages you have, added up over all servers on a multi-server master.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#page-tabs',
        title: 'Other pages of an area',
        description: 'Click the name of the page for the other pages of the same area, here the daily summary and your other servers. Every page has this.',
        reseller: 'Click the name of the page for the other pages of the same area. Every page has this.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#page-tabs a[href="/server/cluster"], .op-pages a[href="/server/cluster"]',
        title: 'Multi-server',
        description: 'Add your other servers here and manage all of them from this panel.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#tour-usage-graphs',
        title: 'Widgets',
        description: 'Use the arrow to collapse a widget, it stays that way on your account. On a multi-server master, each server gets its own line in Resource usage, click a server name to show only that one.',
        reseller: 'Use the arrow to collapse a widget, it stays that way on your account.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#tour-tasks',
        title: 'Tasks',
        description: 'Background tasks running right now, like backups or imports, on every server of the cluster.',
        side: 'left',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#cluster-health-widget',
        title: 'Cluster',
        description: 'Every server of your multi-server cluster with its health, users, domains, version and unread notifications. Click a value to open that page filtered to the server.',
        side: 'left',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#tour-user-activity',
        title: 'User activity',
        description: 'The combined activity log for all users. OpenPanel records 260+ actions across the panel for full transparency.',
        reseller: 'What your users did in their panels, newest first.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#tour-latest-news',
        title: 'Latest news',
        description: 'Articles from the OpenPanel blog, mostly new features, tips and tricks.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#tour-system-info',
        title: 'System information',
        description: 'Your server in layers: OpenPanel, the operating system, the kernel and the hardware. A layer that needs an update or a restart gets a button.',
        reseller: 'How long the server has been up, its hostname and hardware.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#op-find, #searchInput',
        title: 'Search',
        description: 'Press Ctrl and K on any page to find a page, user, domain or website, and open it with Enter.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#op-messages-btn',
        title: 'Recent messages',
        description: 'Messages that already disappeared from the corner of the screen are kept here.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/dashboard',
        element: '#tour-notifications-link',
        title: 'Notifications',
        description: 'Shows how many alerts you haven’t read. Choose what you get notified about in Settings → Notifications.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#tour-main-menu, #sidebar_toggle_button',
        title: 'Main menu',
        description: 'Accounts, hosting plans, domains, settings and the rest of OpenPanel’s features live here. The button next to the page name hides it.',
        reseller: 'Your accounts, plans, domains, websites, emails and settings are here.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#server-menu',
        title: 'Server',
        description: 'Everything about the server itself: resource usage, processes, swap, SSH access, root password, server time, reboot and migration.',
        reseller: 'How much of the server is in use. Everything else on the server is up to your administrator.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/dashboard',
        element: '#popup-menu',
        title: 'Profile menu',
        description: 'Click your profile at the bottom of the sidebar to see the OpenPanel version, change the theme, open the documentation of the page you’re on, or sign out.',
        side: 'right',
        align: 'start',
        opener: '#user-btn-info',
        beforeShow: 'openProfileMenu',
        beforeHide: 'closeProfileMenu'
    },
    {
        path: '/dashboard',
        element: '#tour-report-bug-link',
        title: 'Found a bug?',
        description: 'Help us improve by reporting bugs to our developers on GitHub.',
        side: 'top',
        align: 'end'
    },
    {
        path: '/license',
        element: '#license-key',
        title: 'License key',
        description: 'Add your OpenPanel Enterprise key to unlock more features: unlimited accounts, emails, FTP, resellers, multi-server and more.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/license',
        element: '#save_license_btn',
        title: 'Save key',
        description: 'Click Save key, then Restart OpenAdmin in the message that shows up.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/license',
        element: '#tour-generate-report-btn',
        title: 'Generate report',
        description: 'When you ask for help, generate a report about this server and add it to your question.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/settings/general',
        element: '#page-tabs',
        title: 'Settings',
        description: 'Click the name of the page for the other settings: OpenPanel, user defaults, modules and more. Pages with many sections also have their own menu on the left.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/settings/general',
        element: '#domain',
        title: 'Domain',
        description: 'Set the domain or IP address used for accessing both the user panel and the admin panel.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/general',
        element: '#ports',
        title: 'Ports',
        description: 'Custom ports can also be set here. If you’re using Cloudflare, make sure to use Full SSL mode on non-standard HTTPS ports to avoid errors.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/general',
        element: '#devmode',
        title: 'Debugging (dev mode)',
        description: 'Dev mode logs detailed info for both the user and admin panels. Keep it off in production and only use it when debugging something.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/open-panel',
        element: '#brand',
        title: 'Branding',
        description: 'Set the name, logo and favicon users see. Upload an image or use a link to one.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/open-panel',
        element: '#tour-menu-style',
        title: 'Menu style',
        description: 'Choose the default menu for OpenPanel users - Classic, with expandable groups, or Modern, with one link per area and its pages as tabs. It also switches the OpenAdmin menu right after saving.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/settings/open-panel',
        element: '#nameservers',
        title: 'Domains & DNS',
        description: 'Configure nameservers if you’ll be using DNS on this server. If not - for example if you’re using Cloudflare NS - you can skip this.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/open-panel',
        element: '#tour-save-openpanel-btn',
        title: 'Save changes',
        description: 'Click Save changes when done.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/notifications',
        element: '#tour-notifications-table',
        title: 'Notifications',
        description: 'System alerts and selected user and admin actions. Click one in the list to see its details, where you can acknowledge, snooze or delete it.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/notifications',
        element: '#tour-bulk-actions',
        title: 'Bulk actions',
        description: 'Click Acknowledge all or Delete all to do it for every notification at once.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/notifications',
        element: '#tour-notifications-search',
        title: 'Search',
        description: 'Search through your notifications.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/notifications',
        element: '#tour-edit-settings-link',
        title: 'Edit settings',
        description: 'Click Edit settings to choose what you get notified about.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/settings/notifications',
        element: '#email',
        title: 'Email',
        description: 'Notifications and daily usage reports are sent to these addresses.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#webhook_url',
        title: 'Webhooks',
        description: 'Alerts can also be sent to a webhook URL instead of (or in addition to) email.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#services',
        title: 'Services',
        description: 'Get notified when a service is down or not responding.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#thresholds',
        title: 'Resource usage',
        description: 'Receive a notification when resource usage exceeds a threshold.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#server-actions',
        title: 'Server actions',
        description: 'Receive a notification when a certain action is detected on the server.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#website-traffic',
        title: 'Website traffic',
        description: 'Detects unusual traffic that can mean a DDoS attack.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#user-actions',
        title: 'User actions',
        description: 'Get notified whenever an action occurs in the admin or user panels.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#smtp',
        title: 'SMTP',
        description: 'Set the SMTP server that sends email notifications to administrators and OpenPanel users.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/notifications',
        element: '#tour-save-changes-btn',
        title: 'Save changes',
        description: 'Click Save changes when you’re done.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/account',
        element: '#brandingSection',
        title: 'Your branding',
        description: 'Your name, logo, favicon and support link, shown to your users instead of the server’s.',
        resellerOnly: true,
        side: 'top',
        align: 'start'
    },
    {
        path: '/account',
        element: '#themeSection',
        title: 'Theme for your users',
        description: 'Choose how OpenPanel looks for your accounts. Click the magnifier to see a theme in full size.',
        resellerOnly: true,
        side: 'top',
        align: 'start'
    },
    {
        path: '/plans',
        element: '#exiting_users',
        title: 'User packages',
        description: 'Packages set what resources and which features users get.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/plans',
        element: '.plan-menu-btn, #tour-plans-edit',
        title: 'Edit',
        description: 'Edit or delete a package here.',
        side: 'left',
        align: 'start'
    },
    {
        path: '/plans',
        element: '#tour-create-plan-btn',
        title: 'Create new',
        description: 'Click Create new to add a new package.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/features',
        element: '#manage',
        title: 'Feature sets',
        description: 'Feature sets decide which features in the user panel are available to users on each package. Select an existing one here to edit it, or create a new one above.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/features/default',
        element: '#tour-features-grid',
        title: 'Features',
        description: 'Turn each feature on or off individually for this feature set. A feature marked Module disabled has no effect until its module is turned on.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/features/default',
        element: '#tour-bulk-features',
        title: 'Bulk actions',
        description: 'Use Enable all or Disable all to turn on or off every feature at once.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/features/default',
        element: '#tour-features-search',
        title: 'Search',
        description: 'Search for a specific feature.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/features/default',
        element: '#tour-save-features-btn',
        title: 'Save',
        description: 'Click Save when done. The user panel needs to be restarted to show the new features to users.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/settings/modules',
        element: '#tour-modules-grid',
        title: 'Modules',
        description: 'Modules are features of the user panel. For example, enable Emails to give users mailboxes, or Varnish to let them control caching.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/settings/modules',
        element: '#tour-bulk-modules',
        title: 'Bulk actions',
        description: 'Use Enable all or Disable all to turn on or off every module at once.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/settings/modules',
        element: '#tour-modules-filters',
        title: 'Filters',
        description: 'Show only enabled or disabled modules, or only Community, Enterprise or plugins.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/settings/modules',
        element: '#tour-save-modules-btn',
        title: 'Save changes',
        description: 'Click Save changes when done. The user panel needs to be restarted to start modules.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/settings/defaults',
        element: '#webserver',
        title: 'Webserver',
        description: 'The default webserver for new user accounts. You can choose another one when creating an account.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/defaults',
        element: '#MYSQL_TYPE',
        title: 'Database',
        description: 'The default database server for new user accounts: MySQL, MariaDB or Percona. You can choose another one when creating an account.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/defaults',
        element: '#varnish',
        title: 'Varnish cache',
        description: 'Turn Varnish on or off by default for new user accounts.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/defaults',
        element: '#default-php',
        title: 'Default PHP version',
        description: 'The default PHP version for new domains.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/defaults',
        element: '#autostart-services',
        title: 'Autostart services',
        description: 'Services that start when an account is created. Only choose what users will need, OpenPanel starts the others when they’re used, for example MySQL when its page is opened.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/defaults',
        element: '#services',
        title: 'Services',
        description: 'Set CPU/RAM limits for the user services, their versions, and other environment variables.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/defaults',
        element: '#tour-save-defaults-btn',
        title: 'Save',
        description: 'Click Save when done.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/users',
        element: '#exiting_users',
        title: 'User accounts',
        description: 'View current OpenPanel accounts. You can search, and sort by status or by column.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/users',
        element: '#dropdownToggleButton',
        title: 'Show columns',
        description: 'Click Show columns to choose what the table shows.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/users',
        element: '#tour-create-user-btn',
        title: 'Create new',
        description: 'Click Create new to create a new account.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/user/new',
        element: '#admin_username',
        title: 'Account details',
        description: 'Set a username, email and password for the new account.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/user/new',
        element: '#tour-user-plan',
        title: 'Package',
        description: 'Choose a package. It sets the disk, CPU, memory and other limits.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/user/new',
        element: '#tour-user-advanced',
        title: 'Server options',
        description: 'Choose the webserver, database type and Varnish. On Enterprise, you can also set a reseller for this user.',
        reseller: 'Choose the webserver, database type and Varnish.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/user/new',
        element: '#CreateUserButton',
        title: 'Create user',
        description: 'Click Create user and wait for it to finish.',
        side: 'top',
        align: 'end'
    },
    {
        path: '/resellers',
        element: '#exiting_users',
        title: 'Resellers',
        description: 'Resellers create and manage their own customers, within the limits you set. Once enabled, they are listed here with their usage.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/resellers',
        element: '#tour-create-reseller-btn',
        title: 'Create new',
        description: 'Click it to create a new reseller.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/administrators',
        element: '#exiting_users',
        title: 'Administrators',
        description: 'Everyone who manages this server in OpenAdmin. On Enterprise, you can create more accounts, for example for your support team.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/user/import',
        element: '#tour-import-type',
        title: 'Backup type',
        description: 'Select the panel the backup was made with: OpenPanel, cPanel, CyberPanel or DirectAdmin. All except OpenPanel also need a package for the new account.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/user/import',
        element: '#path',
        title: 'Backup file',
        description: 'Select a backup that’s already on this server, or upload one.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/user/import',
        element: '#ImportUserButton',
        title: 'Import',
        description: 'Click Import from backup to start.',
        side: 'top',
        align: 'end'
    },
    {
        path: '/user/import',
        element: '#tour-import-view-logs',
        title: 'View logs',
        description: 'Click View logs to see past and running imports.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/domains',
        element: '#domains_table, #domains',
        title: 'Domains',
        description: 'All domains with their requests, PHP version, webserver, SSL, WAF and owner.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/domains',
        element: '.domain-menu-btn, #tour-domains-actions',
        title: 'Actions',
        description: 'Edit DNS, suspend or unsuspend, manage SSL, edit the vhost or Caddyfile, or delete a domain.',
        side: 'left',
        align: 'start'
    },
    {
        path: '/domains',
        element: '#tour-add-domain-btn',
        title: 'Add Domain',
        description: 'Click Add Domain to add a domain to a user.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/domains',
        element: '#dropdownToggleButton',
        title: 'Show columns',
        description: 'Click Show columns to choose what the table shows, like HSTS status and domain ID.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/domains/dns',
        element: '#tour-dns-zones',
        title: 'DNS zone editor',
        description: 'Domains are listed here. Open one to see and edit its DNS records.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/domains/dns-cluster',
        element: '#tour-dns-cluster-toggle',
        title: 'DNS cluster',
        description: 'Copies the DNS records to other BIND9 servers, so domains keep resolving when this server is down. Enable clustering, then add the servers.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/domains/zone-templates',
        element: '#ipv4',
        title: 'Zone templates',
        description: 'Edit the default DNS zones, IPv4 and IPv6, used for new domains.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/domains/file-templates',
        element: '#default-page',
        title: 'Default page',
        description: 'The page shown on domains that don’t have any website files yet.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/domains/file-templates',
        element: '#suspended-website',
        title: 'Suspended website',
        description: 'Shown on a website when the user suspends that domain.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/domains/file-templates',
        element: '#suspended-user',
        title: 'Suspended user',
        description: 'Shown on all domains belonging to a user when that user is suspended.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/domains/vhost-templates',
        element: '#apache',
        title: 'VirtualHost Templates',
        description: 'Templates for Apache, Nginx, OpenResty and more, used for new domains.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/php',
        element: '#options',
        title: 'Available options',
        description: 'Choose which options users can edit on the PHP Options page.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/php',
        element: '#files',
        title: 'Default php.ini files',
        description: 'Edit the php.ini files used for new user accounts.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/php',
        element: '#tour-first-ini-toggle',
        title: 'Edit a version',
        description: 'Click a version to open its php.ini.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/settings/php',
        element: '#tour-first-ini-buttons',
        title: 'Restore default or save',
        description: 'Restore default brings back the original php.ini, Save applies your changes.',
        side: 'left',
        align: 'start'
    },
    {
        path: '/services',
        element: '#exiting_users',
        title: 'Service status',
        description: 'All system services and their status. A monitored service is restarted automatically when it fails. Use the actions to start, stop or restart one.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/services',
        element: '#tour-edit-services-btn',
        title: 'Edit services',
        description: 'Click Edit services to add your own service to this list.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/services/ftp',
        element: '#tour-ftp-status',
        title: 'FTP',
        description: 'Install the FTP service if needed. Once it’s running, FTP accounts are listed here.',
        reseller: 'FTP accounts of your users are listed here.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/services/ftp',
        element: '#tour-ftp-config-tab',
        title: 'Configuration',
        description: 'On the Configuration tab, edit the vsftpd.conf file - for example to set a custom domain.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/services/limits',
        element: '#tour-first-service-limit',
        title: 'Service limits',
        description: 'Every system service with what it uses right now against its CPU and memory limit. Click a service to see and change its other settings, like the version or timezone.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/services/limits',
        element: '#tour-save-limits-btn',
        title: 'Change a limit',
        description: 'Click the pencil next to Allocated to change it. CPU and memory apply right away, 0 removes the limit after a restart.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/services/logs',
        element: '#log-select',
        title: 'Select a log',
        description: 'Select the log file you want to see.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/services/logs',
        element: '#lines-select',
        title: 'Lines',
        description: 'Choose how many lines to show.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/services/logs',
        element: '#log-content',
        title: 'Log content',
        description: 'The content of the selected log is shown here.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/services/logs',
        element: '#tour-log-actions',
        title: 'Actions',
        description: 'Download or delete the log from here.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/security/center',
        element: '.sc-main',
        title: 'Security center',
        description: 'Every protection of this server with its state. Open one to see why it matters, what we recommend and what it did lately.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/security/firewall',
        element: '#myiframe, #csf-not-installed',
        title: 'Firewall',
        description: 'Open ports, allow or block IPs and more with Sentinel Firewall, a fork of ConfigServer Firewall (CSF). It shows here once it’s installed.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/security/waf',
        element: '#enable',
        title: 'Web firewall (Coraza)',
        description: 'Blocks common attacks like SQL injection and XSS before they reach websites. Turn it on or off for the server and all domains.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/security/waf',
        element: '#crs',
        title: 'OWASP Core Rule Set',
        description: 'Update the rules here. Manage rules opens the page where you can turn off single sets.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/security/waf/rules',
        element: '#waf_sets',
        title: 'Web firewall rules',
        description: 'Rule sets and their status. View the rules of a set or disable it.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/security/imunify',
        element: '#myiframe, #tour-imunify-install',
        title: 'ImunifyAV',
        description: 'Scans the files of all websites for malware. Install it here if it isn’t yet, then start scans and view their results.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/security/basic_auth',
        element: '#enable',
        title: 'Basic authentication',
        description: 'Asks for one more username and password before the OpenAdmin login page.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/security/basic_auth',
        element: '#logins',
        title: 'Login',
        description: 'Set a username and password.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/security/basic_auth',
        element: '#tour-save-basic-auth-btn',
        title: 'Save settings',
        description: 'Click Save settings to apply it.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/security/2fa',
        element: '#tour-2fa',
        title: 'Two-Factor authentication',
        description: 'Protect your OpenAdmin account with a one-time code from an authenticator app. It’s set per account and asked for on the next login.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/security/passkeys',
        element: '#add-passkey-btn, #tour-passkeys-needs-domain',
        title: 'Passkeys',
        description: 'Sign in to OpenAdmin without a password, with a fingerprint, face scan, device PIN or security key. It needs a custom domain.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/security/blacklist-useragents',
        element: '#enable',
        title: 'Blocked user agents',
        description: 'Blacklist known malicious bots from accessing the user panel. Enable it here.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/security/blacklist-useragents',
        element: '#blacklist_useragents_list',
        title: 'User agents',
        description: 'Set the user agents to block.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/security/blacklist-useragents',
        element: '#tour-save-blacklist-ua-btn',
        title: 'Save settings',
        description: 'Click Save settings. The user panel needs to be restarted to apply it.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/security/disable-admin',
        superAdmin: true,
        element: '#tour-disable-admin-confirm',
        title: 'Disable OpenAdmin',
        description: 'For extra security you can turn off OpenAdmin completely. To use it again, run `opencli admin on` in the terminal.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/server/resource-usage',
        element: '#tour-tab-load',
        title: 'Load average',
        description: 'Server load average over the last minutes.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/resource-usage',
        element: '#tour-tab-cpu',
        title: 'CPU usage',
        description: 'Load of every core and thread.',
        reseller: 'CPU use of the whole server.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/resource-usage',
        element: '#tour-tab-ram',
        title: 'Memory & swap',
        description: 'RAM and swap in use. You can drop the cache and clear swap here.',
        reseller: 'RAM in use.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/resource-usage',
        element: '#tour-tab-disk',
        title: 'Disk usage',
        description: 'Space on the root filesystem and what uses it.',
        reseller: false,
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/resource-usage',
        element: '#tour-tab-network',
        title: 'Network IO',
        description: 'Traffic of all network interfaces.',
        reseller: false,
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/processes',
        element: '#processes_table',
        title: 'Process manager',
        description: 'All running processes. Sort the table, trace or kill a process, and see full commands.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/terminal',
        element: '#shell',
        title: 'Terminal',
        description: 'A terminal on the server as root. Choose sh or bash here, then type your commands.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/server/ssh',
        element: '#port',
        title: 'SSH access',
        description: 'Set the port, root login, password and key authentication, and your SSH keys. The config file is at the bottom of the same page.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/server/root-password',
        superAdmin: true,
        element: '#password',
        title: 'Root password',
        description: 'Change the password of the root user for SSH and the server console.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/crons',
        element: '#tour-crons-schedule',
        title: 'Schedule',
        description: 'System jobs OpenPanel needs to work. Edit the schedule to change how often one runs.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/crons',
        element: '#tour-crons-logging',
        title: 'Logging',
        description: 'Turn logging on or off for each job, View logs shows what they wrote.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/timezone',
        element: '#tz, #timezone',
        title: 'Server time',
        description: 'Click your place on the map or search for a city to set the timezone of the server and the user panel.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/reboot',
        element: '#reboot_type',
        title: 'Server reboot',
        description: 'Select the type of reboot, then click Reboot server.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/server/migrate',
        element: '#tour-migrate-host',
        title: 'Server migration',
        description: 'Moves everything, with all accounts and data, to a new server with a clean OS. You only need its SSH login.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/settings/updates',
        element: '#version',
        title: 'Updates',
        description: 'See the installed and the latest version, and choose what updates install on their own. We recommend all versions.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/updates',
        element: '#logs',
        title: 'Update history',
        description: 'Every update that ran on this server. Open one to see each step of it.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/updates',
        element: '#rollback',
        title: 'Rollback',
        description: 'Go back to an earlier version if something went wrong.',
        side: 'right',
        align: 'start'
    },
    {
        path: '/settings/locales',
        element: '#tour-locales-table',
        title: 'Locales',
        description: 'All available translations of the user panel.',
        side: 'top',
        align: 'start'
    },
    {
        path: '/settings/locales',
        element: '#tour-locales-table tbody form[x-data] button, #tour-install-action',
        title: 'Install',
        description: 'Click Install to add a language for your users. After a restart of the user panel it’s available to users who have the locale feature in their package.',
        side: 'bottom',
        align: 'end'
    },
    {
        path: '/settings/locales',
        element: '#tour-locales-table input[name="default"] ~ button, #tour-default-action',
        title: 'Set as default',
        description: 'Click Set as default to use an installed language for new users.',
        side: 'bottom',
        align: 'start'
    },
    {
        path: '/settings/custom-code',
        element: '#tour-custom-code',
        title: 'Custom code',
        description: 'Add your own CSS, JS and HTML to the user panel, change the welcome email, and run your own code after an update or before OpenPanel starts.',
        side: 'top',
        align: 'start'
    }
];
