=== SecureProLabs Guard ===
Contributors: secureprolabs
Tags: security, brute force, login security, rate limiting, hardening
Requires at least: 7.0
Tested up to: 7.1
Requires PHP: 8.2
Stable tag: 2.4.5
License: GPLv2 or later
License URI: https://www.gnu.org/licenses/old-licenses/gpl-2.0.html

Intelligent WordPress security and hardening with brute force protection, rate limiting, security headers and activity monitoring.

== Description ==

**Protection with intelligence.**

SecureProLabs Guard is SecureProLabs's free WordPress security and hardening plugin for single-site installations. Configure protection controls, review lockouts and security activity, and export event logs from WordPress Admin.

= Core Security Features =

* **Brute Force Protection:** Configure login rate limits and progressive lockouts based on the detected client IP address.
* **Password Reset Protection:** Limit repeated password reset requests with optional IP-based lockouts.
* **Form Protection:** Apply fixed, non-escalating submission limits to supported forms and registration requests.
* **REST API Security:** Restrict access to the users collection and require a logged in user for single user requests by ID. Other routes retain their own WordPress permissions.
* **XML-RPC Protection:** Restrict selected methods and pingbacks, or optionally block XML-RPC entirely.
* **WP-Cron Protection:** Require a configured request header credential or an explicitly allowlisted IP address for WP-Cron HTTP requests when the control is enabled.
* **Security Headers:** Configure HTTP security headers, with optional HSTS subdomain coverage.
* **Server Hardening:** Apply basic server hardening controls. Files existing on disk are served by the web server.
* **Security Activity Monitoring:** Review security events, manage lockouts and export logs as CSV from WordPress Admin.
* **Security Notifications:** Enable configurable email notifications for security events.
* **Cloudflare and Proxy Support:** Configure client IP detection through Cloudflare or explicitly trusted reverse proxies.
* **Automatic Log Retention:** Delete older logs through a daily task using a configurable retention period, or choose "Never delete" to keep them.

On a new installation, login protection and security event logging are enabled. Optional password-reset, Cron, REST API, XML-RPC, form, registration, server-hardening and security-header restrictions start disabled. Administrator email notifications remain disabled until configured. Existing installations retain their configured protections and historical defaults for missing settings. See the FAQ for lockout behavior and the different defaults applied by Reset Settings.

= Privacy by Design =

Security events are stored in your site's WordPress database. Logs include client IP addresses and can include usernames or user-agent strings. When enabled, email notifications send event details through your site's configured WordPress mail transport to the selected recipient, so your mail provider may receive that information.

SecureProLabs Guard has no SecureProLabs telemetry, licensing connection or custom update service. See the FAQ for the full data, retention, export and uninstall disclosures.

= Our Philosophy =

Cybersecurity should be accessible to everyone.

Our priorities are transparency, reliability and ease of use. We aim to help website owners, developers and agencies take greater control of their WordPress security through configurable protections and clear security activity information.

Learn more at [SecureProLabs](https://secureprolabs.com/).

= Compatibility =

SecureProLabs Guard supports single-site WordPress installations. Multisite is not supported; the plugin refuses network activation and individual activation on multisite subsites.

Contact Form 7 6.1.2 was tested for accepted submissions, rate-limit feedback, email delivery and recovery after lockout expiry. Fluent Forms 6.2.17 was tested locally. Test your mail delivery and downstream actions on staging. Licensed Elementor Pro, payment and CRM integrations are outside these tested compatibility claims.

Review the settings on staging before relying on them with a proxy, external scheduler or remote publishing workflow.

== Installation ==

1. Use a single-site installation that meets the WordPress and PHP requirements above. Use current security patches for WordPress and a security-supported PHP branch.
2. Back up your site and test on staging. Install the plugin through WordPress Admin and activate it.
3. Open SecureProLabs Guard and review the enabled controls, client IP handling, and security notification recipient.
4. Test ordinary sign-in, password recovery, supported forms, scheduled jobs and any XML-RPC or REST workflows you rely on.

== Frequently Asked Questions ==

= Which protections are enabled on a new installation? =

A new installation enables login protection and security event logging. The fifth failed login attempt from an effective client IP starts a 30-second lockout. Optional password-reset, Cron, REST API, XML-RPC, form, registration, server-hardening and security-header restrictions start disabled. Administrator email notifications remain disabled until you configure them. Review client IP detection and enable additional controls after testing your site and integrations.

Existing installations retain their configured protections and historical defaults for missing settings. The lockout schedule is shared by login, reset and form controls. Review it when enabling those optional controls. Reset Settings restores the historical protection-heavy defaults, including optional restrictions; it does not restore this new-install profile.

= How do I update an existing installation? =

Keep the existing secureprolabs-guard plugin folder and use WordPress's in-place update or ZIP replacement workflow. Back up before updating. Use the replacement action rather than deleting the existing plugin first. Explicit uninstall removes the plugin-owned settings, Cron credential, security log table and lockout table. Updates and deactivation retain that data.

= Does it support multisite? =

This release supports single-site WordPress. The plugin refuses network activation and individual activation on multisite subsites.

= How do login and password-reset lockouts work? =

The controls track requests by detected client IP. Check that WordPress identifies clients correctly behind your proxy. Login and password-reset lockouts grow with repeated failures. Forms and registration use a separate fixed limit, five submissions per IP every ten minutes by default, with no escalation. An active lockout denies the request. The first eligible password reset after a timed lockout expires can succeed and start the next cooldown.

= My site is behind Cloudflare or a load balancer. What should I do? =

Open SecureProLabs Guard > Settings > Advanced and check "Your IP as Detected". If it shows a Cloudflare or proxy address instead of your own, choose Cloudflare or Other reverse proxy as the IP address source. Cloudflare mode trusts CF-Connecting-IP only for connections from Cloudflare's published IP ranges. Proxy mode trusts X-Forwarded-For only from the proxies you list. The Overview screen shows a warning when the plugin detects this problem.

= Which REST API requests are restricted? =

When enabled, the users collection requires the list_users or edit_posts capability, so Editors and Authors keep the block editor's author picker. Single user requests by ID require a logged in user, which stops anonymous visitors reading login names. Other routes retain their own WordPress permissions. Verify any integration that uses the users collection before rollout.

= Why can an unauthorized WP-Cron request appear successful? =

Some PHP-FPM/FastCGI deployments can send an HTTP success status before WordPress denies a request. Verify that a harmless isolated callback remains pending after an unauthorized request and runs once after an authorized request. Keep the Cron credential private.

= What data and external services does the plugin use? =

The plugin records event types, actions, timestamps, client IP addresses and lockout information in the site's WordPress database. Event details can include usernames or user-agent strings. Authorized administrators can view and export logs. The log cleanup action uses a configurable threshold that defaults to 30 days. A daily task deletes logs older than the retention period. Site operators control retention of logs, backups and exports. Deactivation and in-place updates preserve plugin data. Explicit uninstall removes the plugin-owned settings, logs and lockouts.

When notifications are enabled, the site's configured WordPress mail transport sends event details to the selected recipient, which defaults to the site administrator. A site's mail provider may therefore receive that information. Check the recipient and enabled alerts after installation. SecureProLabs Guard has no SecureProLabs telemetry, licensing connection or custom update service.

= Where can I get support? =

Use the plugin's WordPress.org support forum once the plugin is listed. Include plugin, WordPress and PHP versions and steps using test data. Keep credentials, reset links, Cron keys and private logs out of public posts.

== Changelog ==

= 2.4.5 =
* Fix: The REST API user restriction now wraps every users route handler and checks the request method at run time, so it applies however the route methods are stored.
* Fix: Every checkbox setting declares its sanitize callback directly in register_setting().

= 2.4.4 =
* Change: Added an admin notice for importing settings, lockouts and logs from eligible older installations.
* Fix: Admin scripts and styles are now enqueued from files, server input is sanitized, and every setting declares its type and sanitize callback.
* New: Client IP source setting with Cloudflare support and trusted proxies, plus a detection check and warning when the plugin sees a proxy address instead of the visitor's.
* Fix: Log retention now runs automatically every day. Previously only the manual cleanup action deleted old logs. Existing sites will start deleting logs older than their saved retention period, 30 days unless changed. Choose "Never delete" in Settings > Advanced to keep them.
* Fix: Form and registration rate limiting now uses a fixed submission limit per time window instead of the escalating login lockout, so visitors sharing an IP address are no longer locked out for hours. The counter is updated under a database lock, so simultaneous submissions are counted correctly.
* Fix: The REST users restriction now allows users who can list users or edit posts, so Editors and Authors keep the author picker. Single user requests by ID now require a logged in user.
* Change: The server hardening option stopped adding a custom Server header. The description now explains that files existing on disk are served by the web server.
* Change: Removing version numbers from CSS and JavaScript URLs is now a separate opt in.
* Change: X-XSS-Protection is now sent as 0. Including subdomains in HSTS is now optional and off by default.
* Change: Login attempts from locked out IPs skip password verification.
* Change: The uploads index check runs daily instead of on every request. Blocked Cron notification emails are limited to one per hour.
* Maintenance: Prepared table names in all queries, removed the unused text domain loader and dead code.

= 2.4.3 =
* Initial public release of SecureProLabs Guard.
* Security hardening and monitoring for single-site WordPress.
* Login protection and rate limiting for login attempts, password resets and supported forms.
* XML-RPC protection and REST API users collection restrictions.
* Security event logging, configurable email notifications and CSV log export.

== Upgrade Notice ==

= 2.4.4 =
Adds Cloudflare and proxy IP detection, daily log cleanup and fairer form limits. Logs older than your retention period (30 days by default) are now deleted automatically. Choose Never delete in Settings > Advanced to keep them. Behind a proxy? Check Client IP Detection after updating.

= 2.4.3 =
Back up first. Replace secureprolabs-guard in place to retain settings and history.
