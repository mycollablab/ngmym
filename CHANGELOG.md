# Changelog

What changed for people who use ngmym. Releases are tags on GitHub; the
binaries are attached to each release.

## v0.1.12

Security release, after a review of the app, the MCP service, the project
site and the release pipeline.

Please note when upgrading:

- **Tokens and OAuth applications can no longer manage their user's account**
  (API tokens, linked sign-in accounts, authorized applications, password).
  Do that in the browser. Reading `/api/v1/auth/me`, settings and scopes
  still works with a token.
- **OAuth clients only get scopes an administrator allowed them**, refresh
  tokens (`offline_access`) included. Add `offline_access` to a client that
  needs refresh tokens.
- **Users who are not administrators can no longer point a proxy host or a
  stream at this machine** (127.0.0.1, ::1, localhost) or at link-local
  addresses such as 169.254.169.254. Existing hosts keep working; an
  administrator can still set such backends.
- **Automatic bans now apply only to the host that made them.** Manual bans
  still apply everywhere, now also to the admin interface and the MCP
  service; automatic bans no longer do. IPv6 addresses are banned by /64.
- **The MCP service has three tools:** `config` (read), `config_write`
  (change; clients ask before using it) and `analytics`. Changing where a
  site's traffic goes needs `confirm=true`. Assistants pick up the new tools
  on their next connection.
- **In a cluster, OAuth refresh tokens now work on the node that issued them**
  (an application that refreshes at another node signs in again).
- **Releases are signed.** `get.sh` and the browser upgrade check the
  signature of `SHA256SUMS` (with `gpgv`); releases before v0.1.12 have none
  (`NGMYM_SKIP_SIGNATURE=1` for get.sh). The browser upgrade never installs
  an older release.
- `Host` can no longer be set as a custom header.

Also:

- nginx proves itself to ngmym with a per-install key on ngmym's sockets
  (admin, bot challenge, MCP, access log), which are open to nginx's worker
  group and so to other software that may share it (PHP, CGI). The
  installer no longer lets that group read the rendered configuration.
- ngmym's local TCP port refuses requests a proxy host forwards to it.
- Changing a password ends the user's OAuth sign-ins as well as their
  sessions; an administrator resetting someone's password also revokes
  their API tokens.
- Login limits count IPv6 addresses per /64 and cap failed attempts per
  account overall.
- Messages on the sign-in page come only from the server (a link can no
  longer put its own text there).
- Applications that registered themselves through the MCP address: the
  consent screen says so and shows the full return address, a bad request
  no longer redirects, unused ones are removed after a day.
- MCP: analytics results are marked as untrusted data for the assistant;
  expired tokens get 401 (clients refresh) instead of an error; queries are
  limited in number and size; optional "Only single sign-on at this
  address"; an access list without address rules can no longer guard it.
- Fix: analytics across the nodes of a cluster (`?nodes=`) were refused for
  everyone; they work again, with the caller's own limits.
- Fix: expired OAuth refresh tokens were never cleaned up.
- Bot challenge paths match regardless of case.
- The install manifest and upgrade status files are handled safely by root;
  the NPM importer only reads certificates inside the folder it is given.
- Dependency updates wait a week before Dependabot proposes them, and only
  patch updates merge on their own; GitHub Actions are pinned to commits.
- Analytics: in the "Stopped by bot protection" panel, long reasons no longer
  push the request counts out of view.
- The project site, README, API page and Postman collection cover bot
  protection, sign-in and OAuth, scopes, the MCP service and the service log.

## v0.1.11

- Using the MCP service is now a permission of its own: the role "Use the
  MCP service" (`mcp`), granted per user under Settings, Users, and the
  scope `mcp` on MCP tokens. Administrators have it. Without it a person
  cannot allow an assistant; removing it ends the assistant's access at
  once. Non-administrators who used MCP before need the role granted.

## v0.1.10

- Service log (Server, Service log, and `GET /api/v1/system/log`,
  administrators only): ngmym's own recent log lines, the MCP service's
  included, with filters by level, source and text, following, and a text
  download. Separate from the nginx log files. Values of fields that look
  like secrets are never kept. Refused MCP client registrations and OAuth
  authorizations are now logged with the reason.
- Fix: claude.ai could not connect to the MCP service ("cannot sign in",
  no sign-in page). Clients may now register with a client secret
  (client_secret_post or client_secret_basic), as claude.ai does, besides as
  public clients; scopes a self-registered client asks for that ngmym does
  not know are ignored instead of failing the sign-in.

## v0.1.9

- MCP service for AI assistants (Server, MCP service): published at a name
  of its own, with two tools: config (read, create and change proxy hosts,
  turn them on or off; never delete) and analytics (GraphQL, with large
  results as download links valid 10 minutes). Clients register themselves and people sign in
  with OAuth at the MCP address; tokens for it only reach proxy hosts and
  analytics. It runs as its own process that ngmym starts and watches.
- Applications registered by MCP clients are listed under Sign-in and OAuth.

## v0.1.8

- The admin interface is listed first on the Proxy hosts page, read-only,
  with everything that protects it ("View").
- The admin interface now gets the strictest protection, fixed: bot types
  that have no business there are blocked (crawlers, scanners, requests
  without a User-Agent; scripts and API clients stay allowed), probe paths
  are dropped, addresses banned by automatic bans are refused, sign-in and
  token requests are limited to 10 a minute per address (all requests to 30
  a second), unusual request methods are refused, the nginx version is
  hidden, and search engines are told not to index it.
- Fix: the Sign-in and OAuth page failed to open ("A.providers is null") on
  a server without identity providers.

## v0.1.7

- API scopes: every request needs one (`hosts`, `certs`, `nginx`, `bots`,
  each read or write; `analytics:read`; `admin`). API tokens can be given
  chosen scopes and limited to domains; existing tokens keep working.
- Single sign-on through any OpenID Connect provider (Entra ID, Okta, Google
  Workspace, Keycloak, ...), set up under Sign-in and OAuth. A first sign-in
  creates an account without access until an administrator grants roles;
  existing users link their provider account under Settings.
- ngmym is an OAuth 2.0 server and OpenID Connect provider: register
  applications (authorization code with PKCE and a consent screen, or client
  credentials for machines) that get scoped, short-lived access tokens.
  Users see and withdraw authorized applications under Settings.
- Accounts created through a provider can set a password later.
- Upgrading keeps every sign-in working: sessions, passwords, roles, domain
  limits, and API tokens made before (a "read" token still reads exactly
  what it did, a "write" token still does everything its user may).
  Servers installed with apt on v0.1.6 can upgrade from Settings.

## v0.1.6

- Bot protection, per proxy host (host editor, "Show bot protection"), all
  done by nginx:
  - Bots by type (no User-Agent, vulnerability scanners, AI crawlers, SEO
    crawlers, search engines, link previews, scripts, other bots): allow,
    rate limit or block each, optionally with a matching robots.txt.
  - Fake crawlers: requests that claim to be Google, Bing, Apple,
    DuckDuckGo, OpenAI or Perplexity from outside the networks those
    publish are blocked. The lists are downloaded daily.
  - Probe paths (/.env, /.git/, /wp-login.php, ...) are dropped.
  - Automatic bans for addresses that probe, or collect many "not found"
    or "too many requests" answers. Trusted proxies and verified crawlers
    are never banned. Needs analytics on.
  - Country rules: only let some countries in, or keep some out. Uses the
    IP database of the visitor analytics; without one the rule lets
    everyone in.
  - Browser challenge: a short puzzle in the browser, on every page or on
    chosen paths, before a cookie lets the visitor in.
- New page "Bot protection": the hosts that use it, bans (lift, or ban an
  address by hand), crawler lists and country data.
- The dashboard shows why bot protection stopped requests, and can filter
  by it (GraphQL: dimension `BLOCKED`, filter `blocked`).
- A server installed with apt can be upgraded from Settings again, and with
  `sudo ngmym upgrade`: both ask apt for the newest release of the package,
  like `sudo apt upgrade`, and then upgrade nginx and its modules with apt
  (packages on hold are left alone). If the new version's setup fails,
  Settings says so instead of reporting a plain success. The sudo rule this
  needs arrives with this version, so the upgrade to v0.1.6 itself is done
  with `sudo apt update && sudo apt upgrade`; later ones work from Settings.

## v0.1.5

- Visitor analytics, from the access log and without cookies: visitors and
  page views, browsers, operating systems, devices, traffic sources,
  referring sites, campaigns, languages and bots. A "People / Bots" switch
  filters the whole dashboard, and clicking a country, browser or source
  filters by it. Requests already stored are filled in after the upgrade.
- Visits: page views of a visitor less than 30 minutes apart. The dashboard
  shows visits, pages per visit, bounce rate, average visit length, and
  entry and exit pages.
- Visitor locations (country, region, city, network) from an IP database
  kept on the server: DB-IP Lite (free, downloaded monthly), MaxMind
  GeoLite2 (free account), or your own `.mmdb` files. Off until chosen in
  Settings, Visitor analytics.
- Settings can shorten stored visitor addresses (to a /24, or /48 for IPv6),
  for stored requests too.
- nginx options: trusted proxies. Behind a CDN or load balancer, nginx takes
  the visitor's address from a header (X-Forwarded-For, X-Real-IP,
  CF-Connecting-IP or True-Client-IP) for analytics, access lists and rate
  limits.
- The request log shows each request's browser, device, location and
  whether it came from a bot.
- Security: golang.org/x/net 0.64.0 (GO-2026-7051, excessive CPU use when
  processing international domain names) and klauspost/compress 1.20.2
  (panic on some zstd frames).

## v0.1.4

- Installing the apt package on a server set up with `get.sh` removed the
  old `/usr/local/bin/ngmym` before the rest of the setup had run. If a
  later step then failed and was rolled back, the service still pointed at
  the removed file and stayed down. The old copy is now removed only after
  the setup has succeeded.

## v0.1.3

- After `apt install ngmym` on a server that is not set up yet, a framed
  notice says that nginx is unchanged so far and that `sudo ngmym install`
  finishes the setup. `ngmym` without a command says the same.

## v0.1.2

- ngmym can be installed and upgraded with apt on Debian and Ubuntu. Every
  release now carries Debian packages (`ngmym` and `ngmym-lite`, amd64 and
  arm64), and a signed apt repository on GitHub Pages serves them:
  `deb https://mycollablab.github.io/ngmym/apt stable main` (setup lines in
  the README). The packages install nginx with ngmym when it is missing.
  `ngmym` needs Ubuntu 24.04, Debian 13 or newer; `ngmym-lite` installs on
  any release.
- With the package, `sudo apt upgrade` installs a new version and re-runs
  its installer, as an upgrade from the browser does. The upgrade button in
  Settings and `ngmym upgrade` point to apt instead of replacing the binary
  apt owns. `apt remove` runs `ngmym uninstall`; `apt purge` also deletes
  the data. A server installed with `get.sh` moves over by installing the
  package.

## v0.1.1

- Certificates and their domains are checked against each other where it
  is easy to get wrong. Asking for a wildcard such as `*.example.com`
  without `example.com` shows a hint and a button to add it, because a
  wildcard does not cover the domain itself. A proxy host whose certificate
  does not name one of its domains says so in its form, and its
  certificate is marked in the list.
- The Settings page is laid out in two columns on a wide window, so its
  sections sit side by side with no empty space between them; Users and
  Activity use the full width. The activity log shows ten rows and scrolls
  for the rest, with its column titles staying in place.
- Running the installer again (which is how ngmym is upgraded) failed at its
  last step when the admin interface had been given a certificate of its
  own: the check only accepted the self-signed certificate, reported
  "certificate signed by unknown authority" and rolled the upgrade back.
  The check now accepts any certificate ngmym itself gave nginx.
- ngmym can be upgraded from the browser. Settings has a "Software" section
  for administrators: it shows the installed version, asks GitHub what is
  on offer (numbered releases, or the newest build before release) and
  upgrades with one button. The build is downloaded from this project's
  GitHub releases, checked against the release's checksums and tried
  before anything is replaced; if it then fails to install, the build that
  was running is put back. The same is available on the server as
  `sudo ngmym upgrade`.
  **A server installed with an earlier build needs one more upgrade from
  the shell first**, because the installer has to add the permission that
  lets the service start an upgrade.
- The analytics page opens with "Traffic by proxy host": each host's share
  of the requests in view, with its request count, data sent and 95th
  percentile response time. Click a host to filter the whole page to it;
  the table keeps showing every host so the shares stay comparable. The
  API offers the same grouping as the `proxy_host` dimension of "top".
- Proxy hosts show a live state, refreshed every ten seconds, from the last
  20 requests each host received in the past hour. A request answered 502
  or 504 means nginx could not reach the backend or got no answer. Green
  is the normal case, amber means more than half of those requests ended
  that way, red more than 95%. The state is a coloured dot before the
  domain; hover for what it means and the numbers.
  The column sorts (worst first) and is searchable. It needs analytics; in
  a cluster it combines what every node saw.
- Lists can be sorted and searched: proxy hosts, redirection hosts, 404
  hosts, streams, access lists and certificates. Click a column header to
  sort (again to reverse, a third time for the original order), and type in
  the search box above the list to filter as you type. The search looks at
  everything a row shows, such as domains, backend addresses, certificate and
  access list names, and state.
- Pages use the full width of the window. They were capped at 1280 pixels,
  which made wide tables such as the proxy hosts scroll sideways on a large
  screen.
- DNS validation of certificates works on networks that redirect or block
  outgoing DNS queries. ngmym used to check the challenge record at the
  domain's nameservers before asking the certificate authority; on such a
  network the answer comes from the local resolver's cache, and the request
  failed with "did not return the expected TXT record" although the record
  was there. ngmym now notices, waits a minute instead of checking, and lets
  the authority decide. Where it cannot tell, a record that stays invisible
  for 75 seconds is put to the authority anyway instead of failing. A request can also no longer sit in "Issuing"
  without end: after 30 minutes it fails and is retried.
- The admin interface answers private networks only by default: 10.0.0.0/8,
  172.16.0.0/12, 192.168.0.0/16 (and fc00::/7), plus the server itself.
  Everyone else gets 403 from nginx. The rule is an ordinary access list
  named "Private networks", created automatically; change it, pick another
  list or open the interface under Settings, or at install time with
  `--admin-access open`.
  **On upgrade this applies to existing installs too.** If you manage ngmym
  from a public address, run `sudo ngmym admin-access open` on the server
  and restart ngmym, then narrow it to your own networks.
- The installer responds to Ctrl+C. At any question it stops at once and
  changes nothing; during the installation it rolls back what it had done.
  Before, Ctrl+C at a question was ignored.
- Updated a certificate library (`go-jose`) with fixes for three denial of
  service problems.

## v0.1.0

First public version.

- Manage an existing nginx through a web interface and an API: proxy hosts
  (with load balancing, custom locations, headers, WebSockets, caching and
  static files), redirections, 404 hosts, TCP/UDP streams, access lists and
  custom error pages.
- nginx options as form fields, server-wide and per host: upload size,
  timeouts, compression, cache time and purge, rate limits, security
  headers, TLS versions.
- Certificates from Let's Encrypt and other ACME authorities with HTTP or DNS
  validation (AWS Route 53 built in, other DNS providers through plugins),
  renewed automatically; uploaded certificates.
- Every change is tested by nginx before it goes live. A change nginx rejects
  is not saved; a host that breaks later is set aside so the others keep
  working; a rollback holds until you apply again.
- Traffic analytics from nginx's access log: requests, errors, response
  times, top paths and clients, and the request log. Optional, and a build
  without analytics (`ngmym-lite`) runs on CPUs without AVX.
- Users with roles (view configuration, change configuration, view
  analytics) limited to chosen domains.
- Clustering: several servers share one configuration, synchronized through
  the API; analytics per node or combined.
- Import from Nginx Proxy Manager, including Let's Encrypt certificates and
  Route 53 credentials, from the data folder or an archive of it.
- An installer that checks the server first, publishes the admin interface
  over HTTPS and verifies the result; `ngmym doctor`; uninstall.
