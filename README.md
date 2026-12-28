# ngmym

[![ci](https://github.com/mycollablab/ngmym/actions/workflows/ci.yml/badge.svg)](https://github.com/mycollablab/ngmym/actions/workflows/ci.yml)
[![security](https://github.com/mycollablab/ngmym/actions/workflows/security.yml/badge.svg)](https://github.com/mycollablab/ngmym/actions/workflows/security.yml)
[![licence: MIT](https://img.shields.io/badge/licence-MIT-blue.svg)](LICENSE)

*/ˈŋiː.mɪm/ The letters come from "NGinx Monitor y Manager".*

ngmym manages an nginx reverse proxy and shows what its traffic looks like. It is
one binary with a web interface: you add a domain, point it at a backend, and
ngmym writes the nginx configuration, tests it, reloads nginx and confirms nginx
took it. If nginx rejects a change, the previous configuration stays live and
you see nginx's own error message.

It runs next to an nginx you already have. It does not replace nginx or sit in
the request path: if ngmym stops, your sites keep serving.

[![The analytics page: traffic by proxy host, requests, error rate and response times](site/img/analytics.png)](https://mycollablab.github.io/ngmym/)

More captures and an overview are on the [project site](https://mycollablab.github.io/ngmym/).
All of them show sample data.

| | |
|---|---|
| [![Proxy hosts](site/img/hosts.png)](site/img/hosts.png) Proxy hosts | [![Editing a proxy host](site/img/host-edit.png)](site/img/host-edit.png) Editing a host |
| [![Certificates](site/img/certificates.png)](site/img/certificates.png) Certificates | [![Request log](site/img/requests.png)](site/img/requests.png) Request log |
| [![Bot protection](site/img/bot-protection.png)](site/img/bot-protection.png) Bot protection | [![Visitors and stopped bots](site/img/visitors.png)](site/img/visitors.png) Visitors and stopped bots |
| [![Sign-in and OAuth](site/img/oauth.png)](site/img/oauth.png) Sign-in and OAuth | [![MCP service](site/img/mcp.png)](site/img/mcp.png) MCP service |

**Status:** working and tested end to end, but young: it has been run on
Ubuntu 24.04 with nginx 1.24 (on x86-64 with and without AVX) and has not
yet seen production use. Expect rough edges and please report them.

**Contents:** [Install](#install) · [What it does](#what-it-does) ·
[Requirements](#requirements) ·
[What the installer does](#what-the-installer-does) ·
[Moving from Nginx Proxy Manager](#moving-from-nginx-proxy-manager) ·
[Configuration](#configuration) · [API](#api) ·
[Users, roles and scopes](#users-roles-and-scopes) ·
[Running without analytics](#running-without-analytics) ·
[Clustering](#clustering) · [nginx options](#nginx-options) ·
[Security notes](#security-notes) · [Known limits](#known-limits) ·
[Building](#building) · [Licence](#licence)

## Install

On the server that runs nginx (or will), as a user who can `sudo`:

```sh
curl -fsSL https://raw.githubusercontent.com/mycollablab/ngmym/main/get.sh | sh
sudo ./ngmym install
```

The first line downloads the right binary for the machine from the
[latest release](https://github.com/mycollablab/ngmym/releases/latest) and
checks its checksum and the signature of the checksums. It installs nothing and needs no root; read
[get.sh](get.sh) first if you like. The second line is the installer: it
checks the server, asks a few questions, shows every change it will make and
waits for a yes. If nginx is missing it offers to install it. When it is
done it prints the address of the web interface.

ngmym is one self-contained file with the web interface inside. There are
two builds, and `get.sh` picks for you:

| Build | Traffic analytics | Runs on |
|---|---|---|
| `ngmym` | yes (can be switched off) | x86-64 CPUs with AVX, and arm64; needs glibc |
| `ngmym-lite` | no | any x86-64 or arm64 Linux; no library dependencies |

Without AVX (`grep -c avx /proc/cpuinfo` prints 0, as on many low-power
chips) the full build cannot start, so `ngmym-lite` is the one to use.

### With apt (Debian and Ubuntu)

ngmym is also published as an apt repository on GitHub Pages, built from the
same release files. apt then installs upgrades along with the rest of the
system:

```sh
sudo install -d -m 0755 /etc/apt/keyrings
curl -fsSL https://mycollablab.github.io/ngmym/apt/ngmym.asc | sudo tee /etc/apt/keyrings/ngmym.asc >/dev/null
echo "deb [signed-by=/etc/apt/keyrings/ngmym.asc] https://mycollablab.github.io/ngmym/apt stable main" | sudo tee /etc/apt/sources.list.d/ngmym.list
sudo apt update && sudo apt install ngmym     # or ngmym-lite
sudo ngmym install
```

apt installs nginx with it if it is not there yet (1.22 or newer, from the
distribution or nginx.org's repository). The package puts the binary at
`/usr/bin/ngmym` and nothing else; `sudo
ngmym install` sets the server up as above. `ngmym` (the full build) needs
glibc 2.38 or newer: Ubuntu 24.04, Debian 13 or later. `ngmym-lite` has no
library dependencies and installs anywhere. The two replace each other.

With the package, apt does the upgrades: `sudo apt upgrade` installs the new
binary and runs its installer without questions, so settings are kept and the
service restarts on the new version. The upgrade button in Settings and `sudo
ngmym upgrade` work too: they ask apt for the newest release of the package
(never replacing the file apt owns), then upgrade nginx and its modules with
apt as far as your package sources allow (`apt-mark hold nginx` keeps it
where it is). An nginx failure leaves ngmym upgraded and is reported. The
apt repository carries releases only, not the builds before release. `sudo apt remove
ngmym` runs `ngmym uninstall` first (the data stays); `sudo apt purge ngmym`
also deletes the data. A server set up with `get.sh` switches over by adding the
repository and installing the package: its installer moves the service to
`/usr/bin/ngmym` and removes the old copy in `/usr/local/bin`.

### By hand

To download by hand instead, take the file for your machine from the
[releases page](https://github.com/mycollablab/ngmym/releases) with
`SHA256SUMS` and `SHA256SUMS.asc`, check the signature with the
[project key](site/apt/ngmym.asc) (fingerprint
`5167 47D0 E83B 8E45 F2DB 8EFC 567B 906C 6442 F80D`, the same that signs the
apt repository) and compare the file with `SHA256SUMS`:

```sh
gpg --dearmor < ngmym.asc > ngmym.gpg
gpgv --keyring ./ngmym.gpg SHA256SUMS.asc SHA256SUMS && sha256sum -c --ignore-missing SHA256SUMS
```

Releases before v0.1.12 are not signed.


| | x86-64 | arm64 |
|---|---|---|
| Full | [ngmym-linux-amd64](https://github.com/mycollablab/ngmym/releases/latest/download/ngmym-linux-amd64) | [ngmym-linux-arm64](https://github.com/mycollablab/ngmym/releases/latest/download/ngmym-linux-arm64) |
| Lite | [ngmym-lite-linux-amd64](https://github.com/mycollablab/ngmym/releases/latest/download/ngmym-lite-linux-amd64) | [ngmym-lite-linux-arm64](https://github.com/mycollablab/ngmym/releases/latest/download/ngmym-lite-linux-arm64) |

Other versions: `NGMYM_VERSION=v0.1.0` before `sh` in the first line takes a
particular release, and `NGMYM_VERSION=edge` takes the newest build of
`main`, which is replaced on every commit.

**Upgrading.** In the web interface, an administrator opens Settings and
uses the "Software" section: it shows what is installed and what is on
offer, and upgrades with one button. On the server, `sudo ngmym upgrade`
does the same (`--check` only looks, `--channel edge` takes the newest
build before release). Either way your settings are kept and your sites keep
serving; ngmym itself restarts, which takes a few seconds. A server
installed before this existed is upgraded once more the old way: download
the new binary and run `sudo ./ngmym install` again. A server installed
with apt is upgraded by apt instead (see above).

To remove: `sudo ngmym uninstall` (add `--purge` to delete the data too).

The rest of this page explains what the installer does and how to use what it
sets up. To build from source, see [Building](#building).

## What it does

- **Proxy hosts** with load balancing, custom locations and headers, WebSocket
  support, caching, and raw nginx configuration where you need it.
- **nginx options** as form fields, server-wide and per host: upload size,
  timeouts, buffering, compression, cache time and purge, load balancing,
  rate limits, security headers, TLS versions.
- **Redirection hosts, 404 hosts, and TCP/UDP streams.**
- **Certificates** from Let's Encrypt (HTTP or DNS validation), with automatic
  renewal, or uploaded. A certificate is renewed after two thirds of its
  validity, however long that is: a 90-day certificate at day 60, a 45-day
  one at day 30. Other ACME certificate authorities and DNS providers
  can be added without rebuilding; see `deploy/plugins/README.md`.
- **Access lists:** restrict a host by visitor address, by login, or both.
- **Bot protection** per proxy host, enforced by nginx: allow, rate limit or
  block bots by type (AI crawlers, SEO crawlers, scanners, ...), block fake
  search engine and AI crawlers, drop vulnerability probes, ban addresses
  that misbehave, allow or block countries, and an optional browser
  challenge.
- **Custom error pages** for any 4xx or 5xx status.
- **Live state per proxy host:** up, failing or down, judged from the last 20
  requests the host received (502 and 504 answers mean the backend did not
  respond).
- **Analytics** from nginx's access log: each proxy host's share of the
  traffic, requests, errors, response times, status codes, top paths and
  clients, and the raw request log. Data is kept
  for 72 hours by default.
- **Visitor analytics** from the same log, without cookies or a tracking
  script: visitors and page views, browsers, operating systems, devices,
  traffic sources, referring sites, campaigns, languages, bots, and with a
  free IP database, countries, cities and networks.
- **nginx control:** live status, start, stop, restart, reload, log download,
  and a history of configuration changes with rollback.
- **Service log:** ngmym's own recent log in the interface and the API,
  filterable by level and source (the MCP service included).
- **The admin interface protected like a site:** HTTPS only, limited to
  private networks by default, with fixed bot blocking, rate limits on
  sign-in and a read-only entry on the Proxy hosts page that lists all of it.
- **Import** from Nginx Proxy Manager.
- **Clustering:** several servers with one shared configuration, synchronized
  through the API; analytics per node or combined.
- **APIs:** REST for everything, GraphQL for analytics, Prometheus metrics,
  with scoped tokens and OAuth 2.0.
- **Upgrades from the browser**, also for installations made with apt (then
  through apt, together with nginx).
- **Single sign-on** through any OpenID Connect provider, and ngmym as an
  OAuth 2.0 / OpenID Connect provider for other applications.
- **MCP service** for AI assistants: proxy hosts and analytics as three small
  tools, with OAuth sign-in at its own address.

## Requirements

- Linux on x86-64 or arm64. The full build needs glibc (not Alpine/musl).
  arm64 is built and tested by CI on every change, but has not been installed
  on a real server yet.
- For analytics on x86-64: a CPU with AVX. Many low-power chips (for example
  Celeron J-series) lack it. On those, use the build without analytics; see
  "Running without analytics".
- nginx 1.22 or newer with the `http_ssl`, `http_v2` and `stub_status`
  modules, which distribution packages include.
- For TCP/UDP streams, nginx's stream module (Debian/Ubuntu:
  `apt install libnginx-mod-stream`). Without it everything else works.

## What the installer does

```sh
sudo ./ngmym install --dry-run   # shows every change it would make
sudo ./ngmym install             # asks before changing anything
```

The installer starts with a check of the server and reports three things:

- **Analytics:** whether they can be installed here (they need a CPU with AVX
  and the full build of ngmym). This never stops the installation.
- **nginx:** installed or not.
- **nginx's stream module:** loaded or not. It is what TCP/UDP forwarding
  needs.

If nginx or the stream module is missing, ngmym is not installed around the
gap. The installer names the exact command for your distribution and offers
to run it; say no and it stops so you can install them yourself. Without
questions (`--yes`) it stops unless you pass `--install-missing` (install
them) or `--without-streams` (go on without TCP/UDP forwarding).

It then asks a few things, shows every change it will make and waits for a
yes:

1. **Server name.** The name people will type to reach the admin interface,
   for example `ngmym.example.com`. An IP address works if the machine has no
   name. Whatever you enter, the interface also answers by IP address.
2. **HTTPS port.** 443 unless you choose another.
3. **Analytics.** Whether to record traffic (asked when they can be
   installed; see "Running without analytics").
4. **Administrator account.** An email and a password (typed twice).

It then:

- creates a system user `ngmym` and lets it test, reload, start and stop nginx
  through a narrow sudo rule, and read nginx's logs;
- adds one include line for nginx (a file in `conf.d` where the distribution
  supports it, otherwise a marked block in `nginx.conf`, backed up first);
- publishes the admin interface through nginx over HTTPS only, with a
  self-signed certificate made for the name you gave;
- limits the admin interface to private networks and the server itself
  (see [Security notes](#security-notes)); `--admin-access open` skips that;
- installs and starts a systemd service;
- proves the whole path works: it fetches the admin interface over HTTPS and
  sends a test request through nginx that must show up in analytics.

At the end it prints the address to open and the certificate's fingerprint.
Your browser will warn about the self-signed certificate the first time;
compare the fingerprint before accepting. To replace it with a trusted
certificate later, request one for the server name on the Certificates page
and select it under Settings, Admin interface.

For an unattended install, answer with flags:

```sh
sudo NGMYM_ADMIN_PASSWORD='...' ./ngmym install --yes \
    --fqdn ngmym.example.com --port 443 --admin-email you@example.com
```

Without `NGMYM_ADMIN_PASSWORD` a password is generated and printed once.

It is safe to run again; it changes only what is missing. An `ngmym.yaml` you
edited keeps every setting you changed. Settings the installer detects (for
example whether the stream module is there) are updated when the machine
changed, the previous file is kept beside it, and a running ngmym is restarted. To undo:

```sh
sudo ngmym uninstall            # keeps your data and configuration
sudo ngmym uninstall --purge    # removes those too
```

`ngmym doctor` checks an installation and explains what is wrong.

### If nginx is stopped

The admin interface is served through nginx, so stopping nginx (the nginx
page has a Stop button, and warns about this) also takes the interface
offline. Start nginx again from the server with `sudo systemctl start nginx`.
ngmym itself keeps running and still answers on `127.0.0.1:8181` on the server.

### LXC

Install as on any host. In an unprivileged container the access-log socket
buffer cannot be enlarged from inside; very large traffic bursts can drop log
lines (never requests). `ngmym doctor` reports this, and the dashboard warns
when it happens.

There is no Docker image. ngmym is installed next to nginx on the machine (or
LXC container) that runs it.

## Moving from Nginx Proxy Manager

Copy NPM's `data` folder (the one holding `database.sqlite`, `letsencrypt/`
and `custom_ssl/`) to the server, as it is or as a `.tar.gz` of it, stop ngmym,
and run:

```sh
sudo systemctl stop ngmym
sudo ngmym import npm --npm-data npm-data.tar.gz --dry-run   # report only
sudo ngmym import npm --npm-data npm-data.tar.gz             # import
sudo systemctl start ngmym
```

`--npm-data` takes the folder or an archive of it (`tar czf npm-data.tar.gz
data` on the NPM server). An archive is unpacked into a private temporary
directory that is removed afterwards; NPM's logs in it are not unpacked.

(`--db`, `--letsencrypt-dir` and `--custom-ssl-dir` name the three parts
separately, if they are not in one folder.) NPM's files are only read. The
report lists what was imported, what was left out and why.

What comes over: proxy hosts, redirection hosts, 404 hosts, streams, access
lists, and certificates.

- **Let's Encrypt certificates become certificates ngmym manages.** Same names
  and the same kind of validation. Their current files are taken over, so
  hosts keep serving them, and ngmym renews them when due. One that has already
  expired is renewed as soon as ngmym starts; until that succeeds its hosts
  serve the expired certificate.
- **AWS Route 53 credentials** that NPM held for DNS validation are stored as
  DNS credentials (one per access key, encrypted with this installation's
  master key) and linked to their certificates. DNS validation works from
  any server, so those certificates can be renewed before DNS points here.
- **HTTP validation** needs the names to point at this server; until then
  those renewals fail and are retried.
- ngmym registers its own Let's Encrypt account with the email address NPM
  used. NPM's account is not needed.
- A certificate validated through a DNS provider ngmym has no plugin for, and
  certificates you uploaded to NPM, come over as uploaded certificates: served
  as they are, not renewed.
- Running the import twice adds nothing the second time.
- Only NPM's default SQLite database is supported, not MySQL or MariaDB.

When ngmym starts after an import it applies the configuration to nginx and
begins the renewals that are due. That contacts Let's Encrypt, and AWS for
the Route 53 certificates.

## Building

You do not need to build ngmym to use it; see [Install](#install). To build
it yourself:

```sh
git clone https://github.com/mycollablab/ngmym.git && cd ngmym
make build    # web interface, then the binary: needs Go 1.26+, Node 22+, gcc/g++
make go       # binary only, with a placeholder page instead of the interface
make lite     # bin/ngmym-lite: the build without analytics (no gcc/g++ needed)
make race     # tests, with the race detector
```

The binary depends on glibc only. Some tests drive a real nginx and
Let's Encrypt's test server; they skip themselves when `nginx`, `pebble` or
`pebble-challtestsrv` is not installed
(`go install github.com/letsencrypt/pebble/v2/cmd/...@latest`).

`test/ui/` holds browser walkthroughs of the main flows (Playwright); they do
not cover every screen. `walkthrough-install.cjs` checks a real installation end
to end on ports 80 and 443; `walkthrough-cluster.cjs` clusters two throwaway
instances made by `scratch-instance.sh`. They are
run by hand against a scratch instance and are not part of `make race`.

## Configuration

`/etc/ngmym/ngmym.yaml`, written by the installer. A few settings can
also be given as flags or environment variables (`NGMYM_DATA_DIR`, `NGMYM_RUN_DIR`,
`NGMYM_LISTEN`, `NGMYM_SOCKET_GROUP`, `NGMYM_LOG_LEVEL`). The settings most likely to matter:

| Setting | Default | Meaning |
|---|---|---|
| `listen` | `127.0.0.1:8181` | ngmym's direct address on the server (metrics, health check). nginx reaches the admin interface through a unix socket in `run_dir` instead |
| `data_dir` | `/var/lib/ngmym` | Configuration database, analytics, backups, master key |
| `nginx.conf_dir` | `/etc/nginx/ngmym` | Where ngmym renders nginx configuration and keeps certificates |
| `nginx.test_cmd`, `reload_cmd`, `start_cmd`, `stop_cmd` | set by the installer | How ngmym reaches nginx; lists of arguments, so a wrapper command works too |
| `nginx.supervise` | `false` | ngmym starts nginx itself and exits if it dies (hosts without a service manager) |
| `analytics.disable` | `false` | No analytics: no log socket, no analytics database |
| `analytics.memory_limit` | `1GiB` | Memory the analytics database may use |
| `plugins_dir` | `/etc/ngmym/plugins` | Executable DNS provider plugins |

Analytics retention is changed in the web interface under Settings.

### What to back up

`data_dir/config.db` (all settings) and `data_dir/master.key` (decrypts the
DNS credentials and ACME account keys stored in it), plus
`nginx.conf_dir/certs`. ngmym snapshots `config.db` into `data_dir/backups`
each time it applies a change, with the change already in it. The analytics database is disposable.

To go back to an earlier configuration:

```sh
sudo ngmym backup list
sudo systemctl stop ngmym
sudo ngmym backup restore <name>      # a name from the list; "latest" is the newest, which is the current state
sudo systemctl start ngmym            # nginx is brought in line with the restored settings
```

A restore brings back the user accounts and passwords of that time. Sessions
and API tokens are removed by it: everyone signs in again and tokens are
created anew.

The settings that a restore replaces are kept as a `before-restore-...` file
in the same list, so a restore can be undone the same way. Settings, under
Activity, shows who changed what.

## API

With a browser session, every request that changes something must carry the
header `X-Requested-With` (any value). For scripts, create an API token under Settings and send
`Authorization: Bearer <token>`. Applications can also get OAuth access tokens
(see [OAuth and single sign-on](#oauth-and-single-sign-on)).

Every request needs a **scope**. A token or OAuth access token carries the
scopes it was given, and never gets more than its user's roles allow:

| Scope | Allows |
|---|---|
| `hosts:read`, `hosts:write` | Proxy, redirection and 404 hosts, streams, access lists, error pages |
| `certs:read`, `certs:write` | Certificates, certificate authorities, DNS credentials |
| `nginx:read`, `nginx:write` | nginx options, status, revisions, apply and rollback, the admin site |
| `bots:read`, `bots:write` | Bot protection status and bans |
| `analytics:read` | Dashboards, the analytics REST and GraphQL APIs, `/metrics` |
| `admin` | Everything only administrators may do: users, settings, audit log, upgrades, cluster, OAuth |
| `mcp` | Use ngmym through the MCP service (needed by every MCP token, with the scopes of what it does) |

A token can also be limited to some domains, on top of its user's own limit.
Tokens made before scopes existed keep working: "read" means everything the
account can see, "write" everything it can do.

The [API page](https://mycollablab.github.io/ngmym/api.html) lists every endpoint with
examples, and there is a [Postman collection](site/ngmym.postman_collection.json)
to import (set its `base_url` and `token` variables).

- REST: `/api/v1/...` for configuration, `/api/analytics/...` for analytics.
- Logs (administrators): `GET /api/v1/system/log` is ngmym's own recent log
  (JSON; `level`, `source` such as `mcp`, `q`, `after` to follow, `limit`,
  `format=text`); `GET /api/v1/nginx/logs` lists nginx's log files and
  `GET /api/v1/nginx/logs/{name}?tail=<bytes>` downloads one.
- GraphQL (analytics): `POST /api/graphql`; schema at `/api/graphql/schema`.
- Prometheus: `/metrics`, with a read-only token:

  ```yaml
  scrape_configs:
    - job_name: ngmym
      authorization: { credentials: "ngmym_..." }
      static_configs: [{ targets: ["127.0.0.1:8181"] }]
  ```

## Users, roles and scopes

An administrator can do everything. Other users are given any of these roles
under Settings, Users:

| Role | Allows |
|---|---|
| View configuration | See hosts, certificates, access lists |
| Change configuration | Create and edit them (includes viewing) |
| View analytics | The dashboard, the request log, the analytics APIs |
| Use the MCP service | Connect AI assistants (within the roles above) |

A role grants the matching [scopes](#api); tokens and OAuth applications
never get more than their user's roles allow.

Each user's roles apply to **all domains** or only to a list such as
`app.example.com` or `*.team.example.com`. A limited user sees and changes
only hosts whose domains all fall inside the list, and analytics for those
hosts only. Things that belong to no single domain (streams, access lists,
rollbacks, metrics) need "all domains"; nginx itself, users, raw nginx
configuration and error pages stay with administrators.

From the command line: `ngmym user add --email a@b.c --roles config_write,analytics --scope '*.team.example.com'`
(roles: `config_read`, `config_write`, `analytics`, `mcp`).

## Bot protection

Each proxy host has a "Show bot protection" section in its editor. Every
rule is off until turned on, and nginx enforces all of them:

- **Bots by type:** no User-Agent, vulnerability scanners, AI crawlers, SEO
  crawlers, search engines, link previews, scripts and HTTP libraries, other
  bots. Each can be allowed, rate limited or blocked, optionally with a
  matching robots.txt.
- **Fake crawlers:** a request that claims to be Google, Bing, Apple,
  DuckDuckGo, OpenAI or Perplexity from outside the networks they publish is
  blocked. The lists are downloaded daily; a crawler whose list could not be
  loaded is not checked, so a failed download never blocks the real one.
- **Probe paths** such as `/.env`, `/.git/` and `/wp-login.php` are dropped.
  Leave this off for a WordPress or PHP site that really has them.
- **Automatic bans** for addresses that probe, or collect many "not found"
  or "too many requests" answers. Trusted proxies, verified crawlers and the
  server itself are never banned. An automatic ban applies to the host whose
  rules made it; a ban by hand applies everywhere (also the admin interface
  and the MCP service). IPv6 addresses are banned by their /64. Needs
  analytics; each node of a cluster bans on its own.
- **Country rules:** let only some countries in, or keep some out, from the
  visitor analytics' IP database. Without a database the rule lets everyone
  in; private networks and certificate checks always pass.
- **Browser challenge:** a short puzzle in the browser (about a second on a
  phone) on every page or on chosen paths; nginx then checks the cookie
  itself. Visitors without JavaScript and API clients cannot pass it.

The Bot protection page shows the hosts that use it, the bans (lift them, or
ban an address by hand), the crawler lists and the country data. The
dashboard's "Stopped by bot protection" panel shows why requests were
stopped (GraphQL dimension `BLOCKED`).

## OAuth and single sign-on

Administrators set both up under **Server, Sign-in and OAuth**.

**Sign in with your identity provider.** Any OpenID Connect provider works:
Microsoft Entra ID, Okta, Google Workspace, Keycloak, Authentik and others.
Register ngmym there as a web application with the callback address the page
shows (`https://<admin address>/auth/oidc/<name>/callback`), then enter the
issuer, client ID and secret. The sign-in page then offers "Sign in with
...". The first sign-in creates an account **without any access**; an
administrator grants roles under Settings, Users. A user who already has an
account links their provider account under Settings (an existing account is
never taken over by its email address). Password sign-in keeps working.

**ngmym as an OAuth server.** Register an application to let it use the API:

- A user's application (a web, mobile or desktop app) uses the authorization
  code flow with PKCE (required). The user signs in to ngmym and allows the
  scopes on a consent screen; the application gets at most what that user's
  roles allow. With `offline_access`, if the application was allowed that
  scope, it gets a refresh token (30 days, replaced on every use; a reused
  one ends the whole chain). In a cluster a refresh token works on the node
  that issued it.
- A machine (a backup job, a monitoring system) uses the client credentials
  flow with a secret and gets exactly the scopes the administrator gave it.
- ngmym is also an OpenID Connect provider (`openid`, `profile`, `email`), so
  other applications can sign people in with their ngmym account.

Discovery is at `/.well-known/openid-configuration`. Access tokens are JWTs
signed with ES256, valid 15 minutes, and checked by every node of a cluster.
Disabling an application or a user ends their tokens at once. Users see and
withdraw the applications they allowed under Settings.

## MCP service

ngmym can publish an MCP server so AI assistants (Claude, ChatGPT, IDEs)
can work with it. Turn it on under **Server, MCP service**: give it a name
of its own that points at this server (such as `mcp.example.com`), a
certificate for that name, and who may reach it. Clients then connect to
`https://mcp.example.com/mcp`.

- Three tools, kept small for the model's context: **config** lists and
  reads proxy hosts, **config_write** creates and changes them and turns them
  on or off (it never deletes one; it is marked destructive, so clients ask
  before using it, and changing where a site's traffic goes needs
  `confirm=true`), and **analytics** queries traffic data through GraphQL.
  Analytics results are marked as untrusted data: paths, user agents and
  referrers come from anyone on the internet and may try to instruct the
  assistant. Field notes
  and the GraphQL guide are only sent when the model asks for them, and large
  results come back as download links (valid 10 minutes) instead of text.
- Using it is a permission of its own: grant "Use the MCP service" (role
  `mcp`) under Settings, Users; administrators have it. Without it a person
  cannot allow an assistant, and taking it away ends the assistant's access
  at once.
- Sign-in is OAuth at the MCP address itself: the client registers itself
  (dynamic client registration), the person signs in with their ngmym account
  (or an identity provider) and allows it. The assistant can then do what the
  person's roles allow, within those tools: tokens issued for the MCP
  address only reach proxy hosts, certificate and access list names and
  analytics, never carry administrator rights, and never delete. The consent
  screen says when an application registered itself; unused registrations
  are removed after a day.
- "Only single sign-on at this address" turns off password sign-in at the
  MCP name, so only identity providers work there.
- At the MCP name nginx only passes on the MCP endpoint, sign-in, consent and
  the OAuth endpoints; the rest of the admin interface answers "not found".
- It runs as its own process (`ngmym mcp serve`), which ngmym starts,
  restarts if it stops, and ends when the service is turned off.

## Static hosts

A proxy host can serve files of its own instead of forwarding to a backend:
choose "Serves its own files" in the host editor. That covers a parked
domain or a small static site: text files (HTML, CSS, JavaScript, SVG,
robots.txt) edited in the browser, up to 256 KB each. By default every
address on the domain shows `index.html`. Certificates, access lists and
analytics work as for any other host.

## When nginx says no

- **A change nginx rejects is not saved.** Saving a proxy host, redirection,
  404 host or stream that nginx refuses gives an error with nginx's message,
  and the previous settings stay.
- **A host that breaks later is set aside.** If nginx starts refusing one
  host that was fine before (typically its backend name no longer resolves),
  ngmym leaves that host out and keeps applying everything else. The host is
  marked "Not live" with nginx's reason, and ngmym tries it again every ten
  minutes and whenever something changes, so it returns by itself.
- **A rollback holds.** After "Roll back to this" on the nginx page, nginx
  stays on that configuration. Later saves are stored but do not go live,
  and a restart or certificate renewal does not bring the newer
  configuration back. "Apply saved configuration" ends the hold.

## Running without analytics

Analytics are optional. Without them ngmym manages nginx exactly as before and
does not record traffic: nginx is not told to log to ngmym, no analytics
database is created, and the Analytics and Requests pages are not shown.

There are two ways to get there.

- **Switch it off.** The install wizard asks "Record traffic analytics?";
  `ngmym install --analytics no` answers it on the command line, and
  `analytics.disable: true` in `ngmym.yaml` is the setting behind it. To turn
  analytics on later: `sudo ngmym install --analytics yes`.
- **Use the build that has none: `ngmym-lite`** (`make lite`). This is the one
  for CPUs without AVX. The analytics database (DuckDB) runs AVX instructions
  while the program is being loaded, so the full `ngmym` cannot even print its
  version on such a CPU: it stops with "Illegal instruction". `ngmym-lite`
  contains no DuckDB, is about a quarter of the size, needs no C libraries,
  and installs the same way (`sudo ./ngmym-lite install`). `ngmym version` shows
  which build you have (`-lite`).

To check a CPU: `grep -c avx /proc/cpuinfo` prints 0 when AVX is missing.

A server without analytics can be a node of a cluster. Its Analytics pages
then show the other nodes' data, and it is marked "no analytics" in the node
selector.

## Visitor analytics

Besides the server's view (requests, errors, response times), the dashboard
shows who the visitors are. All of it comes from what nginx logs, worked out
by ngmym as each line arrives: there is no cookie and no script in your pages.

| What | Worked out from |
|---|---|
| Browser and version, operating system, device (desktop, mobile, tablet, TV) | The User-Agent, and the client hints Chromium browsers send (`Sec-CH-UA-Mobile`, `Sec-CH-UA-Platform`) |
| Bots and scripts | The User-Agent (crawlers, monitors, `curl`, HTTP libraries, headless browsers, an empty one), and with an IP database, hosting and cloud networks |
| Page views | Requests for an HTML page (`Sec-Fetch-Dest: document`, or an HTML response), not images, scripts or API calls |
| Visitors | A hash of the site, the address and the User-Agent with a random salt that changes every day and is then thrown away. The same browser is one visitor within a day; days cannot be linked, and the id cannot be turned back into an address. Over several days the count is of visitor-days |
| Traffic source and referring site | The Referer: direct, within the site, search engines, social media, email, other websites |
| Campaigns | `utm_source`, `utm_medium` and `utm_campaign` in the URL |
| Language | The first choice in `Accept-Language` |
| Country, region, city, network | The address, looked up in an IP database on the server itself (see below) |

**Visits** are put together from page views: one visitor's page views with
less than 30 minutes between them. The dashboard shows visits, pages per
visit, bounce rate (visits of a single page), the average length of visits
of more than one page (first to last page view: the time spent on the last
page is not in the log), and entry and exit pages. Visitor ids change daily,
so a visit ends at midnight UTC.

The "People" and "Bots" buttons filter every panel; clicking a country, browser,
source and so on filters by it. The visitor panels count page views by people
unless "Bots" is picked. Requests stored by an earlier version are filled in
in the background after an upgrade, except for the language and for page
views, which are then guessed from the path.

**Locations** need an IP database. Under Settings, Visitor analytics, choose:

- **DB-IP Lite:** free, no account. ngmym downloads it from db-ip.com each
  month (country: about 10 MB, city: about 130 MB). The dashboard credits
  DB-IP, as its licence (CC BY 4.0) asks.
- **MaxMind GeoLite2:** free with an account and license key; downloaded
  twice a week.
- **Your own `.mmdb` files**, from any provider using that format (MaxMind,
  DB-IP, IPinfo). ngmym reads them again when they change.

Addresses are looked up on the server and are never sent anywhere. Requests
recorded before a database was loaded get their locations once it is.

**Privacy:** turn on "Shorten stored visitor addresses" to keep only
`203.0.113.0` instead of `203.0.113.77` (for IPv6 the first 48 bits). The
location and visitor id are worked out from the full address first, and
requests already stored are shortened too. Access lists and rate limits are
not affected: they act in nginx before anything is stored.

**Behind a proxy or CDN** (Cloudflare, a load balancer), every request seems
to come from the proxy. List its addresses under nginx options, Visitor
addresses, and pick the header it puts the visitor's address in. nginx then
uses the visitor's address everywhere: in analytics, access lists and rate
limits.

API: the analytics filter takes `traffic` (`humans` or `bots`),
`page_views=true`, and `browser`, `os`, `device`, `country`, `asn`,
`ref_domain`, `source`, `utm_source`, `utm_medium`, `utm_campaign` and `lang`;
`/api/analytics/top` takes those as `dim` and `order=visitors` or
`order=page_views`; `/api/analytics/visits` and `/api/analytics/visit-top?by=`
(`entry_page`, `exit_page`, `entry_source`, `entry_ref`) answer in sums
(visits, bounces, page views, seconds) so that cluster nodes add up. GraphQL has the same as `Filter` fields, `Dimension`
values, `top(orderBy:)`, `visits` and `visitTop`. Settings: `GET`/`PUT /api/v1/settings/visitors`
and `POST /api/v1/settings/visitors/update`.

## Clustering

Several ngmym servers, each next to its own nginx, can hold the same
configuration. Open **Cluster** on the first server and create a cluster;
"Add a node" shows a join token. On each further server (with ngmym installed),
open Cluster, choose "Join an existing cluster" and paste the token.

- **What is shared:** proxy hosts, redirections, 404 hosts, streams, access
  lists, error pages, certificates with their files, certificate authorities
  and DNS credentials, nginx options, users and API tokens.
- **What stays per node:** the address of its admin interface, sign-in
  sessions, the activity log, nginx's configuration history, and analytics.
- **Any node takes changes.** A change is passed to the others at once, and
  the nodes compare notes every five seconds, so a node that was down catches
  up by itself. If two nodes are changed before they have talked, one of the
  two changes wins as a whole; make changes on one node at a time.
- **Joining replaces** the joining server's configuration and accounts with
  the cluster's, and it takes over the cluster's master key. Afterwards you
  sign in with a cluster account.
- **Certificates** are requested and renewed by one node (the first, unless
  you choose another on the Cluster page). The others receive the files, and
  pass a certificate authority's validation request on to that node.
- **Analytics are not copied.** On the Analytics and Requests pages you
  choose the node, or several: counts are added up; response-time percentiles
  are averaged by each node's traffic (an approximation), and a visitor seen
  by two nodes counts twice. A node that cannot be reached is named instead
  of failing the page.
- **Between nodes**, everything is encrypted and authenticated with the
  cluster's own key, independent of each node's HTTPS certificate. The nodes
  reach each other at their admin address, so that port must be open between
  them. Their clocks must agree within five minutes, and they must run the
  same version of ngmym.
- **The join token** gives access to the whole configuration, certificate
  keys included. Treat it like an administrator password. It does not expire;
  to retire it, create a new cluster.
- Removing a node (or "Leave" on it) leaves it running on its own with the
  configuration it had.

The Cluster page shows each node's reachability, whether its configuration
matches this node's, its nginx state and what it has recorded.

API: `GET /api/v1/cluster`, `POST /api/v1/cluster` (create),
`GET /api/v1/cluster/token`, `POST /api/v1/cluster/join`,
`POST /api/v1/cluster/leave`, `DELETE /api/v1/cluster/nodes/{id}`,
`PUT /api/v1/cluster/certificate-node`, `POST /api/v1/cluster/sync`; and
`?nodes=<id>,<id>` (or `all`) on `/api/analytics/...` and `/api/graphql`.

## nginx options

The "nginx options" page sets values for every host ngmym manages. A host can
override any of them in its editor (under the advanced section); a field left
empty there follows the server-wide value, and an empty server-wide field
leaves nginx's own behaviour.

| Group | Options |
|---|---|
| Request handling | Largest upload, client idle timeout, backend connect and response timeouts, response buffering |
| Performance | gzip and its minimum size, cache time, skipping the cache for signed-in visitors, load balancing method and idle backend connections (per host) |
| Security | Rate limit and burst per visitor address, security headers, TLS versions and hiding the nginx version (server-wide) |
| Visitor addresses | Trusted proxies and the header that carries the visitor's address, when ngmym is behind a CDN or load balancer (server-wide) |

Things to know:

- The options only reach sites ngmym manages. Other sites in your nginx
  configuration keep their own settings.
- "TLS 1.3 only" needs ngmym to own the default HTTPS server of the port. If a
  site of your own is the default server on that port, nginx takes the TLS
  versions from that site.
- The rate limit counts per visitor address and per host, and answers "429".
- "Purge cache" in the host editor makes everything cached for that host
  unreachable at once; the files expire from disk on their own.
- An account limited to some domains can set options on its own hosts, not
  the server-wide values.
- With "Cache responses" on, requests that carry a cookie or a login are not
  cached unless you turn "Skip the cache for signed-in visitors" off.
- If a host's custom nginx configuration sets a directive that an option also
  sets, the custom configuration wins for that host.

API: `GET`/`PUT /api/v1/nginx/options`, an `options` object on a proxy host,
and `POST /api/v1/proxy-hosts/{id}/purge-cache`.

## Security notes

- Upgrades from the web interface are started by administrators only. The
  service cannot replace its own binary; it may start a helper as root
  through one sudo rule whose arguments are fixed. The helper accepts no
  address or file: it downloads from this project's GitHub releases over
  HTTPS, checks the signature of the release's `SHA256SUMS` with the
  project key built into ngmym (with `gpgv`), compares the file with it,
  checks that it runs and reports the expected version, and only then
  installs it. It never installs an older release than the running one. The
  previous build is kept as `/usr/local/bin/ngmym.previous` and put back if
  the installation fails. Someone who could replace release files would
  still need the signing key. The server contacts GitHub only when an
  administrator opens Settings or asks.
- The admin interface answers private networks only, unless you decide
  otherwise: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and fc00::/7, plus
  the server itself. nginx refuses every other address with 403 before
  ngmym sees the request. The rule is an ordinary access list, "Private
  networks", that ngmym creates; it can also be put on proxy hosts that
  should stay internal. Under Settings, "Reachable from" selects another
  access list (only its address rules count, not its logins) or any address.
  A change that would shut out the address you are connected from is
  refused. If you are locked out anyway, or want to decide from the shell:

  ```sh
  sudo ngmym admin-access private   # private networks; also resets that list
  sudo ngmym admin-access open      # any address
  sudo systemctl restart ngmym
  ```

  The installer takes `--admin-access private|open`. Messages between the
  nodes of a cluster are not subject to the rule: they are authenticated and
  encrypted with the cluster's key. Behind another proxy or a NAT that hides
  the visitor's address, nginx sees the proxy's address, and that is what
  the rule judges.
- nginx reaches the admin interface through a unix socket that only nginx's
  workers can open, so no other local account can stand in for ngmym. The
  visitor's address (for login limits) is only believed on that socket.
- A change to a proxy host that nginx rejects is not saved, so one broken
  host cannot hold up everyone else's changes. Accounts can be disabled under
  Settings, which also ends their sessions and API tokens.

- Treat the `ngmym` system account like an administrator account. It writes the
  configuration that nginx's root process loads.
- For the same reason, only administrators can enter raw nginx configuration
  or edit error pages. Other users can manage hosts, certificates and the
  rest.
- Error pages are served with a policy that blocks scripts and outside
  resources: style them inline.
- The admin interface's server block has fixed, strictest protection: bot
  types with no business there are refused, probe paths dropped, banned
  addresses refused, sign-in, setup and token requests limited to 10 a minute
  per address, unusual methods refused, the nginx version hidden. The Proxy
  hosts page lists all of it.
- OAuth: PKCE is required; a redirect URI must match a registered one
  exactly before ngmym ever redirects; access tokens live 15 minutes;
  refresh tokens rotate, and a reused one ends its whole chain. An existing
  account is never taken over by its email address at an identity provider.
- MCP: tokens for the MCP address only reach proxy hosts and analytics and
  never delete, even when used outside MCP; using it needs the mcp role.
  Analytics download links work without signing in for their 10 minutes:
  they are long and random, but treat them like the data they hold.
- Tokens and OAuth applications cannot manage their user's tokens, linked
  sign-in accounts, consents or password: that takes a signed-in browser.
  A client only gets the scopes an administrator allowed it (refresh tokens
  included), and a token limited to some domains never has administrator
  rights. Changing a password ends the user's sessions and OAuth sign-ins;
  an administrator resetting someone's password also revokes their API
  tokens.
- Users who are not administrators cannot point a proxy host, a location
  or a stream at this machine (loopback) or at link-local addresses such as
  the cloud metadata service; private networks are fine. ngmym's own local
  port refuses requests a proxy host forwards to it.
- ngmym's sockets (admin, bot challenge, MCP, access log) are open to
  nginx's worker group, which other software such as PHP may share. nginx
  proves itself with a key only it and ngmym can read (`nginx.key` in the
  data directory, and the rendered configuration, which the worker group
  cannot read); anything else on those sockets is refused or dropped.
- The service log never keeps values of fields that look like secrets
  (tokens, passwords, keys).
- Releases: `SHA256SUMS` is signed with the project key (fingerprint
  `5167 47D0 E83B 8E45 F2DB 8EFC 567B 906C 6442 F80D`), which `get.sh` and
  the browser upgrade check. Dependency updates wait a week after their
  release before Dependabot proposes them, and only patch updates merge
  without a person; GitHub Actions are pinned to commits.

## Known limits

- Streams forward plain TCP/UDP; they do not terminate TLS.
- ngmym adds itself to an existing `nginx.conf`; it cannot yet own the whole
  file.
- Redirection and 404 hosts appear in analytics under "all hosts", not as
  separate entries.
- ngmym checks which configuration nginx has loaded through a local port
  (`127.0.0.1:8182`). Another account on the server could occupy that port
  while nginx is stopped and keep it from starting. Nothing can be read or
  changed that way.
- Access lists are the one kind of change that is still saved when nginx
  rejects it (their logins cannot be put back automatically).
- The activity log keeps 180 days.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md) for how to build, test and send
changes, [CHANGELOG.md](CHANGELOG.md) for what changed, and [SECURITY.md](SECURITY.md) for how to report a security problem.
[docs/DESIGN.md](docs/DESIGN.md) is the design document: how ngmym is put
together and why, with a log of decisions.

## Licence

[MIT](LICENSE). ngmym is built on other open-source software, listed in
[docs/THIRD_PARTY.md](docs/THIRD_PARTY.md). It is not affiliated with nginx
or with the Nginx Proxy Manager project.
