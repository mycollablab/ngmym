# ngmym: an nginx proxy manager with analytics in a single Go binary

This is the design document. It began as the plan, written before any code, and has been kept current since: sections 1 to 11 describe how ngmym is built, section 12 is the log of what was built and of every decision that departed from or added to the plan, and section 13 lists risks. Where an early section and the log disagree, the log is newer and wins.

Name: **ngmym**, pronounced /ˈŋiː.mɪm/ (binary `ngmym`, data dir `/var/lib/ngmym`, runtime dir `/run/ngmym`). The letters come from "NGinx Monitor y Manager"; that phrase is a side note, not the product name. Until 2026-12-01 the working name was `ngm`, and every path, variable and identifier was renamed with it.

---

## 1. High-level architecture

```
                        ┌──────────────────────────── ngmym (single process) ────────────────────────────┐
 Browser ──HTTPS──▶ nginx ──▶ │ HTTP API + embedded SPA (net/http)                                          │
   (or direct :8181)          │   ├─ auth/session middleware                                                │
                              │   ├─ config handlers ──▶ SQLite (config.db, WAL)                            │
                              │   └─ analytics handlers ──▶ DuckDB read pool (read-only conns)              │
                              │                                                                             │
                              │ Applier (1 goroutine): render templates ─▶ generation dir ─▶ nginx -t ─▶     │
                              │   swap symlink ─▶ reload ─▶ probe ─▶ commit or rollback                      │
                              │                                                                             │
                              │ ACME manager (lego): issue/renew ─▶ certs dir ─▶ signal Applier (reload)     │
                              │   HTTP-01 challenge server on /run/ngmym/acme.sock                             │
                              │                                                                             │
 nginx workers ──unix dgram──▶│ Ingest: socket reader ─▶ parse workers ─▶ bounded ring ─▶                    │
  (syslog, JSON)              │   DuckDB Writer (1 goroutine, owns ALL mutations: append, DDL, delete, ckpt) │
                              │                                                                             │
                              │ Retention scheduler ─▶ sends commands to Writer (drop/trim/checkpoint)       │
                              └─────────────────────────────────────────────────────────────────────────────┘
```

Guiding rules:

1. **One owner per mutable resource.** The nginx config tree has one owner (Applier). The DuckDB file has one mutator (Writer). SQLite has one write connection. Everything else reads.
2. **Nginx must never wait on ngmym.** Logging is fire-and-forget datagrams; if ngmym is down or slow, nginx drops log lines, never requests.
3. **Analytics data is disposable; config data is not.** SQLite gets backups and migrations discipline. DuckDB can be deleted and recreated on corruption without user harm.

---

## 2. Dependency choices

| Concern | Choice | Why |
|---|---|---|
| Go version | Go 1.26+ | Range-over-func, stdlib router patterns, `log/slog`. |
| SQLite | `modernc.org/sqlite` (pure Go) | As requested. Keeps the config/store packages testable with `CGO_ENABLED=0` and avoids a second C amalgamation in the build. Slightly slower than mattn, irrelevant at control-plane write rates. |
| DuckDB | `github.com/duckdb/duckdb-go/v2` (successor of `marcboeker/go-duckdb`) | Official driver, exposes the Appender API, ships prebuilt static `libduckdb` for linux/amd64, linux/arm64, darwin. Requires CGO. The prebuilt linux/amd64 library needs a CPU with AVX (it crashes with SIGILL on chips without it, such as the Celeron J4125); `ngmym doctor` should check for this. |
| HTTP router | stdlib `net/http.ServeMux` (method + wildcard patterns) | No dependency needed since Go 1.22. Small hand-written middleware chain (logging, recover, auth, CSRF, gzip). |
| ACME | `github.com/go-acme/lego/v4` as a library | We issue certs for nginx, not for a Go TLS listener, so lego (not certmagic) is the right fit. Supports HTTP-01, DNS-01 with 100+ providers (NPM parity), EAB, ARI renewal hints. |
| JSON log parsing | `github.com/valyala/fastjson` with a `ParserPool` | Near zero-alloc parsing of a fixed, known schema. Hot path. |
| Password hashing (admin) | `golang.org/x/crypto/argon2` (argon2id) | Modern default. |
| Basic-auth hashes for nginx | SHA-512 crypt (`$6$`) via `github.com/GehirnInc/crypt` | nginx `auth_basic_user_file` uses libc `crypt()`. glibc does not do bcrypt; `$6$` works on glibc and musl. |
| Secret encryption | stdlib AES-256-GCM | DNS provider credentials and ACME account keys encrypted at rest in SQLite. Key from `/var/lib/ngmym/master.key` (0600) or env. |
| Migrations | Embedded `*.sql` files + tiny in-house runner using `PRAGMA user_version` | No dependency; migrations are linear and forward-only. |
| Concurrency helpers | `golang.org/x/sync/errgroup` | Supervised startup/shutdown. |
| Metrics (optional) | `github.com/prometheus/client_golang` | `/metrics` for ingest drops, flush latency, apply results. |
| Frontend | Svelte 5 + TypeScript + Vite, built to `web/dist`, embedded with `embed.FS` | Small bundles, simple reactivity, no runtime server. Node is a build-time dependency only. |
| Charts | uPlot (time series) + hand-rolled SVG bars/tables | uPlot is ~45 KB and handles 100k+ points smoothly. |

Alternative frontend if the team wants zero Node: `templ` + htmx + uPlot. Same embed story, fewer moving parts, less rich interactivity. Recommendation stays Svelte for the analytics view.

### Build and packaging

- CGO is mandatory because of DuckDB. Build inside a glibc builder image (e.g. `golang:1.26-bookworm`) per target arch; cross-compiling CGO is more trouble than per-arch CI runners.
- Link flags: `-ldflags "-s -w -X main.version=..." -extldflags "-L<dir with only libstdc++.a> -static-libgcc"` so the only runtime dependency is glibc. (`-static-libstdc++` has no effect here because the DuckDB bindings pass an explicit `-lstdc++`; the Makefile sets up the search-path directory.) Fully static musl builds are not a supported duckdb-go target; do not plan on them.
- `make build` runs `npm ci && npm run build` in `web/`, then `go build ./cmd/ngmym`.
- Release artifacts: `ngmym-linux-amd64`, `ngmym-linux-arm64`, no container image (see the decision below).

---

## 3. Project layout

```
ngmym/
├── cmd/ngmym/main.go                 # flags, subcommands: serve, install, uninstall, migrate, user add, doctor
├── internal/
│   ├── app/                        # wiring + errgroup supervision, startup/shutdown order
│   ├── config/                     # process config (flags/env/yaml); runtime settings live in SQLite
│   ├── store/                      # SQLite access layer
│   │   ├── db.go                   # open, pragmas, write conn vs read pool
│   │   ├── migrate.go
│   │   ├── migrations/0001_init.sql ...
│   │   └── repo_*.go               # proxy_hosts, certs, access_lists, users, settings, ...
│   ├── install/                    # `ngmym install`/`uninstall`: preflight, steps, manifest, rollback
│   │   └── templates/              # systemd unit, sudoers, sysctl, conf.d drop-in (embedded)
│   ├── nginx/
│   │   ├── conftok/                # nginx config tokenizer + block locator (install, doctor, importer)
│   │   ├── render.go               # model -> files (text/template)
│   │   ├── templates/*.tmpl        # http.conf, proxy_host.tmpl, redirect_host.tmpl, stream.tmpl, ...
│   │   ├── generation.go           # build/swap/prune generation dirs
│   │   ├── applier.go              # serialized apply loop, debounce, rollback
│   │   ├── runner.go               # test/reload commands (local exec, docker exec, custom)
│   │   └── probe.go                # post-reload generation verification
│   ├── acme/                       # lego client, account mgmt, renew scheduler, challenge server
│   ├── ingest/
│   │   ├── listener.go             # unix datagram socket lifecycle + recv loop
│   │   ├── syslog.go               # RFC3164 header strip
│   │   └── parse.go                # fastjson -> Row
│   ├── analytics/
│   │   ├── duck.go                 # open, settings, read pool
│   │   ├── partitions.go           # daily table catalog (atomic snapshot)
│   │   ├── writer.go               # single mutator goroutine (appender + commands)
│   │   ├── retention.go            # scheduler that issues drop/trim/checkpoint commands
│   │   └── query.go                # whitelisted query builders for the dashboard
│   ├── api/                        # HTTP handlers, DTOs, validation, middleware
│   ├── auth/                       # sessions, API tokens, argon2id
│   └── secrets/                    # AES-GCM envelope for stored secrets
├── web/                            # Svelte app; web/embed.go exposes dist/ as embed.FS
├── deploy/
│   └── docker-compose.example.yml  # nginx container + ngmym container sharing /run/ngmym and conf dir
│                                   # (systemd unit etc. live embedded in internal/install/templates)
├── test/
│   ├── integration/                # real nginx in docker: apply, reload, rollback, log flow
│   └── loadgen/                    # unix-dgram load generator for ingest benchmarks
└── Makefile
```

---

## 4. Nginx integration

### 4.1 Integration modes

1. **Include mode (default, existing install).** The user adds one line inside the `http {}` block of their `nginx.conf`, and optionally one at top level for TCP/UDP streams:
   ```nginx
   http {
       ...
       include /etc/nginx/ngmym/live/http.conf;
   }
   include /etc/nginx/ngmym/live/stream.conf;   # optional, L4 streams
   ```
   `ngmym install` (section 4.7) adds these lines for the user, with a backup and an `nginx -t` check.
2. **Managed mode (containers / fresh hosts).** ngmym renders the full `nginx.conf` too. This allows testing a candidate config with `nginx -t -c <candidate>` before it ever becomes live. Selected with `ngmym install --mode managed`.

### 4.2 Directory structure (owned by ngmym)

```
/etc/nginx/ngmym/
├── live -> generations/000123          # atomic symlink, the only thing nginx.conf references
├── generations/
│   ├── 000122/                         # previous, kept for rollback (keep last N=10)
│   └── 000123/
│       ├── GENERATION                  # id + sha256 of rendered content + timestamp
│       ├── http.conf                   # log_format, maps, ACME catch-all, probe server, includes below
│       ├── stream.conf
│       ├── hosts/proxy_12.conf         # one file per proxy host
│       ├── hosts/redirect_4.conf
│       ├── hosts/dead_2.conf           # "404 hosts"
│       ├── streams/stream_3.conf
│       └── access/al_7.htpasswd        # access-list basic auth files
├── bots/                               # NOT generational: bot protection lists (4.8), reload only
│   ├── claims.conf  crawlers.conf      # verified crawler operators and their networks
│   └── bans.conf    countries.conf     # banned addresses; networks of the countries rules name
├── certs/                              # NOT generational; referenced by absolute path
│   ├── 17/fullchain.pem
│   ├── 17/privkey.pem                  # 0640, group readable by nginx master (root anyway)
│   └── custom/…                        # user-uploaded certs
└── snippets/                           # static shared snippets shipped with ngmym (proxy headers, ssl params)
```

Certificates live outside generations so renewals only need a reload, not a re-render, and old generations stay valid if rolled back.

### 4.3 Rendering

- `text/template` with a strict model built from SQLite in one read transaction (consistent snapshot).
- All user strings that reach nginx syntax pass through validators at the API layer (domain names, header names/values, paths, CIDRs) plus an escaping helper in templates. Custom "advanced config" blocks are allowed (NPM parity) but flagged as raw and always validated by `nginx -t`.
- Rendering is deterministic (sorted maps, stable ordering). The whole generation gets a content hash; if it equals the live hash, the apply is a no-op.
- Every managed server block gets:
  ```nginx
  set $ngmym_host_id 12;
  access_log syslog:server=unix:/run/ngmym/access.sock,facility=local7,severity=info,tag=ngmym,nohostname ngmym_json;
  # optional per host: keep a file log too
  ```
  Only ngmym-managed servers log to the socket. The user's own servers are untouched.

`http.conf` defines the log format once:

```nginx
log_format ngmym_json escape=json
  '{"t":$msec,"h":"$ngmym_host_id","host":"$host","ip":"$remote_addr",'
  '"m":"$request_method","u":"$request_uri","p":"$server_protocol","sch":"$scheme",'
  '"s":$status,"bs":$bytes_sent,"bbs":$body_bytes_sent,"rl":$request_length,'
  '"rt":$request_time,"ut":"$upstream_response_time","us":"$upstream_status",'
  '"ua_addr":"$upstream_addr","cs":"$upstream_cache_status","tls":"$ssl_protocol",'
  '"ref":"$http_referer","ua":"$http_user_agent","rid":"$request_id"}';
```

Correction: an earlier version of this plan said nginx caps syslog access-log messages at 2048 bytes. It does not; that limit is for the error log. A test against nginx 1.24 confirms a 3,960-byte access-log line arrives whole. The long fields (URL, referer, user agent) are still placed last in the format, and the parser recovers a line that arrives cut off (for example one larger than the 64 KiB read buffer), reporting it as `salvaged`.

Numeric variables (`$msec`, `$status`, `$bytes_sent`, `$request_time`, ...) are emitted unquoted. Upstream fields can be `-` or comma/colon lists (retries, internal redirects); the parser handles both.

### 4.4 Safe apply, reload and rollback

All applies go through a single **Applier goroutine** with a request channel. API writes enqueue an apply request and can either wait for the result (default for the UI, so errors surface inline) or return immediately. Requests arriving within a 300 ms debounce window are coalesced into one apply.

Apply algorithm:

1. Snapshot config from SQLite, render to `generations/<N>.tmp/`, fsync, rename to `generations/<N>/`.
2. If hash equals live hash: done.
3. **Test:**
   - Managed mode: `nginx -t -c generations/<N>/nginx.conf`. Failure leaves `live` untouched.
   - Include mode: nginx can only test the real `nginx.conf`, which points at `live`. So: create `live.new -> generations/<N>`, `rename(live.new, live)` (atomic), run `nginx -t`. On failure, atomically swap back to the previous generation immediately. The bad config is only "live on disk" for the few milliseconds of `nginx -t`, and nginx only rereads config on reload/restart, which only the Applier triggers. Document that a manual `nginx -s reload` by an admin during that window is the only exposure.
4. **Reload:** `nginx -s reload` (or `systemctl reload nginx`, or `docker exec <ctr> nginx -s reload`, all configurable as `test_cmd` / `reload_cmd`).
5. **Verify:** reload is asynchronous and can fail after `-t` passes (port bind failure, unreadable cert). Each generation's `http.conf` includes a probe server:
   ```nginx
   server {
       listen 127.0.0.1:8182;
       location = /__ngmym/generation { return 200 "123"; }
       location = /__ngmym/status     { stub_status; }
   }
   ```
   ngmym polls it (no keepalive) until it returns `N`, timeout 10 s. Timeout means nginx kept the old config: swap `live` back, reload again, mark generation failed, capture the tail of the nginx error log for the UI.
6. **Commit:** record generation in `config_revisions`, prune generations beyond the last 10 (never pruning the live one or the last known good).

Startup reconcile: render from SQLite; if the hash differs from `live`, apply. This also repairs a hand-edited `live` tree.

Manual rollback from the UI: "apply generation N" re-runs steps 3-6 against an existing generation dir. Note this rolls back nginx only; SQLite is the source of truth, so the UI also offers "restore config DB snapshot" (see 6.4) for a full rollback.

### 4.5 Unix socket lifecycle

Sockets live in `/run/ngmym/` (systemd `RuntimeDirectory=ngmym`, mode 0750, group shared with the nginx worker user, e.g. `www-data`/`nginx`).

| Socket | Created by | Type | Purpose |
|---|---|---|---|
| `/run/ngmym/access.sock` | ngmym | `unixgram` | nginx workers send access logs |
| `/run/ngmym/acme.sock` | ngmym | `unix` stream (HTTP) | nginx proxies `/.well-known/acme-challenge/` here |

Lifecycle for `access.sock`:

1. On start: if the path exists, try to `connect` to it. If something answers, another ngmym is running: abort. Otherwise `unlink` the stale file.
2. `net.ListenUnixgram`, then `chmod 0660` and `chown :<nginx group>` (nginx workers need write permission on the socket file).
3. Set `SO_RCVBUF` large (8-16 MiB; needs `net.core.rmem_max` raised, `ngmym doctor` checks this). Also check `net.unix.max_dgram_qlen` (queue length per socket, often 512 or lower) and recommend raising it to e.g. 4096+ via sysctl. With a nonblocking sender, a full queue makes nginx drop the line (EAGAIN), never block the request.
4. On shutdown: close and unlink.
5. Restart behavior: nginx's syslog code reconnects after send errors, so a fresh socket inode after ngmym restarts should be picked up automatically. This must be verified in the integration suite against the nginx versions we support. Fallback if it is not reliable: the Applier issues a reload after the listener comes up (cheap and graceful).

Containerized nginx: share a **directory** volume for `/run/ngmym` (never bind-mount the socket file itself, a recreated socket would not be visible), and share `/etc/nginx/ngmym`. UID/GID mapping between the containers is configured in the example compose file.

ACME HTTP-01: `http.conf` contains a catch-all `listen 80 default_server` block, and every managed port-80 server includes:
```nginx
location ^~ /.well-known/acme-challenge/ { proxy_pass http://unix:/run/ngmym/acme.sock; }
```
The challenge server keeps tokens in memory, so no webroot permissions are involved. If an existing install already owns `default_server` on :80, `ngmym doctor` warns and the user picks whether ngmym adds the challenge location only to its own hosts.

### 4.6 Privileges

ngmym needs to write `/etc/nginx/ngmym`, run `nginx -t`, and trigger reloads. Options, in order of preference:
- Run as user `ngmym` with write access to `/etc/nginx/ngmym`, and a narrow sudoers rule for exactly `nginx -t` and `nginx -s reload`. `nginx -t` realistically needs root because it reads every private key referenced by the user's existing servers. Because sudo is involved, the unit cannot set `NoNewPrivileges=yes`; the other hardening options still apply.
- Run as root under systemd hardening (`ProtectSystem=strict`, `ReadWritePaths=/etc/nginx/ngmym /var/lib/ngmym`, `NoNewPrivileges`, etc.).
- Container mode: `docker exec` via a mounted Docker socket (powerful, document the risk) or nginx container with a tiny reload sidecar.

`ngmym install` sets up the first option by default and the second with `--run-as root`.

### 4.7 `ngmym install`: one-command host setup

`./ngmym install` turns a host with a working nginx into a host running ngmym. It must be run as root, is idempotent (safe to re-run, it converges instead of duplicating), and is transactional (every change is recorded and undone in reverse order if a later step fails).

**Usage**

```
./ngmym install [flags]

  --mode include|managed     default include; managed takes over nginx.conf
  --nginx-bin PATH           default: autodetect from PATH, /usr/sbin/nginx
  --nginx-conf PATH          default: --conf-path from `nginx -V`
  --conf-dir PATH            default /etc/nginx/ngmym
  --data-dir PATH            default /var/lib/ngmym
  --listen ADDR              admin UI/API, default 127.0.0.1:8181
  --run-as ngmym|root          default ngmym (dedicated user + sudoers rule)
  --admin-email EMAIL        create first admin; password prompted or generated
  --streams                  also wire the top-level stream {} include
  --acme-default-server      let ngmym own the :80 default_server for HTTP-01
  --no-systemd               skip unit install/enable (print the run command instead)
  --no-sysctl                skip kernel tuning
  --install-nginx            if nginx is missing, install it with apt/dnf (opt-in)
  --dry-run                  print the full plan of changes, touch nothing
  -y, --yes                  non-interactive; accept defaults

./ngmym uninstall [--purge]    reverse install; --purge also deletes data dir and conf dir
```

**Steps**

1. **Preflight (read-only).** Must be root. Locate nginx and parse `nginx -V`: version (enforce a minimum, e.g. 1.22), `--conf-path`, `--pid-path`, and modules (`http_ssl`, `http_v2`, `stub_status`, `stream` if `--streams`; `http_v3` noted if present). Run `nginx -T` and parse it with ngmym's own config tokenizer to find: the worker `user` directive (default `nginx` or `www-data` by distro), whether an `http {}` block exists and which file holds it, whether `conf.d/*.conf` is included inside `http`, existing `default_server` on :80/:443, and server_names that would conflict later. Check the init system (systemd present?), free disk space, and that `--listen` is free. Any hard failure stops here with nothing changed.
2. **Show the plan.** Print every file that will be created or edited and every command that will run. Continue on confirmation (or `--yes`). `--dry-run` stops here.
3. **Binary.** Copy itself (`os.Executable()`) to `/usr/local/bin/ngmym` if it is not already running from there.
4. **User and directories.** Create system user/group `ngmym` (unless `--run-as root`), add `ngmym` to the nginx worker group so it can hand the log socket to nginx. Create `/etc/nginx/ngmym/{generations,certs,snippets}` (owner ngmym, group nginx-worker, 0750), `/var/lib/ngmym` (0700), and `/etc/ngmym/ngmym.yaml` with the detected values (nginx paths, worker group, mode, listen address).
5. **Initial generation.** Render generation 1 with zero hosts: `log_format`, the probe server, the ACME catch-all (only if `--acme-default-server` or no other :80 `default_server` exists), empty `stream.conf`. Point `live` at it. This has to happen before step 6, otherwise the include would reference a path that does not exist and `nginx -t` would fail.
6. **Hook nginx.**
   - Include mode, `http`: if `nginx -T` shows `conf.d/*.conf` included inside `http` (Debian, Ubuntu, RHEL, official nginx packages), drop `/etc/nginx/conf.d/00-ngmym.conf` containing the single include line. No edit of `nginx.conf` at all. Otherwise back up `nginx.conf` to `nginx.conf.ngmym-bak-<ts>` and insert the include just before the closing brace of the `http` block, wrapped in markers:
     ```nginx
         # BEGIN ngmym (managed by ngmym install, do not edit)
         include /etc/nginx/ngmym/live/http.conf;
         # END ngmym
     ```
     Insertion uses the tokenizer (comments, quoted strings, nested braces) rather than regex, and re-running finds the markers instead of adding a second copy.
   - Include mode, `stream` (`--streams`): `stream` must sit at the top level, where `conf.d` is not included, so this always uses the marker edit at the end of `nginx.conf`.
   - Managed mode: back up `nginx.conf`, write ngmym's own `nginx.conf` that keeps the detected `user`, `worker_processes`, `pid`, and `load_module` lines and includes `live/`, plus the existing `conf.d`/`sites-enabled` includes so the user's current sites keep working.
   - Then run `nginx -t`. On failure: restore the backup or remove the drop-in, show nginx's error output, roll back previous steps, exit non-zero.
7. **Kernel tuning** (unless `--no-sysctl`). Write `/etc/sysctl.d/90-ngmym.conf` with `net.core.rmem_max = 16777216` and `net.unix.max_dgram_qlen = 4096` (only raising values, never lowering ones already higher), then `sysctl --system`.
8. **Privileges.** For `--run-as ngmym`: write `/etc/sudoers.d/ngmym` allowing exactly `<nginx-bin> -t` and `<nginx-bin> -s reload` with NOPASSWD, validate with `visudo -cf` before moving it into place (0440). If the host uses `systemctl reload nginx` instead, that command is allowed and configured as `reload_cmd`.
9. **Database and admin.** Run SQLite migrations, create the DuckDB file and today's partition, create the admin user from `--admin-email` (password prompted, or generated and printed once). Without `--admin-email`, a one-time setup token is printed and the first browser visit creates the admin.
10. **Service.** Install `/etc/systemd/system/ngmym.service` (rendered from an embedded template with the right `User=`, `RuntimeDirectory=ngmym`, `RuntimeDirectoryMode=0750`, `ReadWritePaths=`, `After=nginx.service`), `daemon-reload`, `enable --now ngmym`. `/run/ngmym` group ownership is set by the service at startup (systemd does not set a group other than the service's own on `RuntimeDirectory`, so ngmym chgrps it to the nginx worker group itself).
11. **Reload and verify.** `nginx -s reload`, wait for the probe to return generation 1, wait for ngmym `/healthz`, send one request through nginx to a probe location that logs to the socket and confirm the row lands in DuckDB. That proves the whole log path (socket perms, group membership, sysctls) end to end.
12. **Report.** Print the admin URL, credentials or setup token, what changed, and how to undo it (`ngmym uninstall`). Then run `ngmym doctor` and print its result.

**Install manifest.** Every change (file created, file edited with backup path, user created, sysctl written, unit installed) is appended to `/var/lib/ngmym/install.json` as it happens. Rollback during a failed install and `ngmym uninstall` both walk this manifest in reverse. Uninstall never deletes data unless `--purge` is given, and it refuses to restore an `nginx.conf` backup if the file was changed after install (the marker block is removed instead).

**Container target.** `ngmym install --target docker --nginx-container <name>` does not touch the host. It inspects the nginx container (`docker inspect` for mounts, user), prints or writes a compose override that adds the shared `/run/ngmym` and `/etc/nginx/ngmym` volumes, the include drop-in, and an ngmym service with `reload_cmd: docker exec <name> nginx -s reload`. This is a v1 decision point (see section 13).

**Code location:** `internal/install/` (steps, manifest, rollback), `internal/nginx/conftok/` (tokenizer and block locator, shared with `doctor` and the NPM importer), templates for the unit, sudoers, sysctl and drop-in files embedded with `embed.FS`.

**Testing:** a matrix of distro containers with systemd (Debian 12, Ubuntu 24.04, Rocky 9, Alpine for the "nginx without conf.d" case) and nginx from distro packages and from nginx.org. Each runs `install`, the end-to-end log check, `install` again (expect no changes), `uninstall`, then compares the filesystem to a pre-install snapshot. Failure injection: break `nginx -t` mid-install and verify full rollback.

### 4.8 Bot protection

Per proxy host, stored as `options.bots` (store.BotOptions, JSON like the other typed options, so it needs no migration and travels with the cluster sync). Everything is enforced by nginx; ngmym only keeps lists and answers the challenge.

**Rendered once in http.conf** (only when an enabled host uses it; maps and geo are lazy, so hosts without rules pay nothing):
- `map $http_user_agent $ngmym_bot_cat`: empty, scanner, ai, seo, search, social, tool, other, first match wins (patterns in `internal/nginx/bots.go`).
- `map $uri $ngmym_probe`: paths only vulnerability scanners ask for.
- Crawler verification: `$ngmym_bot_claim` (operator the User-Agent claims, from `bots/claims.conf`), `geo $ngmym_crawler_net` (operator owning the address, `bots/crawlers.conf`), and `map "$claim:$net" $ngmym_crawler` = 1 verified (backreference match), 2 false, 0 no claim. claims.conf names only operators whose lists downloaded, so a failed download never blocks a real crawler.
- `geo $ngmym_banned` (`bots/bans.conf`) and `geo $ngmym_country` (`bots/countries.conf`, with its own `default`: "ZZ" when no IP database is loaded, "--" for private networks; rules let both through).

**Per host, in the server block** (rewrite phase, in this order): banned (403), false crawler (403), country (403; verified crawlers and `/.well-known/acme-challenge/` exempt), probe path (444), blocked category (403), limited categories (`limit_req` on a per-host zone keyed only for those categories, 429), challenge. Each rule sets `$ngmym_block`, which the log format carries as `blk` and analytics stores in the `blocked` column (dimension and filter `blocked`). Every managed server sets `$ngmym_block ""` so the log format never sees an unset variable.

**Challenge.** `secure_link $cookie_ngmym_h,$cookie_ngmym_e` with `secure_link_md5 "$secure_link_expires|$remote_addr|<host id>|<secret>"`: nginx validates the cookie itself. Without a valid one (and not a verified crawler) the request is rewritten internally to `/.well-known/ngmym/challenge`, proxied to ngmym on `<run_dir>/bots.sock`. The page makes the browser find a nonce with SHA-256(seed ":" nonce) starting with N zero bits (default 18, about a second on a phone); the seed is an HMAC over time, address and host, valid 15 minutes. A correct answer to `/.well-known/ngmym/verify` sets both cookies. The secret is the shared setting `bots.secret`, so cookies are valid on every cluster node.

**Lists and bans** (`internal/bots`). The Applier calls `Manager.Prepare` with the configuration before each render; it writes the lists that configuration needs and asks for a reload when a list changed even if the generation did not. In the background the Manager downloads crawler networks daily (Google, Bing, Apple, DuckDuckGo, OpenAI, Perplexity; all lists of an operator must succeed, networks shorter than /8 or /19 are refused), rebuilds the country list when the IP database changes (networks of the named countries only, neighbours joined), lifts expired bans, and reloads nginx at most every 10 s. Automatic bans observe each ingested row before enrichment (full address): probe hits within 10 minutes, or "not found" / "too many requests" answers within a minute, above the host's thresholds. Loopback, trusted proxies and verified crawlers are never banned. Bans are per node, kept in `<data_dir>/bots/state.json`, capped at 50,000 (counters at 200,000).

---

## 5. Ingestion pipeline and concurrency model

### 5.1 Pipeline

```
recv loop (1 goroutine)          parse workers (P goroutines)       Writer (1 goroutine)
ReadFromUnix into pooled 64KiB   strip "<190>Nov 30 ... ngmym: "      batches rows into
buffers; MSG_TRUNC check  ─────▶ fastjson parse -> Row struct ────▶ DuckDB Appender
push []byte to chan (cap 64k)    truncate long fields (2 KiB caps)  flush at 10k rows or 1 s
drop+count if chan full          push Row to chan (cap 256k)        + executes commands
```

- The recv loop does nothing but read and hand off, so the kernel queue drains as fast as possible.
- Parse workers: `P = min(4, NumCPU)` by default. Bad lines increment `ingest_parse_errors_total` and are sampled into the debug log.
- Both channels are bounded. When full, the producer drops and counts (`ingest_dropped_total{stage}`), never blocks. Dropped counts are surfaced in the dashboard header so gaps are visible.
- Row ordering across parse workers is not preserved. That is fine: rows carry their own timestamp and DuckDB zonemaps tolerate near-sorted data.

Throughput expectation: the Appender handles well over 1M rows/s; the realistic ceiling is parsing, roughly 300-500k lines/s/core with fastjson. The design target is 50k req/s sustained with headroom. `test/loadgen` validates this.

### 5.2 DuckDB concurrency: zero lock contention by construction

DuckDB is in-process MVCC with optimistic concurrency. Conflicts only arise between concurrent writers touching the same data, and checkpoints get skipped while other transactions are active. The model removes both:

| Actor | Connection | Does |
|---|---|---|
| **Writer** goroutine | 1 dedicated `driver.Conn` | The **only** mutator: Appender flushes to today's partition, `CREATE TABLE` for upcoming partitions, `DROP TABLE` for expired ones, chunked `DELETE` on the oldest cold partition, `CHECKPOINT`. |
| Retention scheduler | none | Decides what should happen and sends commands to the Writer's command channel. Never touches the DB itself. |
| Dashboard readers | `sql.DB` pool, `MaxOpenConns = 4` (configurable) | Read-only `SELECT`s. MVCC snapshots mean they never block or get blocked by appends or drops. |

Writer loop (pseudocode):

```go
for {
    select {
    case r := <-rows:          buf = append(buf, r); if len(buf) >= 10_000 { flush() }
    case <-ticker.C:           flush()                           // every 1 s
    case cmd := <-commands:    flush(); cmd.run(conn); cmd.done <- err
    case <-ctx.Done():         drainRows(); flush(); checkpoint(); return
    }
}
```

Consequences:
- No write-write conflicts are possible because there is exactly one writer.
- `CHECKPOINT` runs right after a flush on the writer's own connection, so the appender has no open transaction at that moment and the checkpoint is not skipped on its account. Readers in flight can still cause DuckDB to defer it; the scheduler simply retries on the next cycle.
- Retention commands are small: `DROP TABLE` is a catalog operation; trims delete at most one hour of rows per command, so the row channel buffer (256k rows ≈ several seconds at 50k/s) easily absorbs the pause.
- Group commit: a flush costs one fsync regardless of batch size, and fsync can take 100 ms or more on network-backed disks. When rows are still queued after reaching `flush_rows`, the Writer keeps appending and flushes once the queue is empty or the batch reaches 20 x `flush_rows`. Measured on a 2-core VM with ~130 ms fsync: a fixed 10k batch capped at ~41k rows/s and dropped rows at 50k/s; with group commit, 50k/s and 92k/s ran with no drops inside ngmym.
- Appender error handling: on a flush error, close and recreate the appender, log the batch size lost, increment a counter. Never retry indefinitely.

DuckDB settings at open: `threads = max(2, NumCPU/2)` (leave CPU for nginx), `memory_limit` default 1 GiB (configurable), `preserve_insertion_order = false` (lets aggregations parallelize freely), `checkpoint_threshold` (formerly `wal_autocheckpoint`) left at default.

Every reader query gets a `context` timeout (default 15 s) and the API caps concurrent analytics requests with a semaphore matching the pool size, so a burst of dashboard tabs cannot starve the writer of CPU.

### 5.3 Analytics data is disposable

If `analytics.duckdb` fails to open (corruption, version mismatch after an upgrade), rename it to `analytics.duckdb.broken-<ts>`, create a fresh one, log loudly. Upgrades that change the DuckDB storage format follow the same path, optionally exporting first.

---

## 6. SQLite (control plane)

### 6.1 Connection setup

- `config.db` in `/var/lib/ngmym/`. Pragmas on every connection: `journal_mode=WAL`, `synchronous=NORMAL`, `foreign_keys=ON`, `busy_timeout=5000`.
- Two handles: a **write** `*sql.DB` with `MaxOpenConns=1` (serializes writers in Go instead of hitting `SQLITE_BUSY`) and a **read** pool. Write transactions use `BEGIN IMMEDIATE`.
- Write volume is tiny (admin actions, cert renewals, sessions), so contention is a non-issue.

### 6.2 Schema (initial migration)

```sql
-- identity
CREATE TABLE users (
  id            INTEGER PRIMARY KEY,
  email         TEXT NOT NULL UNIQUE COLLATE NOCASE,
  name          TEXT NOT NULL,
  password_hash TEXT NOT NULL,              -- argon2id PHC string
  is_admin      INTEGER NOT NULL DEFAULT 0,
  disabled      INTEGER NOT NULL DEFAULT 0,
  created_at    INTEGER NOT NULL,           -- unix seconds everywhere
  updated_at    INTEGER NOT NULL
);
CREATE TABLE sessions (
  id_hash     BLOB PRIMARY KEY,             -- sha256 of cookie token
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at  INTEGER NOT NULL,
  expires_at  INTEGER NOT NULL,
  user_agent  TEXT, ip TEXT
);
CREATE INDEX sessions_expires ON sessions(expires_at);
CREATE TABLE api_tokens (
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name        TEXT NOT NULL,
  token_hash  BLOB NOT NULL UNIQUE,
  scopes      TEXT NOT NULL DEFAULT 'read',  -- 'read' | 'write'
  last_used_at INTEGER, expires_at INTEGER, created_at INTEGER NOT NULL
);

-- runtime settings (retention, ACME defaults, ui prefs); typed by convention
CREATE TABLE settings (
  key   TEXT PRIMARY KEY,
  value TEXT NOT NULL                        -- JSON
);
-- seeded: analytics.retention_hours = 72, analytics.flush_rows = 10000, acme.default_email, ...

-- certificates
CREATE TABLE acme_accounts (
  id          INTEGER PRIMARY KEY,
  email       TEXT NOT NULL,
  directory   TEXT NOT NULL,                 -- LE prod / staging / custom CA
  key_enc     BLOB NOT NULL,                 -- AES-GCM encrypted private key
  registration TEXT NOT NULL,                -- JSON from lego
  eab_kid     TEXT, eab_hmac_enc BLOB,
  created_at  INTEGER NOT NULL,
  UNIQUE(email, directory)
);
CREATE TABLE dns_credentials (
  id          INTEGER PRIMARY KEY,
  name        TEXT NOT NULL UNIQUE,
  provider    TEXT NOT NULL,                 -- lego provider code, e.g. 'cloudflare'
  config_enc  BLOB NOT NULL                  -- encrypted JSON of env-style vars
);
CREATE TABLE certificates (
  id            INTEGER PRIMARY KEY,
  name          TEXT NOT NULL,
  source        TEXT NOT NULL CHECK (source IN ('acme','custom')),
  acme_account_id INTEGER REFERENCES acme_accounts(id),
  challenge     TEXT CHECK (challenge IN ('http-01','dns-01')),
  dns_credential_id INTEGER REFERENCES dns_credentials(id),
  key_type      TEXT NOT NULL DEFAULT 'ec256',
  status        TEXT NOT NULL DEFAULT 'pending', -- pending|valid|renewing|error|expired
  not_before    INTEGER, not_after INTEGER,
  renew_after   INTEGER,                     -- from ARI or not_after - 30d
  last_error    TEXT,
  fingerprint   TEXT,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE certificate_domains (
  certificate_id INTEGER NOT NULL REFERENCES certificates(id) ON DELETE CASCADE,
  domain         TEXT NOT NULL COLLATE NOCASE,
  PRIMARY KEY (certificate_id, domain)
);
CREATE INDEX certificates_renew ON certificates(status, renew_after);
-- PEM material lives on disk under certs/<id>/; DB stores metadata only.

-- access lists
CREATE TABLE access_lists (
  id           INTEGER PRIMARY KEY,
  name         TEXT NOT NULL UNIQUE,
  satisfy_any  INTEGER NOT NULL DEFAULT 0,   -- nginx 'satisfy any|all'
  pass_auth_upstream INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE access_list_rules (
  id             INTEGER PRIMARY KEY,
  access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
  position       INTEGER NOT NULL,
  action         TEXT NOT NULL CHECK (action IN ('allow','deny')),
  cidr           TEXT NOT NULL               -- validated; 'all' allowed
);
CREATE TABLE access_list_users (
  id             INTEGER PRIMARY KEY,
  access_list_id INTEGER NOT NULL REFERENCES access_lists(id) ON DELETE CASCADE,
  username       TEXT NOT NULL,
  password_crypt TEXT NOT NULL,              -- $6$ sha512-crypt, written into htpasswd
  UNIQUE(access_list_id, username)
);

-- hosts
CREATE TABLE proxy_hosts (
  id              INTEGER PRIMARY KEY,
  enabled         INTEGER NOT NULL DEFAULT 1,
  forward_scheme  TEXT NOT NULL CHECK (forward_scheme IN ('http','https')),
  certificate_id  INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  access_list_id  INTEGER REFERENCES access_lists(id) ON DELETE SET NULL,
  ssl_forced      INTEGER NOT NULL DEFAULT 0,
  http2           INTEGER NOT NULL DEFAULT 1,
  hsts            INTEGER NOT NULL DEFAULT 0,
  hsts_subdomains INTEGER NOT NULL DEFAULT 0,
  websockets      INTEGER NOT NULL DEFAULT 0,
  block_exploits  INTEGER NOT NULL DEFAULT 0,
  caching         INTEGER NOT NULL DEFAULT 0,
  analytics       INTEGER NOT NULL DEFAULT 1, -- emit syslog access_log
  file_log        INTEGER NOT NULL DEFAULT 0,
  advanced_config TEXT NOT NULL DEFAULT '',   -- raw nginx, validated by nginx -t
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE proxy_host_upstreams (           -- >1 row => generated upstream{} block
  id            INTEGER PRIMARY KEY,
  proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
  host          TEXT NOT NULL,
  port          INTEGER NOT NULL CHECK (port BETWEEN 1 AND 65535),
  weight        INTEGER NOT NULL DEFAULT 1,
  backup        INTEGER NOT NULL DEFAULT 0,
  max_fails     INTEGER, fail_timeout_s INTEGER
);
CREATE TABLE proxy_host_locations (
  id            INTEGER PRIMARY KEY,
  proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
  position      INTEGER NOT NULL,
  match         TEXT NOT NULL,                -- e.g. '/api', '~ ^/img/'
  forward_scheme TEXT, forward_host TEXT, forward_port INTEGER,
  advanced_config TEXT NOT NULL DEFAULT ''
);
CREATE TABLE proxy_host_headers (
  id            INTEGER PRIMARY KEY,
  proxy_host_id INTEGER NOT NULL REFERENCES proxy_hosts(id) ON DELETE CASCADE,
  location_id   INTEGER REFERENCES proxy_host_locations(id) ON DELETE CASCADE,
  direction     TEXT NOT NULL CHECK (direction IN ('request','response')), -- proxy_set_header | add_header
  name          TEXT NOT NULL,
  value         TEXT NOT NULL
);
CREATE TABLE redirection_hosts (
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
  forward_scheme TEXT NOT NULL, forward_domain TEXT NOT NULL,
  http_code INTEGER NOT NULL DEFAULT 301, preserve_path INTEGER NOT NULL DEFAULT 1,
  certificate_id INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  ssl_forced INTEGER NOT NULL DEFAULT 0, advanced_config TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
CREATE TABLE dead_hosts (
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
  certificate_id INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL
);
-- one table owns every server_name so uniqueness is enforced across host types
CREATE TABLE host_domains (
  domain      TEXT PRIMARY KEY COLLATE NOCASE,
  host_type   TEXT NOT NULL CHECK (host_type IN ('proxy','redirect','dead')),
  host_id     INTEGER NOT NULL
);
CREATE INDEX host_domains_owner ON host_domains(host_type, host_id);

CREATE TABLE streams (                        -- L4 TCP/UDP, later phase
  id INTEGER PRIMARY KEY, enabled INTEGER NOT NULL DEFAULT 1,
  listen_port INTEGER NOT NULL, tcp INTEGER NOT NULL DEFAULT 1, udp INTEGER NOT NULL DEFAULT 0,
  forward_host TEXT NOT NULL, forward_port INTEGER NOT NULL,
  certificate_id INTEGER REFERENCES certificates(id) ON DELETE SET NULL,
  UNIQUE(listen_port, tcp, udp)
);

-- apply history and audit
CREATE TABLE config_revisions (
  id           INTEGER PRIMARY KEY,           -- == generation number
  content_hash TEXT NOT NULL,
  status       TEXT NOT NULL,                 -- applied|failed_test|failed_reload|rolled_back
  error        TEXT,
  created_by   INTEGER REFERENCES users(id),
  created_at   INTEGER NOT NULL
);
CREATE TABLE audit_log (
  id INTEGER PRIMARY KEY, user_id INTEGER, action TEXT NOT NULL,
  object_type TEXT NOT NULL, object_id INTEGER, diff TEXT, created_at INTEGER NOT NULL
);
CREATE INDEX audit_log_time ON audit_log(created_at);
```

Proxy host ids are stable and appear in nginx as `$ngmym_host_id`, which is the join key to analytics.

### 6.3 Validation rules worth stating up front

- Domains: IDNA-normalized, lowercase, wildcard only as leftmost label, unique via `host_domains`.
- Header names: RFC 7230 token; values: no CR/LF, no unescaped `;` or `{` `}` outside quotes (rendered quoted).
- `advanced_config` is the escape hatch; it is always gated by `nginx -t` and displayed with a warning badge.

### 6.4 Backups

Before every apply that changes config, take an online snapshot with `VACUUM INTO '/var/lib/ngmym/backups/config-<ts>.db'` (cheap at this size), keep the last 20. Exposed in UI for full restore.

---

## 7. ACME lifecycle

**Scope decision (implemented): CAs and DNS providers are plugins.** What ships is Let's Encrypt (production and staging) and AWS Route 53; everything else is added by the user without changing ngmym. `deploy/plugins/README.md` is the user-facing description.

- **Certificate authorities are data** (table `acme_cas`, migration 0004). A user adds any ACME CA with a name, directory URL, optional external account binding (key stored encrypted) and optional PEM trust anchor for a private CA. Certificates name their CA (`"ca": "..."`, default `letsencrypt`). Built-in CAs and CAs with certificates cannot be deleted. API: `GET/POST /api/v1/acme-cas`, `DELETE /api/v1/acme-cas/{id}`.
- **DNS providers are a registry of plugin types**, each with a list of configuration fields (name, label, secret, required) that the UI renders as a form. Credentials are named instances of a type; their values are stored encrypted as one JSON object and validated against the fields. API: `GET /api/v1/dns-providers` (types, fields, and plugins that failed to load), `POST /api/v1/dns-providers/reload`, `GET/POST/DELETE /api/v1/dns-credentials`.
  - Compiled in: `route53` and `webhook` (an HTTP service the user runs), registered with `RegisterDNSPlugin`; wrapping another lego provider is about twenty lines.
  - Executable plugins: a program plus a JSON manifest in `<plugins_dir>/dns/` (default `/etc/ngmym/plugins/dns`, created root-owned by `ngmym install`). Called as `<command> present|cleanup <fqdn> <value>` with the credential's values in `NGMYM_<FIELD>` environment variables and nothing else of ngmym's environment. Because that directory decides what runs as the ngmym user, ngmym refuses a directory or command writable by group or others, symlinks, commands outside the directory, type names that collide with built-ins, and manifests with unknown keys.
- A Route 53 credential may be stored without keys, in which case the AWS default credential chain of the host is used (instance role, environment).
- Differences from the points below: renewal time is two thirds of the certificate lifetime (day 60 of 90) because ARI is not read yet. Uploading an existing certificate is supported (see phase 5).
- Tests run against Pebble, added the way a user adds a private CA (trust anchor, and external account binding in one test), with DNS-01 solved by a real executable plugin. The calls to AWS are lego's and are not exercised by this repository's tests.

- Account per (email, directory) stored encrypted. Staging toggle per certificate for testing.
- Issuance runs in a worker goroutine; the API returns `202` with the certificate id, the UI polls status.
- HTTP-01: in-process challenge provider served on `/run/ngmym/acme.sock`. DNS-01: lego provider built from stored credentials (decrypted only in memory, set as provider config struct, not process env).
- Files written as `certs/<id>/fullchain.pem.tmp` then renamed (atomic), then the Applier gets a "reload only" request.
- Renewal scheduler: every 6 h (with jitter) select `status='valid' AND renew_after < now`. `renew_after` comes from ARI when the CA provides it, else `not_after - 30d`. Exponential backoff on failure, surfaced in UI, and a warning banner when a cert is within 7 days of expiry.
- Custom (uploaded) certificates: parse and validate chain/key match server side, store on disk the same way.

---

## 8. DuckDB (analytics) schema, partitioning and retention

### 8.1 Partitioning: one table per UTC day

DuckDB has no native table partitioning for its own storage, and large `DELETE`s only tombstone rows (space returns slowly via row-group cleanup and checkpoints). Daily tables make retention an O(1) `DROP TABLE` and give partition pruning for free.

```sql
CREATE TABLE IF NOT EXISTS access_20261130 (
  ts               TIMESTAMP NOT NULL,   -- UTC, from $msec (ms precision)
  host_id          UINTEGER  NOT NULL,   -- 0 = unmanaged/default server
  host             VARCHAR,              -- $host as received
  client_ip        VARCHAR,
  method           VARCHAR,
  path             VARCHAR,              -- $request_uri before '?', truncated to 2 KiB
  query            VARCHAR,              -- after '?', truncated to 1 KiB
  protocol         VARCHAR,              -- HTTP/1.1, HTTP/2.0, HTTP/3.0
  scheme           VARCHAR,
  status           USMALLINT NOT NULL,
  bytes_sent       UBIGINT,
  body_bytes_sent  UBIGINT,
  request_length   UBIGINT,
  request_time_us  UINTEGER,             -- $request_time * 1e6
  upstream_time_us UINTEGER,             -- sum of list; NULL if '-'
  upstream_status  USMALLINT,            -- last value of list; NULL if '-'
  upstream_addr    VARCHAR,
  cache_status     VARCHAR,
  tls_protocol     VARCHAR,
  referer          VARCHAR,              -- truncated to 1 KiB
  user_agent       VARCHAR,              -- truncated to 512 B
  request_id       VARCHAR
);
```

- **No ART indexes.** They slow the Appender and do not help scans. DuckDB keeps min/max zonemaps per row group (~122k rows) automatically; since rows arrive nearly time-ordered, `ts` range filters skip row groups efficiently. `host_id` filters benefit somewhat as well.
- Low-cardinality strings (`method`, `protocol`, `cache_status`, `host`, `user_agent`) compress well via DuckDB's automatic dictionary/FSST compression. Rough expectation is 60-150 bytes/row on disk; `test/loadgen` will measure real numbers. Example sizing: 10M req/day × 3 days ≈ 30M rows ≈ 2-4 GB.
- Schema changes add columns in a migration that applies to new partitions; old partitions are read with `UNION ALL BY NAME`, so missing columns appear as NULL. No rewrite needed.

**Partition catalog:** the Writer owns the set of partitions, published to readers as an immutable snapshot through `atomic.Pointer[[]Partition]`. At startup it lists `access_%` tables. It creates tomorrow's table one hour before UTC midnight, and at midnight it switches the Appender (flush, close, open on the new table). Rows whose timestamp belongs to a different day than the current appender (clock edge cases, late datagrams) go to a small per-partition side buffer and are appended with a short-lived appender on the next flush, or dropped if their partition has expired.

**Query side:** the query builder selects only the partitions overlapping `[from, to]`:

```sql
SELECT ... FROM (
  SELECT * FROM access_20261129
  UNION ALL BY NAME
  SELECT * FROM access_20261130
) WHERE ts >= ? AND ts < ? AND (? = 0 OR host_id = ?)
```

If a partition is dropped between selection and execution (catalog error), retry once with a fresh snapshot.

### 8.2 Retention

Setting: `analytics.retention_hours` (default 72) in SQLite, editable in the UI, read fresh each cycle.

Retention scheduler, every 10 minutes:

1. `cutoff = now - retention`.
2. For each partition whose entire day ends before `cutoff`: send `DropPartition(day)` to the Writer.
3. For the one partition that straddles `cutoff` (always a cold partition, never the one being appended to when retention ≥ 24 h): send `TrimPartition(day, upTo=cutoff)`. The Writer runs `DELETE FROM access_X WHERE ts < ?` in hour-sized chunks, one command per hour, so no single command holds it long. Trimming is optional precision: queries also clamp `from` to `cutoff`, so the UI never shows expired rows even before they are physically removed.
4. After any drop or trim: send `Checkpoint`.
5. Weekly or when `analytics.duckdb` exceeds `2 × estimated live size`: a compaction command (`EXPORT`/`ATTACH` + `COPY FROM DATABASE` into a new file, then swap) to return disk space. DuckDB reuses freed blocks but does not always shrink the file, so this is a safety valve, not a routine step. Runs during low traffic, with ingestion buffered or briefly dropped (acceptable for disposable data).

None of these touch nginx, and none conflict with appends or reads.

### 8.3 Optional rollups (phase 5, only if needed)

If dashboard queries over 3 days get slow at high traffic, add a `rollup_minute` table (host_id, minute, status_class, requests, bytes, latency histogram buckets) maintained by the Writer after each flush. Percentiles then come from fixed log-scale histogram buckets. Do not build this before measuring; DuckDB scans of tens of millions of rows typically return in well under a second.

---

## 9. Analytics API and UI

Endpoints (all accept `from`, `to` (RFC 3339 or relative like `-6h`), `host_id`, plus optional filters `status_class`, `method`, `path_prefix`):

| Endpoint | Query core |
|---|---|
| `GET /api/analytics/summary` | `count(*)`, `sum(bytes_sent)`, error rate, `approx_count_distinct(client_ip)`, p50/p95/p99 `request_time_us` |
| `GET /api/analytics/timeseries?metric=requests\|bytes\|p95\|errors` | `time_bucket(INTERVAL <auto>, ts)`; bucket chosen to give ~300 points |
| `GET /api/analytics/status` | `GROUP BY status` and by class (2xx..5xx) over time |
| `GET /api/analytics/latency` | `approx_quantile(request_time_us, [0.5,0.9,0.95,0.99])` overall and per bucket; upstream vs total |
| `GET /api/analytics/top?dim=path\|host\|client_ip\|user_agent\|referer\|upstream_addr&limit=20` | `GROUP BY dim ORDER BY count DESC LIMIT n` with bytes and p95 per row |
| `GET /api/analytics/requests` | raw recent rows, paginated by `(ts, request_id)` keyset, for drill-down |
| `GET /api/analytics/ingest` | ingest health: rows/s, drops by stage, parse errors, last flush latency |

Rules:
- `dim` and `metric` are whitelisted enums mapped to SQL fragments; all values are bound parameters. No user-supplied SQL.
- `to - from` is clamped to the retention window.
- Small in-memory result cache (5 s TTL keyed by normalized params) so several panels and auto-refresh do not repeat identical scans.
- The UI dashboard: host selector, time range picker (15m, 1h, 6h, 24h, 72h, custom), auto-refresh, KPI tiles, requests/errors chart, latency percentile chart, status breakdown, top-N tables with click-to-filter.

**Security review (done once, independently; findings fixed).** Raw nginx configuration (`advanced_config` on hosts, locations and redirections) and error pages are administrator-only, because nginx's root process loads the first and the second is HTML served under every proxied site's address. `advanced_config` is checked with the nginx-accurate tokenizer (`conftok`) so a `#` or quote inside a word cannot hide a closing brace. Header names are limited to letters, digits, `-` and `_`, since they are rendered unquoted. ngmym's own locations cannot be redefined. Error pages are served with `Content-Security-Policy: sandbox; default-src 'none'; style-src 'unsafe-inline'; img-src data:`. The interface sends `frame-ancestors 'none'` and a script policy of `'self'`. The per-account login limit is keyed by account and address, so guesses from elsewhere cannot lock an account's owner out. nginx's raw error text in the revision list is shown to administrators only. Standing fact: the `ngmym` system account is root-equivalent by design, since it writes configuration that nginx's root process loads.

**Roles and domain scopes (added requirement; implemented).** `users.roles` holds any of `config_read`, `config_write` (includes reading) and `analytics`; `users.scope` is `*` or a list of domains, where `*.example.com` covers every name below example.com. Administrators (`is_admin`) bypass both. Rules, enforced in `internal/api/authz.go` and the route guards: an object with domains (proxy, redirection and 404 hosts, certificates) is in scope only if all its domains are, for reading and for writing, so a scoped user can never change how a domain outside their list behaves; out-of-scope objects answer 404, out-of-scope requests 403. Objects without domains (streams, access lists, rollbacks) can be read by anyone with the read role and changed only with scope `*`. Analytics for a scoped user is restricted in SQL to the proxy hosts in scope (`Filter.HostIDs`), for REST and GraphQL alike, and cached answers are keyed by scope; `/metrics` needs scope `*`. Account actions (own password and tokens) need only a sign-in. Existing non-admin users were migrated to all three roles with scope `*`, which is what they could do before. Role changes apply to open sessions at once.

**Static hosts (added requirement; implemented).** A proxy host has a `mode`: `proxy`, or `static`, which serves text files stored with the host (`proxy_host_files`, at most 50 files of 256 KB) instead of forwarding: a parked or "squatter" domain, or a small site. Files are rendered into the generation under `static/<id>/` and handed to the nginx worker group; `static_fallback` (default on) shows `index.html` for unknown paths. Paths are validated to plain relative names, so nothing outside the host's directory is reachable. It stays a proxy host in every other respect (certificate, access list, error pages, per-host analytics), and a user with the write role may edit the files of a host in their scope, since the content is served only under that host's own domains.

**Install wizard and HTTPS-only admin interface (added requirement; implemented).** `ngmym install` asks for the server name (FQDN, or an IP address), the HTTPS port (default 443) and the administrator's email and password, then shows the plan. Flags (`--fqdn`, `--port`, `--admin-email`, `NGMYM_ADMIN_PASSWORD`) answer the same questions for `--yes`. The interface is published through nginx, because nginx owns port 443: a server block on the chosen port proxying to ngmym's loopback listener, with a self-signed certificate for the name that also lists the machine's addresses (`internal/selfsigned`, 820 days, renewed by ngmym 30 days before expiry or when an address changes). It is the default server of its port so that any address reaches it, unless another server already claims that default, in which case it lists the machine's addresses as names. Plain HTTP for the name only answers certificate challenges and redirects. The setting lives in SQLite (`admin.site`) and is editable under Settings, where an ACME or uploaded certificate can replace the self-signed one; if an assigned certificate's files disappear the self-signed one is served again. Consequence, accepted: stopping nginx takes the admin interface offline (the UI warns; ngmym stays on loopback). The setup token remains only for `--yes` without an email.

**Backups, restore and activity (implemented).** Section 6.4 planned restore in the UI; it is a command instead, because swapping the database under a running server is not worth the risk: `ngmym backup list` and `ngmym backup restore <name|latest>`, which requires ngmym to be stopped (it takes the data directory lock). A backup is opened and migrated on a copy before anything is replaced, one without user accounts is refused, and the replaced database is kept as `before-restore-*.db` so a restore can be undone. `GET /api/v1/audit` and the Activity section under Settings show the audit log to administrators. The admin interface was verified end to end behind an ngmym proxy host over HTTPS: secure session cookie, live status stream through nginx, and login limiting by the real client address.

**Scopes, OAuth and single sign-on (added requirement; implemented).** Every route needs a scope, derived in one place (`requiredScope` in `internal/api/scopes.go`) from the route's guard level and its path's area: `hosts`, `certs`, `nginx`, `bots` (each `:read`/`:write`), `analytics:read`, and `admin` for administrator-only routes and paths outside an area (fail closed). A session holds the scopes of its user's roles (`roleScopes`); a bearer credential holds the scopes it carries intersected with its user's roles at request time (`effectiveScopes`), and `IsAdmin` on its identity is set only with the `admin` scope, so every existing administrator check honours tokens. Domain limits stack: a token's or client's `domains` narrow the user's `scope` (`identity.covers`). Personal tokens store scopes (space separated; the old `read`/`write` expand to everything the account can see / do) and domains (migration 0009); only sessions create tokens, and only with scopes the user holds. ngmym is an OAuth 2.0 authorization server and OpenID Connect provider (`internal/oauth`, `internal/api/v1_oauth.go`): clients are rows in `oauth_clients` (public with PKCE, or confidential with a hashed secret; grants `authorization_code` and/or `client_credentials`; allowed scopes; domain limit). The authorization endpoint validates the client and exact redirect URI before it would ever redirect, requires PKCE S256, and hands the request sealed (AES-GCM with the cluster's master key, 10 minutes) to the web interface's consent screen at `#/authorize`; consents are remembered per user and client (`oauth_consents`) and skipped while they cover the request. Codes are sealed too (1 minute, single use per node, bound to client, redirect URI, PKCE challenge and nonce), so any node can redeem them. Access tokens are ES256 JWTs (`typ` `at+jwt`, audience `ngmym-api`, 15 minutes) signed with one key kept sealed in the shared settings, so every node verifies them without a lookup; the issuer is not compared because each node has its own address. A token whose client is disabled or deleted, or whose user is disabled, is refused immediately. Refresh tokens (scope `offline_access`) are stored by hash in `oauth_refresh_tokens`, rotate on every use, and a reused one deletes its whole family. Also: `id_token`, userinfo, RFC 7009 revocation (refresh tokens), JWKS, RFC 8414 / OIDC discovery, CORS without credentials on the OAuth endpoints only. Signing in through external providers (OIDC client, `internal/oauth/idp.go` with go-oidc and x/oauth2): providers are a shared setting with sealed client secrets; the flow uses state, nonce and PKCE carried in a sealed SameSite=Lax cookie; the first sign-in creates a user without roles and without a password (`user_identities` links provider and subject); an existing email is never linked automatically (the user signs in and links from Settings; the link is bound to the flow cookie because the provider's redirect carries no SameSite=Strict session cookie). A user without a password cannot unlink their last provider account.

**Admin interface protection (added requirement; implemented).** The admin server block gets fixed hardening from `internal/nginx/admin_protect.go`, which also describes it (`AdminProtection`) for the read-only entry on the Proxy hosts page, so the description and the configuration come from the same values: bot categories empty, scanner, ai, seo, search, social and other are refused (tool stays allowed for API clients, Prometheus and cluster nodes), probe paths get 444, banned addresses 403 (the bot lookups in http.conf are rendered whenever the admin site is), a per-address rate limit for everything (30 r/s, burst 200) and a strict one for `/api/v1/auth/login`, `/api/v1/setup`, `/oauth/token` and `/auth/oidc/` (10 r/m, burst 10), only GET, HEAD, POST, PUT, DELETE and OPTIONS, `server_tokens off`, header and body timeouts, `X-Robots-Tag: noindex, nofollow` and a robots.txt that disallows everything. ngmym itself still sends CSP, X-Frame-Options, nosniff and Referrer-Policy.

**MCP service (added requirement; implemented).** `internal/mcpsvc`, run as `ngmym mcp serve` by a `Supervisor` inside ngmym while the per-node setting `mcp.site` is published (enabled, name, port, certificate; optional access list, a missing one fails closed); restarts with backoff, relays its log, dies with ngmym (`Pdeathsig`). It listens on `<run_dir>/mcp.sock`; nginx serves `hosts/001-mcp.conf` at the MCP name and passes `/mcp`, `/.well-known/oauth-protected-resource` and `/dl/` to it, the OAuth and sign-in paths (`/oauth/*`, authorization server metadata, `/api/v1/auth/{login,me,logout,providers/public}`, `/api/v1/oauth/authorize`, `/auth/oidc/`, the SPA) to ngmym, and answers 404 for everything else; scanners and empty User-Agents are refused (AI user agents are not: MCP clients are agents), sign-in and token paths are limited like the admin interface's. OAuth at the MCP address: `issuer` is the MCP origin for requests with that Host; RFC 9728 protected resource metadata and `WWW-Authenticate: Bearer resource_metadata=...` come from the service (go-sdk `auth.RequireBearerToken`); RFC 7591 registration (`/oauth/register`) is open only while the service is published, creates `dynamic` clients (public with `none`, or confidential with a secret for `client_secret_post`/`client_secret_basic`, as claude.ai registers; unknown scopes they ask for are dropped) limited to `analytics:read hosts:read hosts:write offline_access`, and is rate limited per address; RFC 8707 `resource` binds codes, access tokens (`aud` = MCP URL) and refresh tokens (column `resource`) to the MCP address, dynamic clients always get it, and a request without scopes gets the client's. Using the MCP service is a permission of its own: role `mcp` (granted per user; administrators have it) maps to scope `mcp`, which registered MCP clients may ask for and the service requires (`RequireBearerToken` with `Scopes: ["mcp"]`, so 403 `insufficient_scope` without it); the consent screen refuses approval for an MCP resource to users without the role, and in ngmym an MCP-audience token without the effective `mcp` scope reaches only `/api/v1/auth/me`, so removing the role ends an assistant's access at once (migration 0011 adds `mcp` to clients registered earlier). In ngmym an MCP-audience token is marked `identity.mcp`: it reaches only proxy hosts (no DELETE, no cache purge), certificate and access list listings, nginx options (read), analytics and `/auth/me`, so "never delete" holds even if the token is used outside MCP; turning the service off invalidates its tokens. The service checks tokens by asking `/api/v1/auth/me` (cached a minute, `mcp` must be true) and calls the API as the user over the admin socket. Tools (stateless streamable HTTP, JSON responses): `config` (list as one line per host, get with empty fields pruned, create, update as JSON merge patch, enable, disable, schema on demand) and `analytics` (guide on demand with the enums read from the live schema, query inline up to 3 KB, otherwise and for export a capability link to an in-memory download: CSV flattened from the largest list, or JSON; 10 minutes, 20 MB each, 200 MB total). The tool listing is about 1.7 KB.

**Service log (added requirement; implemented).** `internal/logbuf` is a `slog.Handler` wrapped around the journal handler in `ngmym serve`: every record still goes to stderr, and a copy goes into a ring of 5,000 lines in memory (time, level, source, message, flattened attributes with group prefixes; an attribute named `source` sets the source; values of keys containing token, secret, password, key, cookie or authorization are replaced by `[hidden]`; long values cut). `GET /api/v1/system/log` (administrators) filters by minimum level, source, text and `after` (a sequence number, for following) and returns the newest `limit` lines oldest first, as JSON or `format=text`. It is separate from the nginx log files (`/api/v1/nginx/logs`). The MCP supervisor parses the child's slog text lines and logs them with `source=mcp` and the child's level. Refused MCP registrations and OAuth authorizations are logged with the reason.

**Security review (2026-12-28; implemented).** A review of the app, the MCP service, the site and the release pipeline led to these changes. *Accounts:* bearer credentials reach only read-only account routes (`bearerAccountRoute`: `/auth/me`, settings, cluster, scope list); tokens, linked identities, consents, the password and consent answers need a browser session; an OAuth client acting for itself reaches only `/auth/me` (its stand-in user 0 means "everyone" to `ListIdentities`). A domain limit drops the admin scope (`newIdentity`). Authorization checks every requested scope except `openid` against the client's (so `offline_access` must be allowed); tokens for the MCP resource keep only `MCPScopes` (now with `certs:read`, migration 0012 adds it to dynamic clients). *OAuth across a cluster:* `oauth_refresh_tokens` left the shared tables; a refresh checks what revokes it from shared data instead (consent present, `users.tokens_revoked_at` before the family's `issued_at`, the mcp role for MCP tokens; migration 0012), and `UseRefreshToken` matches the client before marking a token used. Authorization codes carry the issuing process (`instance`), so the in-memory spent list is enough. Every non-GET request and every OIDC callback pokes the cluster, so a local change is versioned before another node's can win; cluster responses are sealed with the hash of their request. Federated analytics send the caller (kind, scopes, domain limit, mcp) instead of a user id, and the remote node rebuilds it with no more than that (`fedCaller`); before, `AnalyticsAs` refused everyone. *Passwords:* `SetPassword` sets `tokens_revoked_at` and deletes local refresh tokens; an administrator resetting another user's password also deletes their API tokens. Login limits count IPv6 per /64 and add 100 failures per account per 15 minutes from all addresses. Sign-in error messages are sealed by the server and read back through `GET /api/v1/auth/signin-error`; provider `error_description` is not shown. *Dynamic clients:* a bad authorization request gets an error page, not a redirect; the consent screen marks them unverified and shows the full redirect URI; unused ones are pruned after a day, at most 1000 exist. *Targets:* non-administrators cannot use loopback, link-local, unspecified or 0/8 backends (upstreams, locations, streams; names are resolved, `checkTargets`); `api.DirectOnly` on the TCP listener refuses loopback peers with a non-loopback Host (a proxy host forwarded there); `Host` is not allowed as a custom header. *Bans:* keyed by network (IPv4 /32, IPv6 /64) and host; the geo value is `*` (manual, everywhere) or `,3,7,`; `BanCheck` renders the per-host test, and the admin and MCP sites only honour `*`. Challenge paths match case-insensitively. *nginx key:* `nginx.LoadKey` keeps a random key in `<data_dir>/nginx.key`; nginx sends it as `X-Ngmym-Key` to the admin, bot challenge and MCP sockets (`RequireKey`) and as the first field of each log line (`ingest.Options.Key`, counted as `forged` when missing); the MCP child gets it in its environment (`NGMYM_NGINX_KEY`), not its arguments. The installer leaves the conf tree with ngmym's group except directories and the files workers read. *MCP:* `config` is read-only and `config_write` (destructive) needs `confirm` for upstreams, locations, domains, mode, scheme or files; analytics results are wrapped as `<untrusted-data>`; a 401/403 from `/auth/me` becomes `ErrInvalidToken` (401 for the client); the client address is read per request; two analytics queries at a time, answers capped at 24 MB; the child's environment is minimal and its log relay never blocks it; an access list without address rules is refused; `no_password_login` closes `/api/v1/auth/login` at the MCP name; GraphQL `hosts` and `ingest` count against the budget and `ingest` needs every host. *Host:* the install manifest is opened without following symlinks and only entries the installer makes are replayed (`ownEntry`); the manifest and the upgrade status are replaced through exclusive temporary files; the NPM importer reads certificates through `os.OpenRoot`. *Releases:* `SHA256SUMS.asc` is a detached signature with the apt key (publish job, environment `release`); `upgrade.Download` and `get.sh` check it with `gpgv` and the key built in; `Run` refuses an older stable release. Dependabot waits seven days (cooldown) and auto-merges patch updates only; actions are pinned to commits; the tag name is checked before it reaches a shell. Not changed: the `/.well-known/` exemption of "challenge everything" (bots fetch files there), and `edge` stays available to non-apt installs (its builds come from protected `main` and are signed like releases).

**GraphQL endpoint (added requirement; implemented).** The analytics API is also served as GraphQL at `/api/graphql` (POST with a JSON body, or GET with `query`, `variables` and `operationName` in the query string). The schema text is at `/api/graphql/schema` and in `internal/api/graphql.go`; introspection is on. It exposes the same data as the REST endpoints: `summary`, `timeseries`, `status`, `latency`, `top`, `requests` (cursor paging), `ingest`, plus `hosts` to resolve host ids. One request can fetch every panel of a dashboard, each field with its own filter; the built-in dashboard does exactly that. It is read-only (no mutations) and reuses the REST layer's rules: the same filter parsing and retention clamp, whitelisted metrics and dimensions as enums, bound parameters, the concurrency cap and the 5-second result cache. Counters, byte totals and timestamps use a `BigInt` scalar because GraphQL's `Int` is 32 bits. Limits against abuse: query length 16 KB, depth 8, and at most 24 analytics fields per request (aliases would otherwise let one request start unbounded scans). Authentication is the API's: a session (with the CSRF header on POST) or a bearer token, read-only tokens included. Errors come back in the GraphQL `errors` array with safe messages; causes go to the log.

Config API (REST/JSON, versioned under `/api/v1`): CRUD for proxy hosts, redirection hosts, dead hosts, streams, certificates (+ `POST /renew`), access lists, users, API tokens, settings; `POST /api/v1/nginx/apply`, `GET /api/v1/nginx/revisions`, `POST /api/v1/nginx/revisions/{id}/rollback`, `GET /api/v1/nginx/status` (probe + stub_status). OpenAPI spec kept in `api/openapi.yaml` and used to generate the TS client for the frontend.

**nginx service management (added requirement; backend implemented, UI in phase 4).** The UI gets a service page: start, stop, restart and graceful reload buttons, a live status panel, and log download.
- `POST /api/v1/nginx/{start|stop|restart|reload}` (administrators). Each returns the status afterwards. Where nginx is a systemd service these run `systemctl start|stop|restart nginx` (through the sudo rule when ngmym has its own user); otherwise the nginx binary; in a container where ngmym supervises nginx they act on the child process, and a requested stop does not take ngmym down.
- `GET /api/v1/nginx/status` and `GET /api/v1/nginx/status/stream` (server-sent events, default every 2 s, `interval_ms` to change): running, generation served, generation live on disk, in sync, connection counters from stub_status.
- `GET /api/v1/nginx/logs` lists the files in the nginx log directory; `GET /api/v1/nginx/logs/{name}` downloads one (`?tail=<bytes>` for the end only, `?inline=1` to view). Administrators only, since logs hold client addresses and URLs. A name must match the listing, so nothing outside the directory can be read. `ngmym install` adds the service user to the group that owns the logs (for example `adm`).

Auth: session cookie (`HttpOnly`, `Secure` when served over TLS, `SameSite=Strict`), plus a required `X-Requested-With`-style header on mutating requests as CSRF defense; bearer API tokens for automation. Login rate limiting per IP and per account. First-run bootstrap: `ngmym user add --admin`, or a one-time setup token printed to the log on first start.

---

## 10. Process lifecycle

Startup (each step fails fast with a clear message):

1. Load process config (flags > env > `/etc/ngmym/ngmym.yaml`). Acquire `flock` on `/var/lib/ngmym/.lock`.
2. Open SQLite, run migrations, seed defaults.
3. Open DuckDB, load partition catalog, ensure today's and tomorrow's partitions.
4. Start Writer, then parse workers, then socket listener (consumer before producer).
5. Start ACME challenge server and renewal scheduler.
6. Start retention scheduler.
7. Applier reconcile (render, compare hash, apply if needed).
8. Start HTTP server (default `127.0.0.1:8181`; can be proxied through nginx as a managed host).

Shutdown on SIGTERM (reverse order, bounded by a 20 s deadline): stop HTTP (graceful), stop schedulers, close socket listener and unlink, drain parse workers, Writer drains rows, final flush, checkpoint, close DuckDB, close SQLite, release lock.

`ngmym doctor` checks: nginx binary and version, include line present, `nginx -t` passes, `/run/ngmym` permissions vs nginx worker user, `rmem_max` and `max_dgram_qlen` sysctls, port 80 default_server ownership, disk space for DuckDB, clock sync.

---

## 11. Testing strategy

- **Unit:** template golden files per host type and feature flag; parser fuzzing (`go test -fuzz`) with malformed/truncated JSON and odd upstream lists; validation tables.
- **Integration (`test/integration`, docker):** real nginx (mainline + stable) with the include line; apply → reload → probe; deliberately broken `advanced_config` proves test-failure rollback; port conflict proves reload-failure rollback; traffic generation proves end-to-end log flow into DuckDB; ngmym restart proves nginx reconnects to the new socket.
- **Concurrency:** run ingest at full load while hammering analytics endpoints and forcing retention drops/trims; assert no errors, no Writer stalls beyond the flush interval, and drop counters at zero below the target rate. Run with `-race`.
- **ACME:** Pebble (Let's Encrypt's test CA) in docker for issuance and renewal flows.
- **Load:** `test/loadgen` sends realistic JSON datagrams at configurable rates to measure parse throughput, drop thresholds, and bytes/row on disk.

---

## 12. Implementation phases

| Phase | Scope | Exit criteria |
|---|---|---|
| 0. Skeleton | Repo layout, Makefile, CGO build in CI for amd64/arm64, embedded placeholder UI, errgroup app wiring, config loading, slog | Single binary builds and serves `/healthz` |
| 1. Ingest + analytics core | Socket listener, parser, Writer, daily partitions, retention, `/api/analytics/*`, loadgen | 50k lines/s sustained without drops on reference VM; retention verified |
| 2. Control plane | SQLite schema + migrations, auth, proxy host CRUD, renderer, Applier with test/swap/reload/probe/rollback, `doctor`, `install`/`uninstall` | Integration suite green against real nginx, including both rollback paths; install matrix passes install, re-install no-op, uninstall to clean snapshot |
| 3. TLS | lego integration, HTTP-01 + DNS-01, custom cert upload, renewal scheduler | Pebble-based issuance/renewal tests green |
| 4. UI | Svelte app: hosts, certs, access lists, users, settings, revisions, analytics dashboard | Feature parity checklist vs NPM core screens |

**Phase 4 status (built).** Svelte 5 + TypeScript + Vite in `web/`, embedded from `web/dist`; `make build` builds the frontend and then the binary, `make go` builds a binary with a placeholder page when Node is not available. Screens: sign-in and first-run setup, analytics dashboard (range, host and status filters, KPI tiles, request and latency charts, status breakdown, top-N with click-to-filter, auto-refresh, drop warnings), request log with keyset paging, proxy hosts (list and editor, with nginx's rejection shown inline), certificates (request, renew, errors), CAs and DNS (forms generated from plugin field lists), nginx (live status over server-sent events, start/stop/restart/reload, log viewing and download, configuration history with rollback), settings (retention, password, API tokens, users). Charts fill idle time buckets with zero so the line never bridges gaps, and use a validated colorblind-safe palette. `test/ui/walkthrough.cjs` drives every screen in headless Chromium against a live nginx. Access lists, redirection hosts, 404 hosts, streams and error pages were added with phase 5 (below).

**Phase 5 status (partly built).** Done, backend and screens: access lists (address rules and logins, `satisfy any|all`, `$6$` crypt hashes in a per-list htpasswd file; a list in use cannot be deleted, since removing it would silently open the host), redirection hosts, 404 hosts, TCP/UDP streams, and custom error pages. Also done: the NPM importer, Prometheus metrics and certificate upload (below). Not done: rollups (deliberately, see 8.3: only if measurements call for them) and TLS termination for streams.

- **NPM importer:** `ngmym import npm --db database.sqlite [--letsencrypt-dir DIR] [--custom-ssl-dir DIR] [--dry-run]`. Reads NPM's SQLite database read-only (column names checked against NPM's own migrations, including the renamed ones) and imports access lists, certificates, proxy hosts, redirection hosts, 404 hosts and streams. Every item passes the same validation as the API; anything left out is listed with the reason, and the rest still imports. Decisions: NPM's clear-text access-list passwords are stored hashed; certificate files are carried over as uploaded certificates and each Let's Encrypt one is listed with its expiry date, because NPM's ACME account is not imported and ngmym will not renew them; a host whose access list could not be imported is skipped, never imported open; a host whose certificate is missing is imported HTTP-only. `--dry-run` imports into a throwaway copy of ngmym's database so every check runs for real. It writes the database only; nginx changes when the configuration is applied. NPM on MySQL/MariaDB is not supported.
- **Certificate upload:** `POST /api/v1/certificates/custom` and an "Upload certificate" dialog. The chain and key must form a pair; the certificate is served but never renewed by ngmym, and the UI says so.
- **Metrics:** `GET /metrics` in Prometheus text format, behind the same authentication as the API (use a read-only token): ingest counters and queue lengths, writer counters and flush time, nginx up/generation/connections, applies by outcome, hosts by kind, certificates by status and each certificate's expiry timestamp.

- **Custom error pages** (added requirement). One HTML document per status code (any 400 to 599), stored in `error_pages`, rendered to `errors/<code>.html` in the generation with an `errors.conf` snippet (`error_page` lines plus an `internal` location) that every managed server includes. They cover errors nginx produces itself (401 and 403 from access lists, 404 from 404 hosts, 502/504 when a backend is down). A proxy host can opt out (`error_pages`), and can opt in to replacing the backend's own error responses as well (`intercept_errors`, which sets `proxy_intercept_errors on`). The error location turns off auth and address rules so the refused visitor can still be shown the page.
- **Worker-readable files.** nginx workers, not only the master, read htpasswd files and error pages. The Applier hands those files and their directories to the worker group (`socket_group`); everything else in a generation stays readable by owner and master only.
- **Streams** need the nginx stream module and a top-level `stream {}` block, which `conf.d` does not reach. `ngmym install` detects the module (built in, or `load_module` for the dynamic one) and edits `nginx.conf` inside markers: an include inside the existing stream block, or a new block at the end. Without the module, streams stay off, the API refuses them with an explanation, and the UI says how to enable them. A stream may not take a port nginx or ngmym already uses.
- Redirection and 404 hosts are logged under host 0 in analytics.
- `test/ui/walkthrough-routing.cjs` drives these screens in a browser and confirms each change with a real request through nginx.
- **Typed nginx options** (added requirement; groups: request handling, performance, security). `store.NginxOptions` exists twice: server-wide in the setting `nginx.options`, and per proxy host in the column `proxy_hosts.options` (migration 0007). Every field is a pointer; nil means "not set here", and the renderer uses `host.Options.Merge(defaults)`. Server-wide only: `tls_profile` (intermediate, modern) and `hide_version`. Per host only: `lb_method` (round_robin, least_conn, ip_hash; ip_hash is refused with a backup upstream, as nginx does) and `upstream_keepalive`. Rules that shaped the rendering:
  - Nothing is written at http level except the host's own `limit_req_zone` (named `ngmym_rl_<host id>`, in the host's file), so the user's other sites are never affected. Everything else sits in ngmym's server blocks; response headers and proxy directives sit in the locations, because nginx drops inherited `add_header` lines in a location that adds its own.
  - A single backend gets an `upstream {}` block only when a balancing option needs one. The `Connection` header map now sends an empty value (not `close`) for requests without an upgrade, so backend keepalive also works on hosts with WebSocket support.
  - Cache purge: `proxy_cache_key` ends in the host's `cache_epoch`; `POST /api/v1/proxy-hosts/{id}/purge-cache` raises it. Old entries become unreachable and expire through `inactive`; no cache files are touched and no extra nginx module is needed. Clients cannot set the epoch.
  - `ssl_protocols` only takes effect from the default server of a port, so "modern" works fully only when ngmym owns that default server (documented in the README).
  - OCSP stapling was left out on purpose: Let's Encrypt ended its OCSP service in 2025.
  - API: `GET`/`PUT /api/v1/nginx/options` (write role with unlimited scope), `options` on proxy hosts (normal scope rules). UI: `components/OptionsForm.svelte`, used by the "nginx options" page and the host editor. Tests: `internal/nginx/options_test.go` (real nginx: 413, 504, gzip, 429, headers, Server header, cache HIT/BYPASS/purge, keepalive, TLS 1.2 refused under modern), `TestNginxOptionsAPI`, `test/ui/walkthrough-options.cjs`.
  - Not built from the original list (group D): per-location options, HTTP/3, custom log formats, maintenance mode.
- **Docker dropped (user decision, 2026-12-01).** There is no container image: the Dockerfile, compose example and container config were removed. Targets are bare metal, VMs and LXC, installed with `ngmym install`. Everything in this document about Docker targets, `docker exec` reloads and `--target docker` is void. `nginx.supervise` stays as a mode for hosts without a service manager (and for the test instances).
- **Second review round (2026-12-01).** Three independent reviews (security, backend, UI/deploy/docs). Changes that followed:
  - nginx reaches the admin interface through the unix socket `<run_dir>/admin.sock` (0660, worker group), not a loopback TCP port another local account could bind while ngmym is down. `X-Real-IP` is only believed on that socket (`api.ThroughNginx`). The TCP `listen` address stays for direct use on the server (metrics, health).
  - Logins: attempts are counted before the password is hashed, and at most four argon2 hashes run at once.
  - A proxy host change that nginx rejects (`failed_test`, or a generation that cannot be written) is undone and answered with 422, provided the database and nginx agreed before the change (`Applier.Pending`). This replaces "saved but not applied" for that case; when an earlier change is already pending, a save is still kept, since it may be the repair. Other object types keep the old behaviour.
  - Validation: no named captures in locations (they could overwrite `$ngmym_host_id`), no `^~ /`, no static path that is both file and directory, no host with only backup upstreams, no IP address as a host domain.
  - A typed option is left out for a host whose custom configuration sets the same directive (`hostData.raw`); `add_header` is exempt because it may repeat.
  - `cache_skip_logged_in` is on unless turned off.
  - Ids of proxy hosts, certificates and users are never reused (migration 0008: `id_floor` and delete triggers; `nextID`).
  - Users: deleting one with revisions works (`created_by` is cleared), accounts can be disabled (ends sessions and tokens), an administrator can set another user's password.
  - A certificate can only be put on a host by an account whose scope covers the certificate's domains; the admin interface's certificate cannot be deleted.
  - nginx's error text in apply results is hidden from non-administrators.
  - ACME: a renewal reloads nginx even when the database holds a change nginx rejects; a reload coalesced with an unchanged apply still happens; an order in flight no longer blocks shutdown.
  - Applier: the marker file `<conf_dir>/pending-apply` lets a start after a kill restore the last confirmed generation. Starting or restarting nginx from the UI is followed by an apply.
  - A DuckDB setting error is reported as such and no longer moves the database aside. Restore drops sessions. The installer prints a generated password also when it fails after creating the account.
  - UI: write actions are hidden from roles that cannot use them; the options page cannot save before it has loaded; dialogs do not close on a drag that ends outside; the analytics host filter uses GraphQL (works for analytics-only users); request log ordering, keyboard access and dates.
  - The items left open by this round are handled in the next entry.
- **Open items from the review, worked through (2026-12-01).**
  - *Rollback holds.* A successful rollback writes `<conf_dir>/held-generation`. While it names the live generation, applies do not render: they answer `held` (reload requests still reload). `Applier.ApplyNow`, used by `POST /api/v1/nginx/apply` for accounts without a domain limit, removes the hold. The status API reports `held_generation`.
  - *Host isolation.* Every host has its own file and nginx names the file it fails on. When `nginx -t` fails and the message names `hosts/(proxy|redirect|dead)_N.conf`, the applier renders again without that host and retries (up to 8 hosts). The result carries `skipped` (kind, id, nginx's line); the set is kept in `<conf_dir>/skipped.json` with the hash of the full configuration, which is retested after 10 minutes or when it changes, so a host returns by itself. `Pending` compares against the render without the skipped hosts. Streams and access lists are not isolated (one shared file; nothing to leave out).
  - *Reject and undo* now covers redirections, 404 hosts and streams too (generic `crud`), and a save whose own host ends up newly skipped is undone as well. Access lists are excluded: restoring one would need its users' passwords.
  - *Installer.* An existing `ngmym.yaml` keeps the settings its owner changed. What the installer detected last time is recorded in `/etc/ngmym/.installed.json`; a setting that still has that value takes the newly detected one (`mergeDetected`). Found by the fresh-install test: without this, installing the stream module and re-running the installer left `streams: false`. The service is restarted on every re-run.
  - *Fresh-install test (2026-12-01).* nginx purged and reinstalled from the distribution, `ngmym install` through the wizard, stream module added and installer re-run, then `test/ui/walkthrough-roles.cjs` and the new `test/ui/walkthrough-install.cjs` (proxy hosts, uploaded certificate with HTTPS, access list, redirection, 404 host, error page, stream, static host, options, cache purge, rejected changes, analytics, rollback hold, reload) on ports 80 and 443.
  - *Unit hardening.* `PrivateTmp` and `ProtectControlGroups` are added when a `systemd-run` probe shows the host supports them. The root-mode sandbox keeps the usual log and cache locations writable and no longer hides `/home`.
  - *Analytics ranges* follow the retention setting (up to 90 days, or "everything kept").
  - *History.* `PruneHistory` keeps 180 days of activity and the newest 500 revisions. Restore removes sessions and API tokens.
  - *Left as it is:* the nginx probe stays a loopback TCP port. A unix socket created by nginx's master survives a crash and then stops nginx from starting, which is worse than the port being squatted while nginx is down.
- **Horizontal clustering (added requirement, 2026-12-01).** Several ngmym servers share one configuration; synchronization goes through ngmym's API, not through the database. Package `internal/cluster`.
  - *What travels.* `store.ExportShared` / `ImportShared`: every table that describes what nginx serves and who may sign in (list `sharedTables` in `store/shared.go`), the shared settings, and the files under `certs/<id>/`. Per node: `admin.site`, sessions, `audit_log`, `config_revisions`, analytics, and settings under `cluster.local.`. `api_tokens.last_used_at` is left out (it changes on use). Users are updated in place so sessions survive a sync; a user id that changes owner loses its sessions. Nodes must have the same schema version.
  - *Versions.* Each node records a fingerprint of the shared configuration. A difference at the next look (every 5 s, and at once after a mutating API request) is a local change and gets version N+1 with the node's id and the time. Nodes exchange status; the newer side pushes or is pulled from. Order: N, then time, then node id. Whole-configuration last-writer-wins; no merge.
  - *Trust.* Node-to-node messages (`POST /cluster/v1/rpc`) are sealed with AES-256-GCM under a key derived from the 32-byte cluster secret; direction is bound in, and messages older than five minutes are refused. TLS certificates are not verified, on purpose: admin interfaces are self-signed. Only members are served, except for `join`. The join token is the first node's address plus the secret.
  - *Master key.* Stored secrets are encrypted with it, so a joining node replaces its key with the cluster's (`secrets.Box.ReplaceKey`, the old file is kept as `master.key.before-join`).
  - *Membership* (`cluster.members`) and the certificate node (`cluster.acme_node`) are shared settings and spread like any change. A node learns of its removal by a final push, or by `not_member` at its next comparison; it then continues alone with its configuration.
  - *Certificates.* `acme.Options.Active` restricts issuance and renewal to one node; `Kick` makes it pick up requests that arrived from others; `ChallengeFallback` lets any node answer an HTTP-01 challenge by asking the certificate node.
  - *Analytics* are not synchronized. `?nodes=` on the analytics REST routes and on GraphQL fans the request out (`api/federate.go`): the peer runs it as the same user (role and scope apply there too) and the answers are combined by shape: counts summed, error rate recomputed, percentiles averaged by request count, top lists and status lists merged by key, the request log merged by time with one cursor. Unreachable nodes are reported in the answer.
  - *UI.* Cluster page (status per node, create, join, token, remove, leave, certificate node, sync now) and a node picker on Analytics and Requests.
  - *Tests.* `store` (export/import round trip), `cluster` (two in-process nodes: join, both directions, files, conflict, outage, removal, strangers refused), `api` (two servers through the API; combination arithmetic), `test/ui/walkthrough-cluster.cjs` with two real instances and their own nginx.
  - *Not done.* Merging concurrent edits; rotating the cluster secret; exact percentiles across nodes; ACME issuance has not been run across two nodes (the pieces are tested separately).
- **Analytics are optional (added requirement, 2026-12-01).**
  - *Setting.* `analytics.disable`, written by the installer. The wizard asks; `--analytics yes|no` answers on the command line; a re-run keeps the file's value unless the flag is given. `app.AnalyticsOff(cfg)` returns the reason analytics are off, or "".
  - *What "off" means.* No DuckDB open, no log socket, no writer, no retention loop. `nginx.Params.NoAnalytics` makes `Syslog()` render `off` and `hostData.Collect()` false, so no managed server logs to the socket (a host's own log file keeps working: `access_log off` beside it would cancel it, hence the separate condition). The analytics REST routes and GraphQL answer 404 "analytics are off"; `/api/v1/settings` reports `analytics_enabled` and the reason; the UI hides the pages, the per-host checkbox and the retention form. The installer skips the sysctl step and the log-delivery check; `doctor` skips the socket and sysctl checks.
  - *Finding: a runtime switch is not enough on a CPU without AVX.* DuckDB's prebuilt library executes AVX instructions in static initializers (`vxorps` in the initializer of `duckdb_parquet::_Type_VALUES_TO_NAMES`), before `main`. Measured with qemu-user (`-cpu Westmere`, `-cpu Denverton`): the full binary dies with SIGILL on `ngmym version`; a plain Go program and the same binary on `-cpu Haswell` run. So the startup check for AVX could never have printed its message.
  - *Hence the lite build.* Build tag `lite` (`make lite`, `CGO_ENABLED=0`): `internal/analytics/duck.go` and `writer.go` are excluded and `lite.go` provides the same names without a database; `analytics.Available` is false and `AnalyticsOff` says so. Pure Go, static, about 24 MB. Plain types the rest of ngmym needs (`WriterStats`, `WriterOptions`) moved to `types.go`.
  - *Cluster.* A node reports whether it records analytics; the node picker disables nodes that do not, and a node without analytics defaults to showing the others.
  - *Tests.* Wizard question and its shortcuts, rendering without the socket, API with analytics off, both builds' Go suites, and `test/ui/walkthrough-noanalytics.cjs` run three ways: `analytics.disable`, the lite build, and the lite build under qemu on a CPU without AVX.
- **Installer pre-checks (added requirement, 2026-12-01).** `install/precheck.go` runs first and prints one line each for analytics (installable or not, and why), nginx, and nginx's stream module. Missing nginx or a missing loadable stream module stops the installation: interactively the installer shows the command for the detected package manager (apt-get, dnf, yum, apk) and asks "Install now?" (Enter is yes; no answer at all, as without a terminal, is no); with `--yes` it stops with that command unless `--install-missing` is given. `--without-streams` accepts a missing stream module. An nginx built without stream support is reported and does not stop anything, since no package would help. A dry run installs nothing. `--install-nginx` is kept for compatibility. Tested with fakes for every branch and for real on this host: module removed (stop, prompt and install, `--without-streams`) and nginx removed entirely (stop, `--install-missing`).
- **NPM import takes over certificates for renewal (added requirement, 2026-12-01).** Before, Let's Encrypt certificates came over as uploaded files ngmym would not renew (and expired ones were refused), and DNS credentials were ignored. Now `acme.Manager.Adopt` records such a certificate as ngmym's own (source `acme`, same domains, `http-01` or `dns-01`, key type read from the certificate) and takes its files over; `CertificateIssued` sets `renew_after` by the usual two-thirds rule, so an expired certificate is due at the first start and one without files is `pending`. Route 53 credentials are read from the certificate's `meta.dns_provider_credentials` (certbot's INI), or from `letsencrypt/credentials/credentials-<id>`, and stored once per access key with `CreateDNSCredential`; the name shows the last four characters of the key id. Other DNS providers and uploaded certificates keep the old path. Certificates deleted in NPM are skipped, and a second run reuses certificates with the same names and credentials with the same name. `--npm-data DIR` replaces the three path options. The import command builds an `acme.Manager` with the installation's master key (a throwaway key for `--dry-run`). `--npm-data` also takes a `.tar.gz` or `.tar` of the folder (`npmimport.ExtractData`): unpacked through `os.Root` into a private temporary directory that is removed afterwards, only `database.sqlite`, `letsencrypt/` and `custom_ssl/` are unpacked, links are made only to files unpacked inside the data folder, and size and file count are bounded. Checked against a real NPM data folder (6 certificates, 3 through Route 53 with 2 AWS keys, 22 proxy hosts, access list, stream): files and credentials identical to the source, nginx serving the hosts with the imported certificates, in an instance without outbound HTTPS. Not done there: an actual renewal, which would use the owner's AWS credentials and Let's Encrypt for real.
- **Repository practices (2026-12-01).** Dependabot for Go modules, npm and GitHub Actions, grouped weekly. CI uses the newest Go patch release (`1.26.x` with `check-latest`), not the version in `go.mod`: a first `govulncheck` run reported 35 standard-library vulnerabilities, all fixed in patch releases, and none in code ngmym calls from its dependencies. Separate workflows run `govulncheck` and `npm audit` on every change and weekly, and CodeQL on Go and the interface. Workflows have read-only permissions except where they publish. Releases carry checksums and a build attestation. `govulncheck` must not be run on a machine with 2 GB of memory: it needs more, and stalled the development server.
- **Binaries are built and published by GitHub (2026-12-01).** `.github/workflows/release.yml` builds `ngmym` and `ngmym-lite` for amd64 and arm64 on native runners, then publishes them with one `SHA256SUMS` and a build attestation: a tag `v*` becomes a release of that name, and every commit on `main` replaces the pre-release `edge`. `get.sh` downloads the right asset for a machine (processor type, AVX, glibc), verifies it against `SHA256SUMS` and leaves `./ngmym`; it installs nothing itself. The README opens with those two commands.
- **Repository rules (2026-12-01).** Two rulesets, with no bypass for anyone, saved in `.github/rulesets/`: `main` (pull requests only, both CI builds, `govulncheck`, `npm-audit` and CodeQL required, linear history, no force push or deletion) and `release tags` (`v*` tags cannot be moved or deleted). Also on: private vulnerability reporting, secret scanning with push protection, Dependabot alerts and security updates, auto-merge, deletion of merged branches, read-only default workflow permissions, and no merge commits. From here on every change, including the maintainer's, goes through a branch and a pull request.
- **Ctrl+C in the installer (2026-12-01).** `main` turns SIGINT into a cancelled context, which nothing blocked on a terminal read ever saw, so the wizard ignored Ctrl+C. Every prompt now reads through `installer.await`, which gives up when the context is cancelled (`ErrCancelled`; the terminal's echo is restored if the password prompt was interrupted) and the command exits with 130. Interrupted during the steps, the rollback runs with `context.WithoutCancel`, since with the cancelled context its own commands would have failed at once; external commands are sent SIGTERM and given time instead of being killed, the package manager a full minute. Checked in a pseudo-terminal at each prompt and twice mid-install.
- **The admin interface is limited to private networks by default (2026-12-01).** `AdminSite` gained `AccessListID`, `Open` and `AccessListName`. `store.EnsureAdminAccess` (startup and installer) creates the access list "Private networks" (10/8, 172.16/12, 192.168/16, fc00::/7) and points an undecided admin interface at it, so upgrades get the restriction too. The admin site template emits `allow 127.0.0.0/8; allow ::1;`, the list's address rules and `deny all`; only address rules are used, because a list's basic-auth logins would collide with the interface's own sign-in and API tokens. `store.AdminRules` falls back to the built-in private ranges when the list is missing or has no address rules: a broken reference never means public. The cluster RPC location carries `allow all` (sealed with the cluster key, and peers may be anywhere). Lockout protection: the settings PUT and the access-list save refuse (409) a rule set that excludes the caller's address as nginx reports it; the guarding list cannot be deleted. Recovery from the shell: `ngmym admin-access private|open`. The admin site setting is per node while access lists are shared, and ids are not stable across a cluster join, so `cluster.importBundle` calls `store.ReconcileAdminAccess`: follow the list by name, accept same id with same rules as a rename, otherwise fall back to private.
- **DNS-01 on networks that intercept DNS (2026-12-01).** Seen on a real deployment: the firewall redirects every outgoing port 53 query to the local resolver, including those lego sends to the zone's authoritative servers for its propagation pre-check. The resolver's negative cache (SOA minimum, 900 s for Route 53) outlives lego's two-minute timeout, so issuance failed with the record in place. `acme.probeDNS` asks root servers for `. NS` without recursion: a genuine answer is authoritative and has no RA flag; an answer with RA means redirection, none at all means blocking (cached ten minutes in `dnsReach`). When DNS is not direct, the provider is set up with `dns01.PropagationWait(60s, skipCheck)`; the CA is the arbiter anyway and providers confirm their own change first. The probe is not the only guard, because it was not enough on the deployment that prompted it (the pre-check still ran and failed with NXDOMAIN from a cache): when DNS looks direct, the pre-check is wrapped in `patientCheck`, which treats a record still unseen after `checkGrace` (75 s) as ready and logs it. `issue` also gives up after `issueDeadline` (30 min) so a hung order cannot block the single-worker queue.
- **Live state of proxy hosts (2026-12-01).** `GET /api/analytics/host-health` returns, per host, the newest `sample` (20) requests inside the range (default one hour): how many, how many answered 502 or 504, how many 5xx, and the newest timestamp. One window query (`row_number() OVER (PARTITION BY host_id ORDER BY ts DESC)`), bounded by the range so it stays cheap on busy servers; the price is that a host silent for an hour reads "No traffic". 502 and 504 are the statuses nginx itself produces when a backend cannot be reached or does not answer; a backend's own 500 says the backend is alive. The hosts page polls every 10 s (the API cache holds answers 5 s): amber above 50% down, red above 95%. Across a cluster the per-node samples are added (`mergeKeyed` on `host_id`, newest `last` wins), so the share is over up to 20 requests per node.
- **Upgrades from the browser (2026-12-02).** Package `upgrade`. The service runs as `ngmym`, cannot write `/usr/local/bin`, and would be killed with its own cgroup when restarted, so the work is done by `ngmym upgrade --worker <channel>` as root in a transient unit (`systemd-run --unit=ngmym-upgrade`). The service reaches it through `sudo ngmym upgrade --detached stable|edge`: two sudoers entries with every argument spelled out, added by the installer (so a server installed earlier needs one manual upgrade). The helper takes only the channel; repository and URLs are constants. Steps: GitHub API for the newest release of the channel (`releases/latest`, or tag `edge` whose `target_commitish` gives `edge-<sha7>`), download asset and `SHA256SUMS` by tag, compare, run `<new> version` (catches a build for the wrong CPU, and a mismatch with the announced version), copy the current binary to `ngmym.previous`, run `<new> install --yes` (the tested path that also refreshes unit and sudoers), and on failure copy the previous binary back and restart. Status goes to `<data_dir>/upgrade.json`, which `GET /api/v1/system/update` serves and the Settings page polls through the restart. Offers are cached an hour in memory; nothing is asked of GitHub unless an administrator opens Settings. Not done: verifying the build attestation (needs sigstore), and automatic upgrades. Since 0.1.12 the checksum file is signed (see "Security review").
- **Debian packages and an apt repository (2026-12-09).** User request: distribute through apt, served from GitHub. `deploy/deb/build-deb.sh` wraps each release binary with `dpkg-deb` (no nfpm or debhelper): package `ngmym` (full, also `Depends: libc6 (>= <newest GLIBC_ symbol the binary uses>)`, 2.38 when built on Ubuntu 24.04) or `ngmym-lite` (static, no dependencies), which conflict with and replace each other. Both depend on `nginx (>= 1.22)` (user decision: apt installs nginx with ngmym; an nginx built outside apt then needs `get.sh` instead) and recommend sudo, which `--run-as root` does without. The package ships only `/usr/bin/ngmym` and the copyright file; setting the server up stays with `ngmym install`, which detects that it runs from `/usr/bin/ngmym` (`upgrade.Packaged`): it copies nothing, writes that path into the unit, leaves the upgrade rule out of sudoers, and removes a `/usr/local/bin/ngmym` that an earlier installation recorded in its manifest (it would shadow the package on PATH). Browser and CLI upgrades refuse on a packaged binary and point to apt. Maintainer scripts: `postinst` runs `ngmym install --yes` when the server is set up, the same step a browser upgrade takes, so unit, sudo rule, nginx hook and configuration follow the new version and a `get.sh` installation moves to `/usr/bin/ngmym`; if that fails it only restarts the service and says so, never failing the package (unlike the browser upgrade there is no rollback: apt has already replaced the binary), `prerm remove` runs `ngmym uninstall` (not on upgrade, not when the other flavour takes over), `postrm purge` deletes `/etc/ngmym`, `/var/lib/ngmym`, `/etc/nginx/ngmym` and the cache directory. No debconf: the interactive wizard stays a separate step. The release workflow builds the .debs on every run (edge versions are `0~edge+<sha>`, below every release) and attaches them to the release; after a tag it starts the pages workflow on `main` (Pages only deploys from `main`), which downloads the .debs of the newest three releases, runs `deploy/deb/apt-repo.sh` (`apt-ftparchive`, suite and codename `stable`, component `main`) and signs `InRelease` and `Release.gpg` with the Ed25519 key in the `APT_SIGNING_KEY` secret. The workflow checks that key against the committed public key `site/apt/ngmym.asc`, and without the secret or without packages it publishes the site alone. A Launchpad PPA was not used: it builds from source without network access, which does not fit the cgo DuckDB build and the npm frontend. Pages limits sites to 1 GB; three releases of four packages take about 130 MB.
- **Visitor analytics and IP locations (2026-12-13).** User request: "expand analytics based on the user", then "do 1 then 2" (log-derived visitor fields, then locations). New package `internal/enrich`, run by every ingest parse worker on each row (`ingest.Options.Enrich`, per-worker caches of parsed User-Agents and referrers, no locks on the hot path). The log format gains `$http_sec_fetch_dest`, `$sent_http_content_type`, `$http_sec_ch_ua_mobile`, `$http_sec_ch_ua_platform` and `$http_accept_language`, before the long fields so a cut-off line still loses only one of those. Stored per row (20 columns appended to the partition schema, so old and new partitions have the same column order for the Appender): browser, major version, OS, device class, `is_bot`, `page_view`, a daily `visitor` id, `ref_domain`, `source` (direct, internal, search, social, email, website), `utm_source/medium/campaign`, `lang`, and with an IP database `country`, `region`, `city`, `asn`, `as_org`, `datacenter`, plus `ev`, a bit set of the enrichment steps done (basic, geo, shortened address). The User-Agent parser is our own (no dependency): bots by keyword and known tools, client hints override the frozen Chrome UA. The visitor id is SHA-256 of a random per-day salt plus site, address and User-Agent (Plausible's scheme); the salt is kept in `data_dir/visitor-salt.json` so restarts do not double count, replaced at UTC midnight, and yesterday's is held in memory for 10 minutes for late lines. "Humans" is neither `is_bot` nor `datacenter`; `datacenter` comes from a short list of hosting ASNs plus words in the network name, and never for Akamai, Cloudflare and Fastly, whose networks carry iCloud Private Relay and WARP users. Existing partitions get the columns at startup (`ALTER TABLE ADD COLUMN`, only where `ev` is missing); `analytics.Backfill` then fills them in through Writer commands, one hour of one partition at a time, newest first, with temporary mapping tables built in Go from the distinct User-Agents, referrers and addresses of that hour (the same Go code as ingestion). It also adds locations once a database arrives and shortens addresses once that is turned on, for the hours whose `ev` lacks those bits. Backfilled rows have no language, page views guessed from the path, and visitor ids from DuckDB's `hash()` with a random salt per partition, so on the day of the upgrade visitors seen before and after it count twice. Queries: `Filter` gains `Traffic`, `PageViews` and `Match` (a whitelist of columns, values bound); `TopBy` ranks by requests, page views or visitors and returns both counts; the referring-sites dimension leaves internal referrers out. Locations: `enrich.GeoUpdater` keeps MaxMind DB format files (`oschwald/maxminddb-golang/v2`, pure Go, mmap) in `data_dir/geoip`: DB-IP Lite (no account; country plus ASN about 10 MB, city about 130 MB; the month's file, last month's until it is out, retried daily; CC BY 4.0, so the dashboard credits DB-IP), MaxMind GeoLite2 (account ID and license key, the key sealed with the master key; every three days), or files the administrator names (reloaded when their mtime changes). Downloads are checked to open and be of the expected type before they replace the old file; readers are swapped atomically and the old ones closed a minute later. Off by default: it fetches from a third party, so the administrator chooses. These settings are per server (`analytics.visitors`), like the analytics data, and not synced in a cluster. Shortening keeps a /24 or /48 after the location and visitor id were computed. Trusted proxies are a server-wide nginx option (`real_ip_from`, `real_ip_header`), rendered as `set_real_ip_from` / `real_ip_header` / `real_ip_recursive on` in `http.conf`, so `$remote_addr` is the visitor for analytics, access lists and rate limits alike; `/0` ranges are refused. Visits (user "go on", 2026-12-13) are computed at query time, not stored: window functions over the page views in the filter (`lag` to mark a gap of more than 30 minutes per visitor id, a running sum to number visits, then `arg_min`/`arg_max` for entry and exit page, entry source and entry referrer). The API returns only sums (visits, bounces, page views, seconds) so the cluster fan-out adds nodes' answers correctly; the UI works out the ratios. Duration is first to last page view, so the average is over visits of more than one page. A filter on country, browser and so on selects page views, and so visits made of those page views. A visitor seen by two cluster nodes makes a visit on each.
| 5. Parity + polish | Redirection/dead hosts, streams, access lists with basic auth, NPM database importer, Prometheus metrics, optional rollups | Import of a real NPM instance renders equivalent config |

Phase 1 comes before phase 2 deliberately: the ingest/DuckDB concurrency design carries the most technical risk and is independent of the control plane, so validating it first de-risks the project early.

---

## 13. Risks and open questions

1. **nginx syslog reconnect behavior** after ngmym restarts (new socket inode). Checked by hand against nginx 1.24: requests keep returning 200 while ngmym is down (their log lines are lost), and logging resumes on the new socket without a reload. Still to do: an automated test, and the same check on mainline.
2. **Kernel datagram queue limits** (`max_dgram_qlen`, `rmem_max`). Under-provisioned hosts silently drop lines at bursts. Mitigated by `doctor` warnings and visible drop counters, not by blocking. In an unprivileged LXC container `net.core.rmem_max` does not exist and `SO_RCVBUFFORCE` is refused even for root, so the receive buffer stays at the host's default (about 200 KiB); only the container host can raise it. `max_dgram_qlen` can be raised from inside the container. ngmym tries `SO_RCVBUFFORCE` first, which works where it has `CAP_NET_ADMIN` (Docker with `cap_add`).
3. **Include-mode test window** (config is live on disk for the duration of `nginx -t`). Acceptable with documentation; managed mode removes it entirely.
4. **CGO portability.** No musl/static builds; Alpine users run the container image (Debian slim base) instead of the raw binary.
5. **Privilege model** for reloads in containerized nginx (docker socket vs sidecar). Needs a decision per deployment target. Decided for now: the supported Docker shape is one container holding both, with ngmym as the entrypoint starting nginx itself (`nginx.supervise`, see `deploy/Dockerfile`). Sibling containers work through `test_cmd`/`reload_cmd` with `docker exec` and a separate `probe_listen`, but need the Docker socket.
6. **Editing the user's `nginx.conf`.** Unusual layouts (http block split across includes, generated configs from other tools) can defeat the tokenizer's block locator. The installer prefers the `conf.d` drop-in, and when it can't place the include confidently it stops and prints the exact line to add by hand rather than guessing.

### Decisions to confirm before coding

- Frontend: Svelte + Vite (recommended) or templ + htmx (no Node toolchain).
- Supported deployment targets for v1: bare-metal/VM nginx only, or also nginx-in-Docker with ngmym in a sibling container.
- Whether L4 streams and an NPM database importer are v1 or later.
- Retention granularity: hours (as planned, default 72) is fine, or should it be days only.
- `ngmym install` defaults: dedicated `ngmym` user with sudoers (planned) or root with systemd hardening; whether `--install-nginx` and `--target docker` are in v1.
