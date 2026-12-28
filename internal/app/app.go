// Package app wires the components together and owns startup and shutdown
// order.
package app

import (
	"runtime"

	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/cpu"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"golang.org/x/sync/errgroup"

	"github.com/mycollablab/ngmym/internal/acme"
	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/api"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/bots"
	"github.com/mycollablab/ngmym/internal/cluster"
	"github.com/mycollablab/ngmym/internal/config"
	"github.com/mycollablab/ngmym/internal/enrich"
	"github.com/mycollablab/ngmym/internal/ingest"
	"github.com/mycollablab/ngmym/internal/logbuf"
	"github.com/mycollablab/ngmym/internal/mcpsvc"
	"github.com/mycollablab/ngmym/internal/nginx"
	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/selfsigned"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/web"
)

const shutdownDeadline = 20 * time.Second

// Run starts everything and blocks until ctx is cancelled or a component
// fails. Each startup step fails fast with a clear message.
// serviceLog keeps the recent lines of log for the API; it may be nil.
func Run(ctx context.Context, cfg config.Config, version string, log *slog.Logger, serviceLog *logbuf.Buffer) error {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return fmt.Errorf("data dir: %w", err)
	}
	unlock, err := Lock(cfg.LockPath())
	if err != nil {
		return err
	}
	defer unlock()

	st, err := store.Open(ctx, cfg.SQLitePath())
	if err != nil {
		return err
	}
	defer st.Close()
	if err := ensureSetupToken(ctx, st, log); err != nil {
		return err
	}
	// nginx proves itself with this key on ngmym's sockets (nginx.Params.Key).
	nginxKey := ""
	if !cfg.Nginx.Disable {
		if nginxKey, err = nginx.LoadKey(cfg.DataDir); err != nil {
			return fmt.Errorf("nginx key: %w", err)
		}
	}
	// Retention is a runtime setting: read fresh so a change in the UI takes
	// effect without a restart. Process config is only the fallback.
	retention := func() time.Duration {
		return time.Duration(st.RetentionHours(context.Background(), cfg.Analytics.RetentionHours)) * time.Hour
	}

	// nginx's workers reach ngmym through sockets in the run directory (the
	// admin interface, certificate challenges, the access log), so they need
	// to be able to enter it. This must not depend on which of those sockets
	// this run opens.
	if err := os.MkdirAll(cfg.RunDir, 0o750); err != nil {
		return fmt.Errorf("run dir: %w", err)
	}
	if gid := groupID(cfg.SocketGroup); gid != 0 {
		if err := os.Chown(cfg.RunDir, -1, gid); err != nil {
			log.Warn("could not give the nginx worker group access to the run directory", "dir", cfg.RunDir, "group", cfg.SocketGroup, "err", err)
		}
	}

	// Analytics can be off: by choice, or because this CPU cannot run the
	// analytics database. ngmym then manages nginx and nothing else.
	off := AnalyticsOff(cfg)

	// The master key encrypts stored secrets. In a cluster the nodes share
	// one, which is why a joining node replaces its own.
	keyPath := filepath.Join(cfg.DataDir, "master.key")
	box, err := secrets.Load(keyPath)
	if err != nil {
		return err
	}

	// Bot protection: lists for nginx, automatic bans from the access log,
	// the challenge page. It reloads nginx through the Applier, made below.
	var applier *nginx.Applier
	var botMgr *bots.Manager
	newBots := func(geo *enrich.GeoDB) {
		if cfg.Nginx.Disable {
			return
		}
		botMgr = bots.New(bots.Options{ConfDir: cfg.Nginx.ConfDir, DataDir: cfg.DataDir, Geo: geo, Log: log,
			Reload: func(ctx context.Context) error {
				if applier == nil {
					return nil
				}
				res, err := applier.Reload(ctx)
				if err == nil && !res.OK() {
					err = errors.New(res.Error)
				}
				return err
			}})
	}

	stopIngest := func() {}
	var visitors *enrich.Service
	var analyticsDB *analytics.DB
	var querier *analytics.Querier
	var writer *analytics.Writer
	writerStats := func() analytics.WriterStats { return analytics.WriterStats{} }
	ingestStats := func() ingest.Stats { return ingest.Stats{} }
	if off != "" {
		log.Warn("analytics are off", "reason", off)
	} else {
		db, err := analytics.Open(ctx, analytics.Options{
			Path:        cfg.DuckDBPath(),
			MemoryLimit: cfg.Analytics.MemoryLimit,
			Threads:     cfg.Analytics.Threads,
			ReadPool:    cfg.Analytics.ReadPool,
		}, log)
		if err != nil {
			return err
		}
		defer db.Close()

		analyticsDB = db
		// Browser, device, source, location: worked out as lines arrive.
		visitors = enrich.NewService(cfg.DataDir, st, box, log)
		newBots(visitors.Enricher.Geo)
		var observe func(*analytics.Row)
		if botMgr != nil {
			observe = botMgr.Observe
		}
		pipeline, err := ingest.Listen(ingest.Options{
			Key:          nginxKey,
			Enrich:       visitors.Enricher.Worker,
			Observe:      observe,
			SocketPath:   cfg.AccessSocket(),
			SocketGroup:  cfg.SocketGroup,
			RcvBuf:       cfg.Ingest.RcvBuf,
			RawBuffer:    cfg.Ingest.RawBuffer,
			RowBuffer:    cfg.Ingest.RowBuffer,
			ParseWorkers: cfg.Ingest.ParseWorkers,
		}, log)
		if err != nil {
			return err
		}

		writer, err = analytics.NewWriter(ctx, db, pipeline.Rows(), analytics.WriterOptions{
			FlushRows:     cfg.Analytics.FlushRows,
			FlushInterval: cfg.Analytics.FlushInterval,
			Retention:     retention,
		}, log)
		if err != nil {
			pipeline.Close()
			return err
		}
		// Consumer before producer.
		go writer.Run()
		pipeline.Start()
		// From here on the Writer must be stopped before DuckDB closes: closing
		// the socket ends the receive loop, which closes the row channel once the
		// parse workers have drained, which makes the Writer flush and exit.
		w := writer
		stopIngest = func() {
			pipeline.Close()
			select {
			case <-w.Stopped():
			case <-time.After(shutdownDeadline):
				log.Error("writer did not stop in time; the last rows may be lost")
			}
		}
		querier = analytics.NewQuerier(db, writer.Partitions, cfg.Analytics.ReadPool, cfg.Analytics.QueryTimeout)
		writerStats, ingestStats = writer.Stats, pipeline.Stats
	}

	if botMgr == nil {
		newBots(nil) // analytics are off: no automatic bans, no country data
	}

	g, gctx := errgroup.WithContext(ctx)

	certsDir := ""
	if !cfg.Nginx.Disable {
		certsDir = cfg.Nginx.ConfDir
	}
	node := cluster.New(cluster.Options{Store: st, Box: box, KeyPath: keyPath, ConfDir: certsDir, Software: version, Log: log})

	var certs *acme.Manager
	var svc *nginx.Service
	if !cfg.Nginx.Disable {
		applier, svc, err = startNginx(gctx, g, cfg, st, log, off != "", nginxKey, botMgr.Prepare)
		if err != nil {
			stopIngest()
			return err
		}
		certs = acme.New(st, box, applier, acme.Options{
			CertsDir:    filepath.Join(cfg.Nginx.ConfDir, "certs"),
			SocketPath:  filepath.Join(cfg.RunDir, "acme.sock"),
			PluginsDir:  cfg.PluginsDir,
			SocketGroup: cfg.SocketGroup,
			// In a cluster one node requests and renews certificates; a
			// challenge that lands on another node is answered by asking it.
			Active:            node.IssuesCertificates,
			ChallengeFallback: node.FetchChallenge,
		}, log)
		g.Go(func() error { return certs.Run(gctx) })
		node.BindCertificates(certs.Kick, certs.Challenge)
		node.BindApply(func(ctx context.Context) {
			if res, err := applier.Apply(ctx, 0); err != nil {
				log.Error("apply after a configuration sync failed", "err", err)
			} else if !res.OK() {
				log.Warn("the configuration received from the cluster is not live on this node", "status", res.Status, "err", res.Error)
			}
		})
	}
	g.Go(func() error { return node.Run(gctx) })
	// The MCP service: a child process while it is published (see mcpsvc).
	var mcpSup *mcpsvc.Supervisor
	if applier != nil {
		mcpSup = mcpsvc.NewSupervisor(func(ctx context.Context) []string {
			m := st.MCPSite(ctx)
			if !m.Published() {
				return nil
			}
			return []string{"mcp", "serve", "--socket", filepath.Join(cfg.RunDir, "mcp.sock"), "--group", cfg.SocketGroup,
				"--api", AdminUpstream(cfg.RunDir), "--url", m.URL()}
		}, log)
		mcpSup.Key = nginxKey
		g.Go(func() error { return mcpSup.Run(gctx) })
	}
	if botMgr != nil && applier != nil {
		g.Go(func() error { return botMgr.Run(gctx) })
		// nginx passes challenge requests to ngmym through this socket.
		sock := filepath.Join(cfg.RunDir, "bots.sock")
		bln, err := acme.ListenUnix(sock, cfg.SocketGroup)
		if err != nil {
			stopIngest()
			return fmt.Errorf("bot challenge socket: %w", err)
		}
		challenge := &http.Server{Handler: nginx.RequireKey(nginxKey, botMgr.ChallengeHandler()), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: time.Minute}
		g.Go(func() error {
			defer os.Remove(sock)
			if err := challenge.Serve(bln); !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("bot challenge socket: %w", err)
			}
			return nil
		})
		g.Go(func() error {
			<-gctx.Done()
			challenge.Close()
			return nil
		})
	}

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		stopIngest()
		return fmt.Errorf("listen %s: %w", cfg.Listen, err)
	}
	apiHandler := api.New(api.Deps{
		Log:            log,
		Version:        version,
		DataDir:        cfg.DataDir,
		UI:             web.FS(),
		Store:          st,
		Applier:        applier,
		Cluster:        node,
		ACME:           certs,
		Service:        svc,
		Logs:           nginx.Logs{Dir: cfg.Nginx.LogDir},
		ConfDir:        cfg.Nginx.ConfDir,
		AdminCertDir:   filepath.Join(cfg.Nginx.ConfDir, "certs", "admin"),
		HTTPSPort:      cfg.Nginx.HTTPSPort,
		StreamsEnabled: cfg.Nginx.Streams,
		ReservedPorts:  ReservedPorts(cfg),
		Querier:        querier,
		AnalyticsOff:   off,
		Visitors:       visitors,
		Bots:           botMgr,
		Box:            box,
		MCP:            mcpSup,
		ServiceLog:     serviceLog,
		WriterStats:    writerStats,
		IngestStats:    ingestStats,
		Retention:      retention,
	})
	srv := &http.Server{
		// The TCP listener refuses requests a proxy host forwarded to it
		// (see api.DirectOnly); nginx itself uses the admin socket.
		Handler:           api.DirectOnly(apiHandler),
		ReadHeaderTimeout: 10 * time.Second,
		IdleTimeout:       2 * time.Minute,
		// Long-lived responses (the live status stream) end when ngmym stops,
		// instead of holding the shutdown for its full grace period.
		BaseContext: func(net.Listener) context.Context { return gctx },
	}

	if writer != nil {
		g.Go(func() error {
			return (&analytics.Retention{W: writer, Window: retention, Log: log}).Run(gctx)
		})
		g.Go(func() error { return visitors.Updater.Run(gctx) })
		g.Go(func() error {
			return (&analytics.Backfill{W: writer, DB: analyticsDB, E: visitors.Enricher, Log: log, Kick: visitors.BackfillKick()}).Run(gctx)
		})
	}
	g.Go(func() error { // expired sessions
		t := time.NewTicker(time.Hour)
		defer t.Stop()
		for {
			if err := st.DeleteExpiredSessions(gctx); err != nil && gctx.Err() == nil {
				log.Warn("session cleanup failed", "err", err)
			}
			if err := st.PruneHistory(gctx); err != nil && gctx.Err() == nil {
				log.Warn("pruning the activity log failed", "err", err)
			}
			if err := st.PruneRefreshTokens(gctx); err != nil && gctx.Err() == nil {
				log.Warn("pruning OAuth refresh tokens failed", "err", err)
			}
			if err := st.PruneDynamicClients(gctx); err != nil && gctx.Err() == nil {
				log.Warn("pruning unused MCP client registrations failed", "err", err)
			}
			select {
			case <-gctx.Done():
				return nil
			case <-t.C:
			}
		}
	})
	g.Go(func() error {
		if err := srv.Serve(ln); !errors.Is(err, http.ErrServerClosed) {
			return fmt.Errorf("http server: %w", err)
		}
		return nil
	})
	// nginx reaches the admin interface through a unix socket only its
	// workers can open. Requests arriving there carry the visitor's address
	// in a header nginx sets; on the TCP listener that header is not trusted.
	var proxied *http.Server
	if applier != nil {
		sockPath := filepath.Join(cfg.RunDir, adminSocket)
		uln, err := acme.ListenUnix(sockPath, cfg.SocketGroup)
		if err != nil {
			ln.Close()
			stopIngest()
			return fmt.Errorf("admin socket: %w", err)
		}
		proxied = &http.Server{
			// Only nginx (with the key) may name the visitor's address here.
			Handler: nginx.RequireKey(nginxKey, apiHandler), ReadHeaderTimeout: srv.ReadHeaderTimeout, IdleTimeout: srv.IdleTimeout,
			BaseContext: func(net.Listener) context.Context { return api.ThroughNginx(gctx) },
		}
		g.Go(func() error {
			defer os.Remove(sockPath)
			if err := proxied.Serve(uln); !errors.Is(err, http.ErrServerClosed) {
				return fmt.Errorf("http server (admin socket): %w", err)
			}
			return nil
		})
	}
	g.Go(func() error {
		<-gctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), shutdownDeadline)
		defer cancel()
		if proxied != nil {
			go func() {
				if err := proxied.Shutdown(sctx); err != nil {
					proxied.Close()
				}
			}()
		}
		if err := srv.Shutdown(sctx); err != nil {
			srv.Close()
		}
		return nil
	})
	log.Info("ngmym started", "version", version, "listen", ln.Addr().String(),
		"access_socket", cfg.AccessSocket(), "data_dir", cfg.DataDir, "nginx_managed", applier != nil, "analytics", off == "")

	if applier != nil {
		// Startup reconcile: make nginx serve what the database says. A
		// failure is not fatal; the UI must stay reachable to fix it.
		g.Go(func() error {
			res, err := applier.Apply(gctx, 0)
			switch {
			case gctx.Err() != nil:
			case err != nil:
				log.Error("startup reconcile failed", "err", err)
			case !res.OK():
				log.Error("startup reconcile failed, nginx keeps its previous configuration", "status", res.Status, "err", res.Error)
			default:
				log.Info("nginx is in sync", "generation", res.Generation, "status", res.Status)
			}
			return nil
		})
	}

	err = g.Wait() // HTTP, schedulers and the applier are down
	stopIngest()
	log.Info("ngmym stopped")
	return err
}

// startNginx prepares the configuration tree and starts the Applier, and
// nginx itself when ngmym supervises it.
func startNginx(ctx context.Context, g *errgroup.Group, cfg config.Config, st *store.Store, log *slog.Logger, noAnalytics bool, key string,
	prepare func(context.Context, store.Config) bool) (*nginx.Applier, *nginx.Service, error) {
	n := cfg.Nginx
	if err := nginx.PrepareDirs(n.ConfDir); err != nil {
		return nil, nil, fmt.Errorf("nginx conf dir: %w", err)
	}
	applier := nginx.NewApplier(st, nginx.ApplierOptions{
		Params: nginx.Params{
			ConfDir: n.ConfDir, RunDir: cfg.RunDir, LogDir: n.LogDir, CacheDir: n.CacheDir, ProbeAddr: n.ProbeAddr,
			HTTPPort: n.HTTPPort, HTTPSPort: n.HTTPSPort, ProbeListen: n.ProbeListen, WorkerGID: groupID(cfg.SocketGroup),
			AdminUpstream: AdminUpstream(cfg.RunDir), AdminDefaultServer: n.AdminDefaultServer, AdminIPs: AdminIPs(),
			IPv6: *n.IPv6, HTTP2Directive: n.HTTP2Directive, ACMEDefaultServer: n.ACMEDefaultServer,
			NoAnalytics: noAnalytics, Key: key,
		},
		Runner:    nginx.Runner{TestCmd: n.TestCmd, ReloadCmd: n.ReloadCmd},
		BackupDir: cfg.BackupDir(),
		ErrorLog:  n.ErrorLog,
		Prepare:   prepare,
	}, log)
	// The admin interface needs its self-signed certificate before the
	// first render, and a fresh one when it nears expiry or the machine's
	// addresses change.
	adminCertDir := filepath.Join(n.ConfDir, "certs", "admin")
	ensureAdminCert := func() bool {
		a, ok := st.AdminSite(ctx)
		if !ok {
			return false
		}
		changed, err := selfsigned.Ensure(adminCertDir, a.FQDN, time.Now())
		if err != nil {
			log.Error("self-signed certificate for the admin interface", "err", err)
		}
		return changed
	}
	ensureAdminCert()
	g.Go(func() error {
		t := time.NewTicker(12 * time.Hour)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-t.C:
				if ensureAdminCert() {
					log.Info("renewed the admin interface's self-signed certificate")
					applier.Reload(ctx)
				}
			}
		}
	})
	// An admin interface nobody has decided about is limited to private
	// networks (also after an upgrade from a version that had no such rule).
	if err := st.EnsureAdminAccess(ctx); err != nil {
		log.Error("could not set the default access restriction of the admin interface", "err", err)
	}
	// nginx cannot start or pass -t until the include target exists.
	if err := applier.EnsureLive(ctx); err != nil {
		return nil, nil, fmt.Errorf("initial nginx generation: %w", err)
	}
	svc := &nginx.Service{Supervise: n.Supervise, StartCmd: n.StartCmd, StopCmd: n.StopCmd, RestartCmd: n.RestartCmd, Probe: applier.Probe()}
	if n.Supervise {
		// In a container ngmym is the entrypoint and nginx its child. If nginx
		// dies on its own, ngmym exits too so the runtime restarts both; a stop
		// requested through the API is not a death.
		if err := svc.Start(ctx); err != nil {
			svc.Shutdown()
			return nil, nil, err
		}
		log.Info("started nginx")
		g.Go(func() error {
			select {
			case err := <-svc.Died():
				return err
			case <-ctx.Done():
				svc.Shutdown()
				return nil
			}
		})
	}
	g.Go(func() error { return applier.Run(ctx) })
	return applier, svc, nil
}

// ensureSetupToken makes sure a first administrator can be created: while no
// user exists, a one-time token must be stored. "ngmym install" stores one and
// prints it; otherwise it is generated here and logged once.
func ensureSetupToken(ctx context.Context, st *store.Store, log *slog.Logger) error {
	n, err := st.CountUsers(ctx)
	if err != nil || n > 0 {
		return err
	}
	var existing string
	if st.Setting(ctx, api.SetupTokenKey, &existing) == nil {
		log.Warn("no administrator exists yet; finish setup with the token printed earlier, or run: ngmym user add --admin")
		return nil
	}
	token, err := NewSetupToken(ctx, st)
	if err != nil {
		return err
	}
	log.Warn("no administrator exists yet; create one with this one-time setup token", "setup_token", token)
	return nil
}

// NewSetupToken stores a fresh setup token and returns it.
func NewSetupToken(ctx context.Context, st *store.Store) (string, error) {
	token, hash, err := auth.NewToken("setup_")
	if err != nil {
		return "", err
	}
	return token, st.SetSetting(ctx, api.SetupTokenKey, hex.EncodeToString(hash))
}

// Lock takes an exclusive flock so two processes never share a data dir.
func Lock(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock file: %w", err)
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		f.Close()
		return nil, fmt.Errorf("%s is locked: another ngmym is using this data directory", path)
	}
	return func() { f.Close() }, nil
}

// groupID resolves a group name or numeric id; 0 when unset or unknown.
func groupID(name string) int {
	if name == "" {
		return 0
	}
	if n, err := strconv.Atoi(name); err == nil {
		return n
	}
	g, err := user.LookupGroup(name)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(g.Gid)
	return n
}

// ReservedPorts are the ports a TCP/UDP stream must not take over.
func ReservedPorts(cfg config.Config) []int {
	out := []int{cfg.Nginx.HTTPPort, cfg.Nginx.HTTPSPort}
	for _, addr := range []string{cfg.Listen, cfg.Nginx.ProbeAddr} {
		if _, port, err := net.SplitHostPort(addr); err == nil {
			if n, err := strconv.Atoi(port); err == nil {
				out = append(out, n)
			}
		}
	}
	return out
}

const adminSocket = "admin.sock"

// AdminUpstream is where nginx reaches ngmym: a unix socket in the run
// directory, in the form nginx's proxy_pass takes.
func AdminUpstream(runDir string) string {
	return "unix:" + filepath.Join(runDir, adminSocket)
}

// AdminIPs are this machine's IPv4 addresses, as names for the admin server.
func AdminIPs() []string {
	var out []string
	for _, ip := range selfsigned.LocalIPs() {
		if v4 := ip.To4(); v4 != nil {
			out = append(out, v4.String())
		}
	}
	return out
}

// HasAVX reports whether this CPU can run the bundled analytics database
// (DuckDB's prebuilt library for amd64 uses AVX instructions and dies with
// "illegal instruction" without them). NGMYM_ASSUME_NO_AVX=1 makes it answer
// no, to try the behaviour on a machine that has AVX.
//
// In practice a binary that contains DuckDB does not get this far on such a
// CPU: the library runs AVX instructions while the program is being loaded.
// The build without analytics ("make lite") is the one for those machines.
func HasAVX() bool {
	if os.Getenv("NGMYM_ASSUME_NO_AVX") == "1" {
		return false
	}
	return runtime.GOARCH != "amd64" || cpu.X86.HasAVX
}

// AnalyticsOff returns why analytics are off, or "" when they are on.
func AnalyticsOff(cfg config.Config) string {
	switch {
	case !analytics.Available:
		return "this is the build of ngmym without analytics (for CPUs without AVX)"
	case cfg.Analytics.Disable:
		return "switched off in the configuration (analytics.disable)"
	case !HasAVX():
		return "this CPU does not support AVX, which the analytics database needs"
	}
	return ""
}
