// Command ngmym manages nginx proxy hosts and serves access log analytics.
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/mycollablab/ngmym/internal/acme"
	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/app"
	"github.com/mycollablab/ngmym/internal/auth"
	"github.com/mycollablab/ngmym/internal/config"
	"github.com/mycollablab/ngmym/internal/install"
	"github.com/mycollablab/ngmym/internal/logbuf"
	"github.com/mycollablab/ngmym/internal/mcpsvc"
	"github.com/mycollablab/ngmym/internal/npmimport"
	"github.com/mycollablab/ngmym/internal/secrets"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/upgrade"
	"github.com/mycollablab/ngmym/internal/validate"
)

var version = "dev" // set with -ldflags "-X main.version=..."

const usage = `ngmym (/ˈŋiː.mɪm/, from "NGinx Monitor y Manager") manages nginx and shows its traffic.

usage: ngmym <command> [flags]

commands:
  serve        run the server
  install      set up ngmym on a host that runs nginx (as root)
  uninstall    reverse install (as root)
  doctor       check the installation
  user add     create a user
  upgrade      replace ngmym with the newest build from its GitHub releases (as root)
  admin-access say who may reach the admin interface: private networks, or anyone
  import npm   copy hosts, access lists and certificates from Nginx Proxy Manager
  backup       list configuration backups, or restore one (ngmym must be stopped)
  migrate      apply database migrations and exit
  version      print the version

Run "ngmym <command> -h" for the flags of a command.
`

func main() {
	if len(os.Args) < 2 {
		fmt.Fprint(os.Stderr, usage)
		if _, err := os.Stat(filepath.Join(config.Default().DataDir, "install.json")); errors.Is(err, os.ErrNotExist) {
			fmt.Fprint(os.Stderr, "\nngmym is not set up on this server yet. Start with: sudo ngmym install\n")
		}
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	var err error
	switch cmd, args := os.Args[1], os.Args[2:]; cmd {
	case "serve":
		err = serve(ctx, args)
	case "install":
		err = runInstall(ctx, args)
	case "uninstall":
		err = runUninstall(ctx, args)
	case "doctor":
		err = doctor(ctx, args)
	case "user":
		if len(args) == 0 || args[0] != "add" {
			err = usageError("usage: ngmym user add --email EMAIL [--name NAME] [--admin]")
		} else {
			err = userAdd(ctx, args[1:])
		}
	case "admin-access":
		err = adminAccess(ctx, args)
	case "mcp":
		err = runMCP(ctx, args)
	case "upgrade":
		err = runUpgrade(ctx, args)
	case "import":
		if len(args) == 0 || args[0] != "npm" {
			err = usageError("usage: ngmym import npm --db /path/to/database.sqlite [--letsencrypt-dir DIR] [--custom-ssl-dir DIR] [--dry-run]")
		} else {
			err = importNPM(ctx, args[1:])
		}
	case "backup":
		switch {
		case len(args) > 0 && args[0] == "list":
			err = backupList(args[1:])
		case len(args) > 0 && args[0] == "restore":
			err = backupRestore(ctx, args[1:])
		default:
			err = usageError("usage: ngmym backup list\n       ngmym backup restore <name | latest>")
		}
	case "migrate":
		err = migrate(ctx, args)
	case "version", "--version", "-v":
		fmt.Println("ngmym", version)
	case "help", "-h", "--help":
		fmt.Print(usage)
	default:
		err = usageError(fmt.Sprintf("unknown command %q\n\n%s", cmd, usage))
	}
	// Ctrl+C during the installer's questions or its work: say so plainly
	// and exit the way an interrupted command does.
	if errors.Is(err, install.ErrCancelled) {
		msg := "Cancelled. Nothing was changed."
		if err.Error() != install.ErrCancelled.Error() {
			msg = "Cancelled: " + strings.TrimPrefix(err.Error(), install.ErrCancelled.Error()+" ")
		}
		fmt.Fprintln(os.Stderr, "\n"+msg)
		os.Exit(130)
	}
	var ue usageError
	switch {
	case err == nil, errors.Is(err, flag.ErrHelp):
	case errors.As(err, &ue):
		fmt.Fprintln(os.Stderr, "ngmym:", err)
		os.Exit(2)
	default:
		fmt.Fprintln(os.Stderr, "ngmym:", err)
		os.Exit(1)
	}
}

type usageError string

func (u usageError) Error() string { return string(u) }

func loadConfig(name string, args []string, extra func(*flag.FlagSet)) (config.Config, error) {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	if extra != nil {
		extra(fs)
	}
	cfg, err := config.Load(fs, args)
	if err != nil && !errors.Is(err, flag.ErrHelp) {
		err = usageError(err.Error())
	}
	return cfg, err
}

func serve(ctx context.Context, args []string) error {
	cfg, err := loadConfig("ngmym serve", args, nil)
	if err != nil {
		return err
	}
	var level slog.Level
	if err := level.UnmarshalText([]byte(strings.ToUpper(cfg.LogLevel))); err != nil {
		return usageError(fmt.Sprintf("invalid log level %q", cfg.LogLevel))
	}
	// The journal gets every line; the interface the recent ones (logbuf).
	buf := logbuf.New(5000)
	log := slog.New(buf.Handler(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: level})))
	// On a CPU without AVX the analytics database cannot run; app.Run then
	// leaves analytics off and says so, rather than refusing to start.
	return app.Run(ctx, cfg, version, log, buf)
}

func runInstall(ctx context.Context, args []string) error {
	d := config.Default()
	o := install.Options{Out: os.Stdout, In: os.Stdin}
	fs := flag.NewFlagSet("ngmym install", flag.ContinueOnError)
	fs.StringVar(&o.Mode, "mode", "include", "include (managed is not implemented yet)")
	fs.StringVar(&o.NginxBin, "nginx-bin", "", "nginx binary (default: autodetect)")
	fs.StringVar(&o.NginxConf, "nginx-conf", "", "nginx.conf (default: from nginx -V)")
	fs.StringVar(&o.ConfDir, "conf-dir", d.Nginx.ConfDir, "directory ngmym renders nginx configuration into")
	fs.StringVar(&o.DataDir, "data-dir", d.DataDir, "data directory")
	fs.StringVar(&o.Listen, "listen", d.Listen, "admin UI/API listen address")
	fs.StringVar(&o.RunAs, "run-as", "ngmym", "ngmym (dedicated user with a sudo rule for nginx) or root")
	fs.StringVar(&o.FQDN, "fqdn", "", "name of the admin interface (asked when not given; an IP address works too)")
	fs.IntVar(&o.Port, "port", 0, "HTTPS port of the admin interface (default 443)")
	fs.StringVar(&o.AdminAccess, "admin-access", "", "private or open: who may reach the admin interface (default private: 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 and this server)")
	fs.StringVar(&o.Analytics, "analytics", "", "yes or no: record traffic analytics (asked when not given; always off on a CPU without AVX)")
	fs.StringVar(&o.AdminEmail, "admin-email", "", "email of the administrator account (asked when not given)")
	fs.BoolVar(&o.ACMEDefaultServer, "acme-default-server", false, "let ngmym own the port 80 default_server")
	fs.BoolVar(&o.NoSystemd, "no-systemd", false, "do not install a systemd unit")
	fs.BoolVar(&o.NoSysctl, "no-sysctl", false, "do not change kernel settings")
	fs.BoolVar(&o.InstallMissing, "install-missing", false, "install what the pre-checks find missing (nginx, its stream module) with the system package manager")
	fs.BoolVar(&o.InstallNginx, "install-nginx", false, "install nginx with the system package manager if missing (--install-missing also covers the stream module)")
	fs.BoolVar(&o.WithoutStreams, "without-streams", false, "install even though the nginx stream module is missing (no TCP/UDP forwarding)")
	fs.BoolVar(&o.DryRun, "dry-run", false, "print the plan and change nothing")
	fs.BoolVar(&o.Yes, "yes", false, "do not ask for confirmation")
	fs.BoolVar(&o.Yes, "y", false, "short for --yes")
	if err := fs.Parse(args); err != nil {
		return err
	}
	// For unattended installs: the password comes from the environment, so
	// it does not show in the process list or shell history.
	o.AdminPassword = os.Getenv("NGMYM_ADMIN_PASSWORD")
	return install.Run(ctx, o)
}

func runUninstall(ctx context.Context, args []string) error {
	d := config.Default()
	fs := flag.NewFlagSet("ngmym uninstall", flag.ContinueOnError)
	dataDir := fs.String("data-dir", d.DataDir, "data directory of the installation")
	confDir := fs.String("conf-dir", d.Nginx.ConfDir, "nginx configuration directory of the installation")
	nginxBin := fs.String("nginx-bin", "", "nginx binary (default: autodetect)")
	purge := fs.Bool("purge", false, "also delete the data and configuration directories")
	if err := fs.Parse(args); err != nil {
		return err
	}
	return install.Uninstall(ctx, *dataDir, *confDir, *nginxBin, *purge, os.Stdout)
}

func doctor(ctx context.Context, args []string) error {
	cfg, err := loadConfig("ngmym doctor", args, nil)
	if err != nil {
		return err
	}
	if n := install.Doctor(ctx, cfg, os.Stdout); n > 0 {
		return fmt.Errorf("%d check(s) failed", n)
	}
	return nil
}

func migrate(ctx context.Context, args []string) error {
	cfg, err := loadConfig("ngmym migrate", args, nil)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.SQLitePath())
	if err != nil {
		return err
	}
	fmt.Println("database is up to date:", cfg.SQLitePath())
	return st.Close()
}

// userAdd works whether or not the server is running: SQLite handles the
// concurrent access.
func userAdd(ctx context.Context, args []string) error {
	var email, name, roles, scope *string
	var admin *bool
	cfg, err := loadConfig("ngmym user add", args, func(fs *flag.FlagSet) {
		email = fs.String("email", "", "email address (required)")
		name = fs.String("name", "", "display name")
		admin = fs.Bool("admin", false, "make the user an administrator")
		roles = fs.String("roles", "config_read,config_write,analytics", "comma-separated: config_read, config_write, analytics, mcp")
		scope = fs.String("scope", "*", "domains the roles are limited to, comma-separated (app.example.com,*.example.com); * for all")
	})
	if err != nil {
		return err
	}
	addr, err := validate.Email(*email)
	if err != nil {
		return usageError("a valid --email is required")
	}
	if *name == "" {
		*name = addr
	}
	var roleList, scopeList []string
	for _, r := range strings.Split(*roles, ",") {
		if r = strings.TrimSpace(r); r == "" {
			continue
		}
		if r != "config_read" && r != "config_write" && r != "analytics" && r != "mcp" {
			return usageError("--roles takes config_read, config_write, analytics and mcp")
		}
		roleList = append(roleList, r)
	}
	for _, d := range strings.Split(*scope, ",") {
		if d = strings.TrimSpace(d); d == "" {
			continue
		}
		if d != "*" {
			var err error
			if d, err = validate.Domain(d); err != nil {
				return usageError("--scope: " + err.Error())
			}
		}
		scopeList = append(scopeList, d)
	}
	if len(scopeList) == 0 || *admin {
		scopeList = []string{"*"}
	}
	if !*admin && len(roleList) == 0 {
		return usageError("give the user at least one role, or --admin")
	}
	fmt.Fprint(os.Stderr, "Password (at least 10 characters, read from standard input): ")
	// Waiting for input must not swallow Ctrl+C.
	typed := make(chan string, 1)
	go func() {
		line, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		typed <- line
	}()
	var line string
	select {
	case line = <-typed:
	case <-ctx.Done():
		fmt.Fprintln(os.Stderr, "\nCancelled. No user was added.")
		os.Exit(130)
	}
	password := strings.TrimRight(line, "\r\n")
	if err := validate.Password(password); err != nil {
		return err
	}
	hash, err := auth.HashPassword(password)
	if err != nil {
		return err
	}
	st, err := store.Open(ctx, cfg.SQLitePath())
	if err != nil {
		return err
	}
	defer st.Close()
	u, err := st.CreateUser(ctx, addr, *name, hash, *admin)
	if errors.Is(err, store.ErrConflict) {
		return fmt.Errorf("a user with email %s already exists", addr)
	}
	if err != nil {
		return err
	}
	if err := st.SetUserAccess(ctx, u.ID, *admin, roleList, scopeList); err != nil {
		return err
	}
	fmt.Printf("created user %d: %s (admin: %v, roles: %s, scope: %s)\n", u.ID, u.Email, u.IsAdmin, strings.Join(roleList, ","), strings.Join(scopeList, ","))
	return nil
}

// importNPM copies an Nginx Proxy Manager configuration into ngmym. It works
// on the database directly, so it can run before ngmym is ever started or
// while it is running; nginx is not touched until the configuration is
// applied.
func importNPM(ctx context.Context, args []string) error {
	var db, leDir, customDir, npmData *string
	var dryRun *bool
	cfg, err := loadConfig("ngmym import npm", args, func(fs *flag.FlagSet) {
		npmData = fs.String("npm-data", "", "NPM's data folder (the one holding database.sqlite, letsencrypt/ and custom_ssl/), or a .tar.gz or .tar archive of it; sets the three options below")
		db = fs.String("db", "", "NPM's database.sqlite")
		leDir = fs.String("letsencrypt-dir", "", "NPM's letsencrypt directory (the one holding live/npm-N/), to carry Let's Encrypt certificates over")
		customDir = fs.String("custom-ssl-dir", "", "NPM's custom_ssl directory (the one holding npm-N/), to carry uploaded certificates over")
		dryRun = fs.Bool("dry-run", false, "report what would be imported and change nothing")
	})
	if err != nil {
		return err
	}
	if *npmData != "" && npmimport.IsArchive(*npmData) {
		// An archive of the folder: unpacked into a private directory that
		// is removed again, since it holds keys.
		tmp, err := os.MkdirTemp("", "ngmym-npm-data-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		dir, err := npmimport.ExtractData(*npmData, tmp)
		if err != nil {
			return err
		}
		fmt.Printf("Unpacked %s\n", filepath.Base(*npmData))
		*npmData = dir
	}
	if *npmData != "" {
		// One folder instead of three paths: whatever of it exists is used.
		if *db == "" {
			*db = filepath.Join(*npmData, "database.sqlite")
		}
		if d := filepath.Join(*npmData, "letsencrypt"); *leDir == "" && dirExists(d) {
			*leDir = d
		}
		if d := filepath.Join(*npmData, "custom_ssl"); *customDir == "" && dirExists(d) {
			*customDir = d
		}
	}
	if *db == "" {
		return usageError("give --npm-data (NPM's data folder) or --db (the path of NPM's database.sqlite)")
	}
	dbPath, certsDir := cfg.SQLitePath(), filepath.Join(cfg.Nginx.ConfDir, "certs")
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return err
	}
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		return err
	}
	if *dryRun {
		// Import into a throwaway copy so every check runs for real.
		tmp, err := os.MkdirTemp("", "ngmym-import-*")
		if err != nil {
			st.Close()
			return err
		}
		defer os.RemoveAll(tmp)
		snapshot, err := st.Backup(ctx, tmp, 1)
		st.Close()
		if err != nil {
			return err
		}
		if st, err = store.Open(ctx, snapshot); err != nil {
			return err
		}
		certsDir = filepath.Join(tmp, "certs")
	}
	defer st.Close()
	if err := os.MkdirAll(certsDir, 0o750); err != nil {
		return err
	}
	// Certificates and DNS credentials are taken over for renewal, which
	// stores secrets: they are sealed with this installation's master key.
	// A dry run seals with a throwaway key and keeps nothing.
	var box *secrets.Box
	if *dryRun {
		key := make([]byte, 32)
		if _, err := rand.Read(key); err != nil {
			return err
		}
		box, err = secrets.New(key)
	} else {
		keyPath := filepath.Join(cfg.DataDir, "master.key")
		_, statErr := os.Stat(keyPath)
		if box, err = secrets.Load(keyPath); err == nil && statErr != nil {
			matchOwnerOf(cfg.DataDir, keyPath) // created just now, as root
		}
	}
	if err != nil {
		return err
	}
	certs := acme.New(st, box, nil, acme.Options{CertsDir: certsDir, PluginsDir: cfg.PluginsDir}, slog.New(slog.NewTextHandler(io.Discard, nil)))

	rep, err := npmimport.Run(ctx, st, npmimport.Options{
		NPMDatabase: *db, LetsEncryptDir: *leDir, CustomSSLDir: *customDir, CertsDir: certsDir, ACME: certs,
		ReservedPorts: app.ReservedPorts(cfg), Out: os.Stdout,
	})
	if rep != nil {
		rep.Print(os.Stdout)
	}
	if err != nil {
		return err
	}
	if *dryRun {
		fmt.Println("\nDry run: nothing was changed.")
		return nil
	}
	st.Close()
	// Run as root, this must not leave the database unwritable for the
	// service user who owns the data directory.
	if os.Geteuid() == 0 {
		if fi, err := os.Stat(cfg.DataDir); err == nil {
			if owner, ok := fi.Sys().(*syscall.Stat_t); ok {
				for _, f := range []string{dbPath, dbPath + "-wal", dbPath + "-shm"} {
					os.Chown(f, int(owner.Uid), int(owner.Gid))
				}
			}
		}
	}
	fmt.Println("\nNothing is live yet. To load it into nginx, press \"Apply saved configuration\" on the nginx page, or restart ngmym.")
	return nil
}

func backupList(args []string) error {
	cfg, err := loadConfig("ngmym backup list", args, nil)
	if err != nil {
		return err
	}
	files, err := store.ListBackups(cfg.BackupDir())
	if err != nil {
		return err
	}
	if len(files) == 0 {
		fmt.Println("no backups in", cfg.BackupDir(), "(ngmym takes one before each configuration change it applies)")
		return nil
	}
	for _, f := range files {
		fmt.Printf("%s  %s  %d KB\n", f.Name, f.Time.Local().Format("2006-01-02 15:04:05"), f.Size/1024)
	}
	return nil
}

// backupRestore swaps the configuration database for a backup. ngmym must be
// stopped; when it starts again it makes nginx match the restored settings.
func backupRestore(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("ngmym backup restore", flag.ContinueOnError)
	cfg, err := config.Load(fs, args)
	if err != nil {
		return usageError(err.Error())
	}
	if fs.NArg() != 1 {
		return usageError("usage: ngmym backup restore <name | latest>   (see: ngmym backup list)")
	}
	files, err := store.ListBackups(cfg.BackupDir())
	if err != nil {
		return err
	}
	var chosen string
	for _, f := range files {
		if f.Name == fs.Arg(0) || (fs.Arg(0) == "latest" && chosen == "") {
			chosen = f.Path
		}
	}
	if chosen == "" {
		return fmt.Errorf("no backup named %q in %s (see: ngmym backup list)", fs.Arg(0), cfg.BackupDir())
	}
	unlock, err := app.Lock(cfg.LockPath())
	if err != nil {
		return errors.New("ngmym is running; stop it first (systemctl stop ngmym), restore, then start it again")
	}
	defer unlock()
	kept, err := store.Restore(ctx, cfg.SQLitePath(), chosen, cfg.BackupDir())
	if err != nil {
		return err
	}
	fmt.Println("restored", filepath.Base(chosen))
	if kept != "" {
		fmt.Println("the settings that were replaced are kept as", kept)
	}
	fmt.Println("note: user accounts and passwords are now those of the backup (an account deleted or a password\n      changed since then is back as it was); sessions and API tokens were removed, so create tokens anew")
	fmt.Println("start ngmym again: it will make nginx match the restored settings")
	return nil
}

func dirExists(p string) bool {
	fi, err := os.Stat(p)
	return err == nil && fi.IsDir()
}

// matchOwnerOf gives path the owner of ref: a file the importer creates as
// root must stay usable by the service user who owns the data directory.
func matchOwnerOf(ref, path string) {
	if fi, err := os.Stat(ref); err == nil {
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			os.Chown(path, int(st.Uid), int(st.Gid))
		}
	}
}

// adminAccess sets who may reach the admin interface, from the server
// itself. It is the way back in for someone who locked themselves out, and
// the way to open the interface on purpose.
func adminAccess(ctx context.Context, args []string) error {
	const use = "usage: ngmym admin-access private|open\n\n" +
		"  private   only private networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7)\n" +
		"            and this server itself; this resets the \"Private networks\" access list too\n" +
		"  open      any address"
	var mode string
	rest := args
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		mode, rest = args[0], args[1:]
	}
	cfg, err := loadConfig("ngmym admin-access", rest, func(*flag.FlagSet) {})
	if err != nil {
		return err
	}
	if mode != "private" && mode != "open" {
		return usageError(use)
	}
	st, err := store.Open(ctx, cfg.SQLitePath())
	if err != nil {
		return err
	}
	defer st.Close()
	site, ok := st.AdminSite(ctx)
	if !ok {
		return errors.New("the admin interface is not set up yet; run ngmym install first")
	}
	if mode == "open" {
		site.AccessListID, site.Open = nil, true
	} else {
		id, err := st.EnsurePrivateList(ctx)
		if err != nil {
			return err
		}
		// Someone may have edited the list into the thing that locked them
		// out: put its rules back.
		lists, err := st.ListAccessLists(ctx)
		if err != nil {
			return err
		}
		for _, l := range lists {
			if l.ID == id {
				l.Rules = append([]store.AccessRule(nil), store.PrivateNetworks...)
				if _, err := st.SaveAccessList(ctx, l); err != nil {
					return err
				}
			}
		}
		site.AccessListID, site.Open = &id, false
	}
	if err := st.SetAdminSite(ctx, site); err != nil {
		return err
	}
	if mode == "open" {
		fmt.Println("The admin interface will accept any address.")
	} else {
		fmt.Println("The admin interface will accept private networks and this server only.")
	}
	fmt.Println("Restart ngmym for nginx to take the change: sudo systemctl restart ngmym")
	return nil
}

// runUpgrade replaces the installed ngmym with the newest build of a
// channel. From a shell it does the work itself. The two other forms are
// what the web interface uses: --detached starts the work in a systemd unit
// of its own and returns, --worker is that unit's command.
func runUpgrade(ctx context.Context, args []string) error {
	const use = "usage: ngmym upgrade [--channel stable|edge] [--check]\n\n" +
		"  stable   the latest numbered release\n" +
		"  edge     the newest build of main\n\n" +
		"Without --channel, the channel of the installed build. --check only says what is on offer."
	if len(args) == 2 && (args[0] == "--detached" || args[0] == "--worker") {
		channel := args[1]
		if !upgrade.ValidChannel(channel) {
			return usageError(use)
		}
		if args[0] == "--detached" {
			return upgrade.Detach(ctx, channel)
		}
		cfg, err := loadConfig("ngmym upgrade", nil, nil)
		if err != nil {
			return err
		}
		return upgrade.Run(ctx, upgrade.Options{Channel: channel, Current: version, Lite: !analytics.Available, DataDir: cfg.DataDir, NginxBin: cfg.Nginx.Bin, Out: os.Stdout})
	}
	var channel string
	var check bool
	cfg, err := loadConfig("ngmym upgrade", args, func(fs *flag.FlagSet) {
		fs.StringVar(&channel, "channel", upgrade.ChannelOf(version), "stable or edge")
		fs.BoolVar(&check, "check", false, "say what is on offer and change nothing")
	})
	if err != nil {
		return err
	}
	if !upgrade.ValidChannel(channel) {
		return usageError(use)
	}
	if check {
		rel, err := upgrade.Latest(ctx, channel)
		if err != nil {
			return err
		}
		fmt.Printf("installed: %s\n%-9s  %s\n", version, channel+":", rel.Version)
		if upgrade.Newer(version, rel) {
			if upgrade.Packaged() {
				fmt.Println("An upgrade is available: sudo apt update && sudo apt upgrade (or sudo ngmym upgrade)")
			} else {
				fmt.Println("An upgrade is available: sudo ngmym upgrade --channel " + channel)
			}
		} else {
			fmt.Println("Nothing newer on this channel.")
		}
		return nil
	}
	if upgrade.Packaged() && channel != upgrade.Stable {
		return upgrade.ErrPackagedEdge
	}
	if os.Geteuid() != 0 {
		return errors.New("ngmym upgrade must run as root (try: sudo ngmym upgrade)")
	}
	return upgrade.Run(ctx, upgrade.Options{Channel: channel, Current: version, Lite: !analytics.Available, DataDir: cfg.DataDir, NginxBin: cfg.Nginx.Bin, Out: os.Stdout})
}

// runMCP runs the MCP service. ngmym starts it ("ngmym mcp serve ...") and
// supervises it while the service is enabled in the interface.
func runMCP(ctx context.Context, args []string) error {
	const use = "usage: ngmym mcp serve --socket PATH --api unix:PATH|http://HOST:PORT --url https://NAME/mcp [--group GROUP]"
	if len(args) == 0 || args[0] != "serve" {
		return usageError(use)
	}
	fs := flag.NewFlagSet("ngmym mcp serve", flag.ContinueOnError)
	var opt mcpsvc.Options
	fs.StringVar(&opt.Socket, "socket", "", "unix socket nginx connects to")
	fs.StringVar(&opt.Group, "group", "", "group given access to the socket")
	fs.StringVar(&opt.API, "api", "", "ngmym's API")
	fs.StringVar(&opt.PublicURL, "url", "", "the MCP address clients connect to")
	if err := fs.Parse(args[1:]); err != nil {
		return usageError(use)
	}
	opt.Version = version
	opt.Key = os.Getenv(mcpsvc.KeyEnv)
	opt.Log = slog.New(slog.NewTextHandler(os.Stderr, nil))
	return mcpsvc.Serve(ctx, opt)
}
