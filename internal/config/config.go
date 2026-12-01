// Package config loads process configuration. Precedence: flags > env > YAML
// file > defaults. Runtime settings that the UI can edit will live in SQLite
// (phase 2); until then the analytics values here are authoritative.
package config

import (
	"bytes"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"gopkg.in/yaml.v3"
)

const DefaultPath = "/etc/ngmym/ngmym.yaml"

type Config struct {
	DataDir     string    `yaml:"data_dir"`
	RunDir      string    `yaml:"run_dir"`
	Listen      string    `yaml:"listen"`
	SocketGroup string    `yaml:"socket_group"` // nginx worker group that may write to access.sock
	PluginsDir  string    `yaml:"plugins_dir"`  // executable plugins; must be writable by root only
	LogLevel    string    `yaml:"log_level"`
	Analytics   Analytics `yaml:"analytics"`
	Ingest      Ingest    `yaml:"ingest"`
	Nginx       Nginx     `yaml:"nginx"`
}

// Nginx describes how ngmym reaches the nginx it manages. The commands are
// argv lists so the same binary works on bare metal ("nginx -t"), with a
// dedicated user ("sudo -n nginx -t") and against a container
// ("docker exec proxy nginx -t").
type Nginx struct {
	Disable           bool     `yaml:"disable"` // analytics only: never touch nginx
	Bin               string   `yaml:"bin"`
	ConfDir           string   `yaml:"conf_dir"`
	TestCmd           []string `yaml:"test_cmd"`   // default: <bin> -t
	ReloadCmd         []string `yaml:"reload_cmd"` // default: <bin> -s reload
	ProbeAddr         string   `yaml:"probe_addr"`
	ProbeListen       string   `yaml:"probe_listen"` // default: probe_addr; differs when nginx is in another container
	ErrorLog          string   `yaml:"error_log"`
	LogDir            string   `yaml:"log_dir"`
	CacheDir          string   `yaml:"cache_dir"`
	IPv6              *bool    `yaml:"ipv6"`            // default: on when the host has IPv6
	HTTP2Directive    bool     `yaml:"http2_directive"` // nginx >= 1.25.1
	ACMEDefaultServer bool     `yaml:"acme_default_server"`
	// AdminDefaultServer lets the admin interface be the default server of
	// its port, so it answers on any address. Off where another server
	// already claims that default.
	AdminDefaultServer bool `yaml:"admin_default_server"`
	Streams            bool `yaml:"streams"`    // nginx.conf includes <conf_dir>/live/stream.conf inside a stream block
	HTTPPort           int  `yaml:"http_port"`  // default 80
	HTTPSPort          int  `yaml:"https_port"` // default 443
	// Supervise makes ngmym start nginx itself ("<bin> -g 'daemon off;'") and
	// stop when it exits. For containers where ngmym is the entrypoint.
	Supervise  bool     `yaml:"supervise"`
	StartCmd   []string `yaml:"start_cmd"`   // default: <bin>, or <bin> -g "daemon off;" when supervised
	StopCmd    []string `yaml:"stop_cmd"`    // default: <bin> -s quit (not used when supervised)
	RestartCmd []string `yaml:"restart_cmd"` // default: stop, then start
}

type Analytics struct {
	// Disable turns traffic analytics off altogether: no log socket, no
	// analytics database. ngmym then only manages nginx.
	Disable        bool          `yaml:"disable"`
	MemoryLimit    string        `yaml:"memory_limit"`
	Threads        int           `yaml:"threads"` // 0 = max(2, NumCPU/2)
	ReadPool       int           `yaml:"read_pool"`
	RetentionHours int           `yaml:"retention_hours"`
	FlushRows      int           `yaml:"flush_rows"`
	FlushInterval  time.Duration `yaml:"flush_interval"`
	QueryTimeout   time.Duration `yaml:"query_timeout"`
}

type Ingest struct {
	ParseWorkers int `yaml:"parse_workers"` // 0 = min(4, NumCPU)
	RcvBuf       int `yaml:"rcvbuf"`
	RawBuffer    int `yaml:"raw_buffer"` // datagrams queued between recv and parse
	RowBuffer    int `yaml:"row_buffer"` // rows queued between parse and writer
}

func Default() Config {
	return Config{
		DataDir:    "/var/lib/ngmym",
		RunDir:     "/run/ngmym",
		Listen:     "127.0.0.1:8181",
		PluginsDir: "/etc/ngmym/plugins",
		LogLevel:   "info",
		Analytics: Analytics{
			MemoryLimit:    "1GiB",
			ReadPool:       4,
			RetentionHours: 72,
			FlushRows:      10_000,
			FlushInterval:  time.Second,
			QueryTimeout:   15 * time.Second,
		},
		Ingest: Ingest{
			RcvBuf:    8 << 20,
			RawBuffer: 64 << 10,
			RowBuffer: 256 << 10,
		},
		Nginx: Nginx{
			Bin:       "nginx",
			ConfDir:   "/etc/nginx/ngmym",
			ProbeAddr: "127.0.0.1:8182",
			ErrorLog:  "/var/log/nginx/error.log",
			LogDir:    "/var/log/nginx",
			CacheDir:  "/var/cache/nginx-ngmym",
			HTTPPort:  80,
			HTTPSPort: 443,
		},
	}
}

// Load parses args (without the subcommand name) into a Config.
func Load(fset *flag.FlagSet, args []string) (Config, error) {
	cfg := Default()

	path := fset.String("config", "", "config file (default "+DefaultPath+" if present)")
	dataDir := fset.String("data-dir", "", "data directory")
	runDir := fset.String("run-dir", "", "runtime directory for sockets")
	listen := fset.String("listen", "", "admin UI/API listen address")
	group := fset.String("socket-group", "", "group that owns the access log socket")
	level := fset.String("log-level", "", "debug|info|warn|error")
	if err := fset.Parse(args); err != nil {
		return cfg, err
	}

	file, explicit := *path, *path != ""
	if !explicit {
		if v := os.Getenv("NGMYM_CONFIG"); v != "" {
			file, explicit = v, true
		} else {
			file = DefaultPath
		}
	}
	b, err := os.ReadFile(file)
	switch {
	case err == nil:
		dec := yaml.NewDecoder(bytes.NewReader(b))
		dec.KnownFields(true)
		if err := dec.Decode(&cfg); err != nil && !errors.Is(err, io.EOF) {
			return cfg, fmt.Errorf("config %s: %w", file, err)
		}
	case errors.Is(err, fs.ErrNotExist) && !explicit:
	default:
		return cfg, fmt.Errorf("config: %w", err)
	}

	for _, o := range []struct {
		dst  *string
		env  string
		flag string
	}{
		{&cfg.DataDir, "NGMYM_DATA_DIR", *dataDir},
		{&cfg.RunDir, "NGMYM_RUN_DIR", *runDir},
		{&cfg.Listen, "NGMYM_LISTEN", *listen},
		{&cfg.SocketGroup, "NGMYM_SOCKET_GROUP", *group},
		{&cfg.LogLevel, "NGMYM_LOG_LEVEL", *level},
	} {
		if v := os.Getenv(o.env); v != "" {
			*o.dst = v
		}
		if o.flag != "" {
			*o.dst = o.flag
		}
	}
	return cfg, cfg.normalize()
}

func (c *Config) normalize() error {
	if c.Analytics.Threads <= 0 {
		c.Analytics.Threads = max(2, runtime.NumCPU()/2)
	}
	if c.Ingest.ParseWorkers <= 0 {
		c.Ingest.ParseWorkers = min(4, runtime.NumCPU())
	}
	a, i := &c.Analytics, &c.Ingest
	switch {
	case c.DataDir == "" || c.RunDir == "" || c.Listen == "":
		return errors.New("config: data_dir, run_dir and listen must be set")
	case a.RetentionHours < 1:
		return errors.New("config: analytics.retention_hours must be at least 1")
	case a.ReadPool < 1 || a.FlushRows < 1 || a.FlushInterval <= 0 || a.QueryTimeout <= 0:
		return errors.New("config: analytics read_pool, flush_rows, flush_interval and query_timeout must be positive")
	case i.RawBuffer < 1 || i.RowBuffer < 1 || i.RcvBuf < 1:
		return errors.New("config: ingest buffers must be positive")
	}
	n := &c.Nginx
	if !n.Disable {
		if n.Bin == "" || n.ConfDir == "" || n.ProbeAddr == "" {
			return errors.New("config: nginx.bin, nginx.conf_dir and nginx.probe_addr must be set")
		}
		if len(n.TestCmd) == 0 {
			n.TestCmd = []string{n.Bin, "-t"}
		}
		// Supervised, ngmym runs nginx in the foreground as its child. Otherwise
		// these commands start and stop the nginx of the host.
		if len(n.StartCmd) == 0 {
			if n.StartCmd = []string{n.Bin}; n.Supervise {
				n.StartCmd = []string{n.Bin, "-g", "daemon off;"}
			}
		}
		if len(n.StopCmd) == 0 {
			n.StopCmd = []string{n.Bin, "-s", "quit"}
		}
		if len(n.ReloadCmd) == 0 {
			n.ReloadCmd = []string{n.Bin, "-s", "reload"}
		}
		if n.IPv6 == nil {
			b, err := os.ReadFile("/proc/net/if_inet6")
			v6 := err == nil && len(bytes.TrimSpace(b)) > 0
			n.IPv6 = &v6
		}
	}
	return nil
}

func (c Config) AccessSocket() string { return filepath.Join(c.RunDir, "access.sock") }
func (c Config) DuckDBPath() string   { return filepath.Join(c.DataDir, "analytics.duckdb") }
func (c Config) LockPath() string     { return filepath.Join(c.DataDir, ".lock") }
func (c Config) SQLitePath() string   { return filepath.Join(c.DataDir, "config.db") }
func (c Config) BackupDir() string    { return filepath.Join(c.DataDir, "backups") }
