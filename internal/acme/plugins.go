package acme

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/challenge/dns01"
	"github.com/go-acme/lego/v4/providers/dns/httpreq"
	"github.com/go-acme/lego/v4/providers/dns/route53"
)

// A DNS provider is a plugin: a type with a set of configuration fields and
// a way to publish and remove the TXT record of a DNS-01 challenge. There
// are three ways to get one:
//
//   - compiled in: call RegisterDNSPlugin from an init function (route53 and
//     webhook below are written exactly that way);
//   - an executable in <plugins dir>/dns/ with a JSON manifest beside it,
//     which needs no rebuild of ngmym (see LoadExecPlugins);
//   - the built-in "webhook" type, which calls an HTTP service you run.
//
// Users then create any number of named credentials of a type.

// Field describes one configuration value of a plugin. The UI builds its
// form from these; values are stored encrypted.
type Field struct {
	Name     string `json:"name"` // lowercase key, e.g. "access_key_id"
	Label    string `json:"label"`
	Help     string `json:"help,omitempty"`
	Secret   bool   `json:"secret,omitempty"`
	Required bool   `json:"required,omitempty"`
}

// DNSPlugin is one provider type.
type DNSPlugin struct {
	Type        string  `json:"type"`
	Label       string  `json:"label"`
	Description string  `json:"description,omitempty"`
	Source      string  `json:"source"` // "builtin" or "exec"
	Fields      []Field `json:"fields"`
	// New builds the provider from a credential's decrypted values.
	New func(cfg map[string]string) (challenge.Provider, error) `json:"-"`
}

var (
	nameRE = regexp.MustCompile(`^[a-z][a-z0-9_-]{0,39}$`)
	keyRE  = regexp.MustCompile(`^[a-z][a-z0-9_]{0,39}$`)
)

var (
	builtinMu      sync.RWMutex
	builtinPlugins = map[string]DNSPlugin{}
)

// RegisterDNSPlugin adds a compiled-in provider type. It panics on a bad
// definition, since that is a programming error caught at startup.
func RegisterDNSPlugin(p DNSPlugin) {
	if err := p.check(); err != nil {
		panic("acme: " + err.Error())
	}
	builtinMu.Lock()
	defer builtinMu.Unlock()
	if _, dup := builtinPlugins[p.Type]; dup {
		panic("acme: DNS plugin " + p.Type + " registered twice")
	}
	p.Source = "builtin"
	builtinPlugins[p.Type] = p
}

func (p DNSPlugin) check() error {
	if !nameRE.MatchString(p.Type) || p.Label == "" || p.New == nil {
		return fmt.Errorf("DNS plugin %q needs a lowercase type, a label and a constructor", p.Type)
	}
	seen := map[string]bool{}
	for _, f := range p.Fields {
		if !keyRE.MatchString(f.Name) || seen[f.Name] {
			return fmt.Errorf("DNS plugin %q has an invalid or duplicate field %q", p.Type, f.Name)
		}
		seen[f.Name] = true
	}
	return nil
}

// Validate checks a credential's values against the plugin's fields:
// unknown keys are refused and required ones must be present.
func (p DNSPlugin) Validate(cfg map[string]string) error {
	known := map[string]Field{}
	for _, f := range p.Fields {
		known[f.Name] = f
	}
	for k, v := range cfg {
		if _, ok := known[k]; !ok {
			return fmt.Errorf("%w: %s has no field %q", ErrBadRequest, p.Type, k)
		}
		if len(v) > 8192 || strings.ContainsRune(v, 0) {
			return fmt.Errorf("%w: field %q is too long or contains a NUL byte", ErrBadRequest, k)
		}
	}
	for _, f := range p.Fields {
		if f.Required && cfg[f.Name] == "" {
			return fmt.Errorf("%w: field %q is required", ErrBadRequest, f.Name)
		}
	}
	return nil
}

// Registry is the set of provider types available to one Manager: the
// compiled-in ones plus the executables found in the plugins directory.
type Registry struct {
	mu      sync.RWMutex
	dir     string
	plugins map[string]DNSPlugin
	loadErr []string
}

// NewRegistry loads the plugins directory (which may not exist).
func NewRegistry(pluginsDir string) *Registry {
	r := &Registry{dir: pluginsDir}
	r.Reload()
	return r
}

// Reload rereads the plugins directory, so a newly installed plugin shows up
// without a restart. It returns one message per plugin that was skipped.
func (r *Registry) Reload() []string {
	plugins := map[string]DNSPlugin{}
	builtinMu.RLock()
	for k, v := range builtinPlugins {
		plugins[k] = v
	}
	builtinMu.RUnlock()
	var problems []string
	if r.dir != "" {
		found, errs := LoadExecPlugins(filepath.Join(r.dir, "dns"))
		problems = errs
		for _, p := range found {
			if _, clash := plugins[p.Type]; clash {
				problems = append(problems, fmt.Sprintf("%s: the type name is already taken", p.Type))
				continue
			}
			plugins[p.Type] = p
		}
	}
	r.mu.Lock()
	r.plugins, r.loadErr = plugins, problems
	r.mu.Unlock()
	return problems
}

func (r *Registry) Get(typ string) (DNSPlugin, bool) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	p, ok := r.plugins[typ]
	return p, ok
}

// List returns the provider types sorted by label.
func (r *Registry) List() []DNSPlugin {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]DNSPlugin, 0, len(r.plugins))
	for _, p := range r.plugins {
		out = append(out, p)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Label < out[j].Label })
	return out
}

// Problems lists the plugins that were found but not loaded, and why.
func (r *Registry) Problems() []string {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return append([]string{}, r.loadErr...)
}

// ---- compiled-in plugins ----

func init() {
	RegisterDNSPlugin(DNSPlugin{
		Type:        "route53",
		Label:       "AWS Route 53",
		Description: "Leave both keys empty to use the AWS credentials of the host (instance role, environment).",
		Fields: []Field{
			{Name: "access_key_id", Label: "Access key ID"},
			{Name: "secret_access_key", Label: "Secret access key", Secret: true},
			{Name: "region", Label: "Region", Help: "Optional. Route 53 is global; us-east-1 is used when empty."},
			{Name: "hosted_zone_id", Label: "Hosted zone ID", Help: "Optional. Found from the domain when empty."},
		},
		New: func(cfg map[string]string) (challenge.Provider, error) {
			if (cfg["access_key_id"] == "") != (cfg["secret_access_key"] == "") {
				return nil, errors.New("give both access_key_id and secret_access_key, or neither")
			}
			c := route53.NewDefaultConfig()
			c.AccessKeyID, c.SecretAccessKey, c.HostedZoneID = cfg["access_key_id"], cfg["secret_access_key"], cfg["hosted_zone_id"]
			if c.Region = cfg["region"]; c.Region == "" {
				c.Region = "us-east-1"
			}
			// The values go into the provider's own config, never into the
			// process environment.
			return route53.NewDNSProviderConfig(c)
		},
	})

	RegisterDNSPlugin(DNSPlugin{
		Type:  "webhook",
		Label: "Webhook (HTTP service)",
		Description: "ngmym sends POST <endpoint>/present and POST <endpoint>/cleanup with the JSON body " +
			`{"fqdn":"_acme-challenge.example.com.","value":"..."}. Your service creates and removes that TXT record.`,
		Fields: []Field{
			{Name: "endpoint", Label: "Endpoint URL", Required: true, Help: "https://dns-hook.internal.example"},
			{Name: "username", Label: "Username", Help: "Optional HTTP basic authentication."},
			{Name: "password", Label: "Password", Secret: true},
		},
		New: func(cfg map[string]string) (challenge.Provider, error) {
			u, err := url.Parse(cfg["endpoint"])
			if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
				return nil, errors.New("endpoint must be an http or https URL")
			}
			c := httpreq.NewDefaultConfig()
			c.Endpoint, c.Username, c.Password = u, cfg["username"], cfg["password"]
			return httpreq.NewDNSProviderConfig(c)
		},
	})
}

// ---- executable plugins ----

// execManifest is the JSON file that describes an executable plugin:
//
//	{
//	  "type": "mydns",
//	  "label": "My DNS service",
//	  "command": "mydns.sh",
//	  "timeout_seconds": 120,
//	  "propagation_seconds": 30,
//	  "fields": [{"name": "api_token", "label": "API token", "secret": true, "required": true}]
//	}
type execManifest struct {
	Type               string  `json:"type"`
	Label              string  `json:"label"`
	Description        string  `json:"description"`
	Command            string  `json:"command"`
	TimeoutSeconds     int     `json:"timeout_seconds"`
	PropagationSeconds int     `json:"propagation_seconds"`
	Fields             []Field `json:"fields"`
}

// LoadExecPlugins reads every *.json manifest in dir. A plugin's command
// must be a file in that same directory. The directory is the trust
// boundary: whoever can write to it can run code as the ngmym user, so the
// directory and the command must not be writable by group or others.
func LoadExecPlugins(dir string) (plugins []DNSPlugin, problems []string) {
	manifests, _ := filepath.Glob(filepath.Join(dir, "*.json"))
	sort.Strings(manifests)
	if len(manifests) == 0 {
		return nil, nil
	}
	if fi, err := os.Stat(dir); err != nil || fi.Mode().Perm()&0o022 != 0 {
		return nil, []string{dir + ": the plugins directory must not be writable by group or others; no plugin loaded"}
	}
	for _, path := range manifests {
		p, err := loadExecPlugin(dir, path)
		if err != nil {
			problems = append(problems, fmt.Sprintf("%s: %v", filepath.Base(path), err))
			continue
		}
		plugins = append(plugins, p)
	}
	return plugins, problems
}

func loadExecPlugin(dir, manifestPath string) (DNSPlugin, error) {
	raw, err := os.ReadFile(manifestPath)
	if err != nil {
		return DNSPlugin{}, err
	}
	var m execManifest
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&m); err != nil {
		return DNSPlugin{}, fmt.Errorf("invalid manifest: %w", err)
	}
	if m.Command == "" || m.Command != filepath.Base(m.Command) {
		return DNSPlugin{}, errors.New(`"command" must name a file in the plugins directory, without a path`)
	}
	command := filepath.Join(dir, m.Command)
	fi, err := os.Lstat(command)
	switch {
	case err != nil:
		return DNSPlugin{}, fmt.Errorf("command: %w", err)
	case !fi.Mode().IsRegular():
		return DNSPlugin{}, errors.New("command must be a regular file (not a symlink)")
	case fi.Mode().Perm()&0o111 == 0:
		return DNSPlugin{}, errors.New("command is not executable")
	case fi.Mode().Perm()&0o022 != 0:
		return DNSPlugin{}, errors.New("command must not be writable by group or others")
	}
	timeout := time.Duration(m.TimeoutSeconds) * time.Second
	if timeout <= 0 || timeout > 15*time.Minute {
		timeout = 2 * time.Minute
	}
	if m.PropagationSeconds < 0 || m.PropagationSeconds > 3600 {
		return DNSPlugin{}, errors.New("propagation_seconds must be between 0 and 3600")
	}
	p := DNSPlugin{
		Type: m.Type, Label: m.Label, Description: m.Description, Source: "exec", Fields: m.Fields,
		New: func(cfg map[string]string) (challenge.Provider, error) {
			return &execProvider{command: command, cfg: cfg, timeout: timeout,
				propagation: time.Duration(m.PropagationSeconds) * time.Second}, nil
		},
	}
	if p.Fields == nil {
		p.Fields = []Field{}
	}
	return p, p.check()
}

// execProvider runs the plugin as
//
//	<command> present <fqdn> <value>
//	<command> cleanup <fqdn> <value>
//
// where fqdn is the record name with a trailing dot. The credential's values
// arrive as environment variables named NGMYM_<FIELD> in upper case; the rest
// of ngmym's environment is not passed on. A non-zero exit fails the
// challenge, and its output becomes the error shown for the certificate.
type execProvider struct {
	command     string
	cfg         map[string]string
	timeout     time.Duration
	propagation time.Duration
}

func (e *execProvider) run(action, domain, keyAuth string) error {
	info := dns01.GetChallengeInfo(domain, keyAuth)
	ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, e.command, action, info.EffectiveFQDN, info.Value)
	cmd.Dir = filepath.Dir(e.command)
	cmd.Env = []string{"PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin", "NGMYM_DOMAIN=" + domain}
	for k, v := range e.cfg {
		cmd.Env = append(cmd.Env, "NGMYM_"+strings.ToUpper(k)+"="+v)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		msg := strings.TrimSpace(string(out))
		if len(msg) > 1000 {
			msg = msg[len(msg)-1000:]
		}
		return fmt.Errorf("plugin %s %s failed: %v: %s", filepath.Base(e.command), action, err, msg)
	}
	return nil
}

func (e *execProvider) Present(domain, token, keyAuth string) error {
	if err := e.run("present", domain, keyAuth); err != nil {
		return err
	}
	// Give slow providers time before the record is looked up.
	time.Sleep(e.propagation)
	return nil
}

func (e *execProvider) CleanUp(domain, token, keyAuth string) error {
	return e.run("cleanup", domain, keyAuth)
}
