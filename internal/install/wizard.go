package install

import (
	"bufio"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"golang.org/x/term"

	"gopkg.in/yaml.v3"

	"github.com/mycollablab/ngmym/internal/analytics"
	"github.com/mycollablab/ngmym/internal/app"
	"github.com/mycollablab/ngmym/internal/config"
	"github.com/mycollablab/ngmym/internal/selfsigned"
	"github.com/mycollablab/ngmym/internal/store"
	"github.com/mycollablab/ngmym/internal/validate"
)

// The wizard asks for the three things the installer cannot detect: the name
// and port the admin interface is reached at, and the administrator's
// account. Every answer has a flag, so "--yes" installs without questions.

// ask prints a question with its default and returns the answer.
func (in *installer) ask(question, def string) (string, error) {
	if def != "" {
		fmt.Fprintf(in.opt.Out, "%s [%s]: ", question, def)
	} else {
		fmt.Fprintf(in.opt.Out, "%s: ", question)
	}
	line, err := in.readLine()
	if errors.Is(err, ErrCancelled) {
		return "", err
	}
	if err != nil && line == "" {
		return "", errors.New("no answer (input ended); run with --yes and flags to install without questions")
	}
	if line = strings.TrimSpace(line); line == "" {
		return def, nil
	}
	return line, nil
}

// askSecret reads a password without showing it when typed at a terminal.
func (in *installer) askSecret(question string) (string, error) {
	fmt.Fprintf(in.opt.Out, "%s: ", question)
	if f, ok := in.opt.In.(*os.File); ok && term.IsTerminal(int(f.Fd())) {
		// The terminal stops echoing while the password is typed. If the
		// wait is interrupted, it must be put back, or the shell that
		// follows shows nothing of what is typed.
		fd := int(f.Fd())
		saved, _ := term.GetState(fd)
		secret, err := in.await(func() (string, error) {
			b, err := term.ReadPassword(fd)
			return string(b), err
		})
		if errors.Is(err, ErrCancelled) && saved != nil {
			term.Restore(fd, saved)
		}
		fmt.Fprintln(in.opt.Out)
		return secret, err
	}
	line, err := in.readLine()
	if errors.Is(err, ErrCancelled) {
		return "", err
	}
	if err != nil && line == "" {
		return "", errors.New("no answer (input ended)")
	}
	return strings.TrimRight(line, "\r\n"), nil
}

// defaultName is the name offered for the admin interface: the machine's
// full host name if it has one, otherwise its first address.
func defaultName(ctx context.Context) string {
	if out, err := run(ctx, "hostname", "-f"); err == nil {
		if name, err := validate.ServerName(strings.TrimSpace(out)); err == nil && strings.Contains(name, ".") {
			return name
		}
	}
	for _, ip := range selfsigned.LocalIPs() {
		if v4 := ip.To4(); v4 != nil && !ip.IsLoopback() {
			return v4.String()
		}
	}
	return "localhost"
}

// existingUsers reports whether the data directory already has accounts
// (a re-run of the installer), without creating a database.
func (in *installer) existingUsers() bool {
	path := filepath.Join(in.opt.DataDir, "config.db")
	if !fileExists(path) {
		return false
	}
	st, err := store.Open(in.ctx, path)
	if err != nil {
		return false
	}
	defer st.Close()
	n, _ := st.CountUsers(in.ctx)
	if a, ok := st.AdminSite(in.ctx); ok {
		// A re-run offers what was chosen before.
		if in.opt.FQDN == "" {
			in.opt.FQDN = a.FQDN
		}
		if in.opt.Port == 0 {
			in.opt.Port = a.Port
		}
	}
	return n > 0
}

// checkSite validates the name and port and works out whether the admin
// interface can be the default server of its port.
func (in *installer) checkSite() error {
	name, err := validate.ServerName(in.opt.FQDN)
	if err != nil {
		return fmt.Errorf("%q is not a host name or IP address", in.opt.FQDN)
	}
	in.opt.FQDN = name
	port := in.opt.Port
	if port < 1 || port > 65535 {
		return fmt.Errorf("port %d is not between 1 and 65535", port)
	}
	d := config.Default()
	reserved := map[int]string{d.Nginx.HTTPPort: "plain HTTP and certificate challenges"}
	for what, addr := range map[string]string{"ngmym's internal listener": in.opt.Listen, "ngmym's nginx probe": d.Nginx.ProbeAddr} {
		if _, p, err := net.SplitHostPort(addr); err == nil {
			if n, err := strconv.Atoi(p); err == nil {
				reserved[n] = what
			}
		}
	}
	if what, ok := reserved[port]; ok {
		return fmt.Errorf("port %d is taken by %s; choose another", port, what)
	}
	// nginx can share a port it already listens on. A port nginx does not
	// have must be free, or nginx could not open it.
	if !in.f.ListenPorts[port] && !in.adminSiteExists && !portFree(in.ctx, port) {
		return fmt.Errorf("port %d is in use by another program", port)
	}
	in.adminDefault = in.f.DefaultServers[port] == ""
	return nil
}

// wizard asks the questions that were not answered by flags.
func (in *installer) wizard() error {
	o := &in.opt
	hasUsers := in.existingUsers()
	if o.Port == 0 {
		o.Port = 443
	}
	if o.FQDN == "" {
		o.FQDN = defaultName(in.ctx)
	}
	if err := in.decideAnalytics(); err != nil {
		return err
	}
	if o.Yes {
		// No questions. Without an email there is no account to create; a
		// setup token is printed instead.
		in.createAdmin = !hasUsers && o.AdminEmail != ""
		if in.createAdmin && o.AdminPassword == "" {
			o.AdminPassword, in.generated = randomPassword(), true
		}
		return in.checkSite()
	}

	in.say("\nA few questions. Press Enter to accept the value in brackets.\n")
	in.say("ngmym's admin interface is served over HTTPS only. Enter the name people will")
	in.say("type to reach this server. It also works by IP address.")
	for {
		name, err := in.ask("Server name (FQDN)", o.FQDN)
		if err != nil {
			return err
		}
		portText, err := in.ask("HTTPS port", strconv.Itoa(o.Port))
		if err != nil {
			return err
		}
		port, convErr := strconv.Atoi(portText)
		if convErr != nil {
			in.say("  %q is not a port number.\n", portText)
			continue
		}
		o.FQDN, o.Port = name, port
		if err := in.checkSite(); err != nil {
			in.say("  %v\n", err)
			continue
		}
		break
	}

	if err := in.askAnalytics(); err != nil {
		return err
	}
	if hasUsers {
		in.say("\nAn administrator account already exists; it is left as it is.")
		return nil
	}
	in.say("\nThe administrator account, used to sign in to the admin interface.")
	for {
		email, err := in.ask("Email", o.AdminEmail)
		if err != nil {
			return err
		}
		if _, err := validate.Email(email); err != nil {
			in.say("  That is not a valid email address.\n")
			continue
		}
		o.AdminEmail = email
		break
	}
	for {
		first, err := in.askSecret("Password (at least 10 characters)")
		if err != nil {
			return err
		}
		if err := validate.Password(first); err != nil {
			in.say("  %v.\n", err)
			continue
		}
		second, err := in.askSecret("Password again")
		if err != nil {
			return err
		}
		if first != second {
			in.say("  The two passwords differ.\n")
			continue
		}
		o.AdminPassword = first
		break
	}
	in.createAdmin = true
	return nil
}

func (in *installer) site() store.AdminSite {
	return store.AdminSite{FQDN: in.opt.FQDN, Port: in.opt.Port}
}

func (in *installer) adminCertDir() string { return filepath.Join(in.opt.ConfDir, "certs", "admin") }

// siteURL is the address to open, by name.
func (in *installer) siteURL(host string) string {
	if ip := net.ParseIP(host); ip != nil && ip.To4() == nil {
		host = "[" + host + "]"
	}
	if in.opt.Port == 443 {
		return "https://" + host + "/"
	}
	return "https://" + host + ":" + strconv.Itoa(in.opt.Port) + "/"
}

// stepAdminSite records where the admin interface is published and makes its
// self-signed certificate. It runs before the first nginx generation is
// rendered, which includes the admin interface's server block.
func (in *installer) stepAdminSite() error {
	st, err := store.Open(in.ctx, filepath.Join(in.opt.DataDir, "config.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	site := in.site()
	if old, ok := st.AdminSite(in.ctx); ok {
		site.CertificateID = old.CertificateID // keep a certificate assigned later
		site.AccessListID, site.Open = old.AccessListID, old.Open
	}
	// Who may reach it: private networks unless told otherwise. A re-run
	// without the flag keeps what is set.
	switch in.opt.AdminAccess {
	case "open":
		site.AccessListID, site.Open = nil, true
	case "private":
		site.AccessListID, site.Open = nil, false
	}
	if err := st.SetAdminSite(in.ctx, site); err != nil {
		return err
	}
	if err := st.EnsureAdminAccess(in.ctx); err != nil {
		return err
	}
	changed, err := selfsigned.Ensure(in.adminCertDir(), in.opt.FQDN, time.Now())
	if err != nil {
		return fmt.Errorf("self-signed certificate: %w", err)
	}
	if changed {
		in.say("  created a self-signed certificate for %s", in.opt.FQDN)
	}
	return nil
}

// verifyHTTPS requests the admin interface the way a browser will: over TLS
// on the chosen port, through nginx. What nginx presents must be a
// certificate ngmym gave it: the self-signed one made for the name, or one
// an administrator assigned to the admin interface later (a re-run, such as
// an upgrade, finds that one in place). Whether an assigned certificate is
// trusted, current and right for the name is the administrator's business
// and shows in their browser; it must not stop an upgrade.
func (in *installer) verifyHTTPS() error {
	ours := map[[32]byte]bool{}
	files, _ := filepath.Glob(filepath.Join(in.opt.ConfDir, "certs", "*", "fullchain.pem"))
	for _, f := range append(files, filepath.Join(in.adminCertDir(), "fullchain.pem")) {
		raw, err := os.ReadFile(f)
		if err != nil {
			continue
		}
		if block, _ := pem.Decode(raw); block != nil {
			ours[sha256.Sum256(block.Bytes)] = true // the first block is the certificate itself
		}
	}
	if len(ours) == 0 {
		return errors.New("no certificate found for the admin interface")
	}
	presented := func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 || !ours[sha256.Sum256(raw[0])] {
			return errors.New("nginx presents a certificate that ngmym did not give it; another site may be answering on this port")
		}
		return nil
	}
	addr := net.JoinHostPort("127.0.0.1", strconv.Itoa(in.opt.Port))
	client := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{
		// The chain is not checked against a trust store; the certificate
		// must be one of ours, byte for byte.
		TLSClientConfig: &tls.Config{InsecureSkipVerify: true, VerifyPeerCertificate: presented, ServerName: in.opt.FQDN},
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, network, addr)
		},
		DisableKeepAlives: true,
	}}
	deadline := time.Now().Add(10 * time.Second)
	for {
		req, _ := http.NewRequestWithContext(in.ctx, http.MethodGet, in.siteURL(in.opt.FQDN)+"healthz", nil)
		resp, err := client.Do(req)
		if err == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				return nil
			}
			err = fmt.Errorf("HTTP %d", resp.StatusCode)
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the admin interface does not answer over HTTPS on port %d: %w", in.opt.Port, err)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

// newReader gives the installer one buffered reader for all its questions;
// several readers on the same input would each swallow part of it.
func newReader(o Options) *bufio.Reader { return bufio.NewReader(o.In) }

// portFree reports whether nginx will be able to listen on port. A port is
// also fine when nginx itself holds it: nginx keeps a listener open for a
// moment after a reload removed it, and reuses it either way.
func portFree(ctx context.Context, port int) bool {
	addr := ":" + strconv.Itoa(port)
	for deadline := time.Now().Add(3 * time.Second); ; time.Sleep(200 * time.Millisecond) {
		if ln, err := net.Listen("tcp", addr); err == nil {
			ln.Close()
			return true
		}
		if time.Now().After(deadline) {
			break
		}
	}
	out, err := run(ctx, "ss", "-H", "-ltnp", "sport", "=", addr)
	return err == nil && strings.Contains(out, `"nginx"`)
}

// decideAnalytics settles what can be settled without asking: whether this
// machine can run the analytics database at all, a flag, or what an earlier
// run chose. What is left open, askAnalytics asks.
func (in *installer) decideAnalytics() error {
	o := &in.opt
	in.analytics = true
	switch strings.ToLower(o.Analytics) {
	case "":
	case "yes", "true", "on":
		in.analyticsChosen = true
	case "no", "false", "off":
		in.analytics, in.analyticsChosen, in.analyticsWhy = false, true, "switched off with --analytics no"
	default:
		return fmt.Errorf("--analytics takes yes or no, not %q", o.Analytics)
	}
	if !analytics.Available {
		if in.analytics && in.analyticsChosen {
			in.say("note: --analytics yes cannot be honoured: this build of ngmym does not include analytics")
		}
		in.analytics, in.analyticsChosen, in.analyticsWhy = false, true, "this is the build of ngmym without analytics (for CPUs without AVX)"
		return nil
	}
	// The analytics database (DuckDB) needs a CPU with AVX. Without it,
	// asking would be pointless and saying yes would not help.
	if !app.HasAVX() {
		if in.analytics && in.analyticsChosen {
			in.say("note: --analytics yes cannot be honoured: this CPU does not support AVX, which the analytics database needs")
		}
		in.analytics, in.analyticsChosen, in.analyticsWhy = false, true, "this CPU does not support AVX, which the analytics database needs"
		return nil
	}
	// A re-run without a flag keeps what the configuration file says.
	if !in.analyticsChosen {
		if b, err := os.ReadFile(configPath); err == nil {
			var cur struct {
				Analytics struct {
					Disable bool `yaml:"disable"`
				} `yaml:"analytics"`
			}
			if yaml.Unmarshal(b, &cur) == nil {
				in.analyticsInherited = true
				if cur.Analytics.Disable {
					in.analytics, in.analyticsWhy = false, "switched off in "+configPath
				}
			}
		}
	}
	return nil
}

// askAnalytics asks the one question about analytics, when nothing has
// answered it yet.
func (in *installer) askAnalytics() error {
	if in.analyticsChosen || in.analyticsInherited {
		if !in.analytics {
			in.say("\nTraffic analytics will be off: %s.", in.analyticsWhy)
		}
		return nil
	}
	in.say("\nngmym can record every request nginx serves and show traffic, errors, response")
	in.say("times and a request log. That uses an analytics database on this server (disk")
	in.say("for a few days of requests, some memory). Without it ngmym only manages nginx.")
	for {
		answer, err := in.ask("Record traffic analytics? (yes/no)", "yes")
		if err != nil {
			return err
		}
		switch strings.ToLower(answer) {
		case "y", "yes":
			in.analyticsChosen = true
			return nil
		case "n", "no":
			in.analytics, in.analyticsChosen, in.analyticsWhy = false, true, "you chose not to record analytics"
			return nil
		}
		in.say("  Please answer yes or no.\n")
	}
}

// ErrCancelled is returned when the installation is interrupted (Ctrl+C)
// while it waits for an answer.
var ErrCancelled = errors.New("cancelled")

// await runs a read that blocks on the terminal, and gives up when the
// installation is interrupted. A read from a terminal cannot be woken, so it
// is left behind in its goroutine; the program is about to end anyway.
func (in *installer) await(read func() (string, error)) (string, error) {
	type result struct {
		s   string
		err error
	}
	done := make(chan result, 1)
	go func() {
		s, err := read()
		done <- result{s, err}
	}()
	select {
	case r := <-done:
		return r.s, r.err
	case <-in.ctx.Done():
		return "", ErrCancelled
	}
}

// readLine reads one line of input, or returns ErrCancelled on Ctrl+C.
func (in *installer) readLine() (string, error) {
	return in.await(func() (string, error) { return in.reader.ReadString('\n') })
}
