package bots

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/mycollablab/ngmym/internal/nginx"
)

// Crawler is an operator of crawlers that publishes the networks they use.
// A request whose User-Agent matches Pattern is that operator's crawler only
// if it comes from one of those networks.
type Crawler struct {
	Name    string   // short, lower case: the value nginx compares
	Label   string   // for people
	Pattern string   // case-insensitive regular expression on the User-Agent
	URLs    []string // JSON lists in the format Google introduced
}

// DefaultCrawlers are the operators whose networks ngmym checks.
var DefaultCrawlers = []Crawler{
	{Name: "google", Label: "Google", Pattern: `googlebot|google-inspectiontool|googleother|adsbot-google|storebot-google|mediapartners-google|google-extended`,
		URLs: []string{
			"https://developers.google.com/static/crawling/ipranges/common-crawlers.json",
			"https://developers.google.com/static/crawling/ipranges/special-crawlers.json",
		}},
	{Name: "bing", Label: "Bing", Pattern: `bingbot|adidxbot|bingpreview|msnbot`,
		URLs: []string{"https://www.bing.com/toolbox/bingbot.json"}},
	{Name: "apple", Label: "Apple", Pattern: `applebot`,
		URLs: []string{"https://search.developer.apple.com/applebot.json"}},
	{Name: "duckduckgo", Label: "DuckDuckGo", Pattern: `duckduckbot|duckassistbot`,
		URLs: []string{"https://duckduckgo.com/duckduckbot.json"}},
	{Name: "openai", Label: "OpenAI", Pattern: `gptbot|oai-searchbot|chatgpt-user`,
		URLs: []string{"https://openai.com/gptbot.json", "https://openai.com/searchbot.json", "https://openai.com/chatgpt-user.json"}},
	{Name: "perplexity", Label: "Perplexity", Pattern: `perplexitybot|perplexity-user`,
		URLs: []string{"https://www.perplexity.ai/perplexitybot.json", "https://www.perplexity.ai/perplexity-user.json"}},
}

// CrawlerStatus says how fresh one operator's networks are.
type CrawlerStatus struct {
	Name     string    `json:"name"`
	Label    string    `json:"label"`
	Networks int       `json:"networks"`
	Updated  time.Time `json:"updated,omitzero"` // last successful download
	Checked  time.Time `json:"checked,omitzero"` // last attempt
	Error    string    `json:"error,omitempty"`
}

type crawlerState struct {
	nets   map[string][]netip.Prefix
	status map[string]CrawlerStatus
}

// crawlerRefresh is how often the networks are downloaded again, and
// crawlerRetry how soon after a failure.
const (
	crawlerRefresh = 24 * time.Hour
	crawlerRetry   = time.Hour
)

// refreshCrawlers downloads the networks of operators that are due (all of
// them when force is set), while some host uses bot protection. It reports
// whether anything changed.
func (m *Manager) refreshCrawlers(ctx context.Context, force bool) bool {
	m.mu.Lock()
	active := m.active
	due := []Crawler{}
	now := m.opt.Now()
	for _, c := range m.opt.Crawlers {
		st := m.crawlers.status[c.Name]
		wait := crawlerRefresh
		if st.Error != "" {
			wait = crawlerRetry
		}
		if force && st.Checked.Before(now.Add(-time.Minute)) || now.Sub(st.Checked) >= wait {
			due = append(due, c)
		}
	}
	m.mu.Unlock()
	if !active || len(due) == 0 {
		return false
	}
	changed := false
	for _, c := range due {
		nets, err := m.fetchCrawler(ctx, c)
		if ctx.Err() != nil {
			return changed
		}
		m.mu.Lock()
		if m.crawlers.status == nil {
			m.crawlers.status = map[string]CrawlerStatus{}
		}
		if m.crawlers.nets == nil {
			m.crawlers.nets = map[string][]netip.Prefix{}
		}
		st := m.crawlers.status[c.Name]
		st.Checked = m.opt.Now()
		if err != nil {
			// Keep the networks from the last good download.
			st.Error = err.Error()
			m.log.Warn("bot protection: cannot download crawler networks", "crawler", c.Name, "err", err)
		} else {
			st.Error, st.Updated = "", st.Checked
			if !slices.Equal(m.crawlers.nets[c.Name], nets) {
				m.crawlers.nets[c.Name] = nets
				changed = true
			}
		}
		m.crawlers.status[c.Name] = st
		m.mu.Unlock()
	}
	m.saveState()
	return changed
}

// fetchCrawler downloads and merges all lists of one operator. All of them
// must succeed: half a list would make real crawlers look false.
func (m *Manager) fetchCrawler(ctx context.Context, c Crawler) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, u := range c.URLs {
		nets, err := m.fetchList(ctx, u)
		if err != nil {
			return nil, err
		}
		out = append(out, nets...)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("the lists of %s name no networks", c.Label)
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out), nil
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func (m *Manager) fetchList(ctx context.Context, url string) ([]netip.Prefix, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ngmym (crawler verification)")
	resp, err := m.opt.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s: %s", url, resp.Status)
	}
	return parseCrawlerList(io.LimitReader(resp.Body, 8<<20))
}

// parseCrawlerList reads {"prefixes":[{"ipv4Prefix":"..."},{"ipv6Prefix":"..."}]}.
func parseCrawlerList(r io.Reader) ([]netip.Prefix, error) {
	var doc struct {
		Prefixes []struct {
			V4 string `json:"ipv4Prefix"`
			V6 string `json:"ipv6Prefix"`
		} `json:"prefixes"`
	}
	if err := json.NewDecoder(r).Decode(&doc); err != nil {
		return nil, fmt.Errorf("not a list of networks: %w", err)
	}
	var out []netip.Prefix
	for _, p := range doc.Prefixes {
		for _, s := range []string{p.V4, p.V6} {
			if s == "" {
				continue
			}
			pfx, err := netip.ParsePrefix(strings.TrimSpace(s))
			if err != nil {
				return nil, fmt.Errorf("bad network %q", s)
			}
			// A list that claims a huge share of the internet is broken or
			// hostile: it would make anyone a verified crawler.
			if pfx.Addr().Is4() && pfx.Bits() < 8 || pfx.Addr().Is6() && pfx.Bits() < 19 {
				return nil, fmt.Errorf("network %s is too large to belong to a crawler", s)
			}
			out = append(out, pfx.Masked())
		}
	}
	return out, nil
}

// writeCrawlerLists writes the claims (only for operators whose networks are
// known, so a failed download never blocks real crawlers) and the networks.
func (m *Manager) writeCrawlerLists() bool {
	m.mu.Lock()
	var claims, nets strings.Builder
	claims.WriteString("# Crawler operators whose networks ngmym knows. Managed by ngmym.\n")
	nets.WriteString("# Networks of verified crawlers. Managed by ngmym.\n")
	seen := map[netip.Prefix]bool{}
	for _, c := range m.opt.Crawlers {
		list := m.crawlers.nets[c.Name]
		if len(list) == 0 {
			continue
		}
		fmt.Fprintf(&claims, "\"~*(%s)\" %s;\n", c.Pattern, c.Name)
		for _, p := range list {
			if seen[p] { // nginx warns about a network given twice
				continue
			}
			seen[p] = true
			fmt.Fprintf(&nets, "%s %s;\n", p, c.Name)
		}
	}
	m.mu.Unlock()
	changed := m.writeList(nginx.BotListClaims, []byte(claims.String()))
	return m.writeList(nginx.BotListCrawlers, []byte(nets.String())) || changed
}

// isCrawler reports whether addr belongs to a verified crawler. Callers hold mu.
func (m *Manager) isCrawler(addr netip.Addr) bool {
	for _, list := range m.crawlers.nets {
		for _, p := range list {
			if p.Contains(addr) {
				return true
			}
		}
	}
	return false
}
