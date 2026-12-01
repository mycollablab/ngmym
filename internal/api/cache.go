package api

import (
	"sync"
	"time"
)

// cache holds encoded responses for a few seconds so several dashboard panels
// and auto-refresh do not repeat identical scans.
type cache struct {
	ttl time.Duration
	max int
	mu  sync.Mutex
	m   map[string]cacheEntry
}

type cacheEntry struct {
	body    []byte
	expires time.Time
}

func newCache(ttl time.Duration, max int) *cache {
	return &cache{ttl: ttl, max: max, m: map[string]cacheEntry{}}
}

func (c *cache) get(key string, now time.Time) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok || now.After(e.expires) {
		return nil, false
	}
	return e.body, true
}

func (c *cache) put(key string, body []byte, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.m) >= c.max {
		for k, e := range c.m {
			if now.After(e.expires) {
				delete(c.m, k)
			}
		}
		if len(c.m) >= c.max { // still full of live entries: skip caching
			return
		}
	}
	c.m[key] = cacheEntry{body: body, expires: now.Add(c.ttl)}
}
