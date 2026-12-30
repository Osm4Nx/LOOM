package dns

import (
	"math"
	"net/netip"
	"slices"
	"sync"
	"time"
)

const (
	// MinTTL prevents excessive upstream DoH queries for short-lived records.
	MinTTL = 30 * time.Second
	// MaxTTL bounds stale IP retention across CDN rotations.
	MaxTTL = 6 * time.Hour
)

type cacheEntry struct {
	addrs     []netip.Addr
	expiresAt time.Time
}

type ttlCache struct {
	mu      sync.RWMutex
	entries map[string]cacheEntry
	now     func() time.Time
}

func newTTLCache(now func() time.Time) *ttlCache {
	if now == nil {
		now = time.Now
	}
	return &ttlCache{
		entries: make(map[string]cacheEntry),
		now:     now,
	}
}

func (c *ttlCache) get(key string) ([]netip.Addr, bool) {
	now := c.now()
	c.mu.RLock()
	entry, ok := c.entries[key]
	c.mu.RUnlock()
	if !ok {
		return nil, false
	}
	if !now.Before(entry.expiresAt) {
		c.mu.Lock()
		if cur, exists := c.entries[key]; exists && !c.now().Before(cur.expiresAt) {
			delete(c.entries, key)
		}
		c.mu.Unlock()
		return nil, false
	}
	return slices.Clone(entry.addrs), true
}

func (c *ttlCache) set(key string, addrs []netip.Addr, rawTTL uint32) {
	ttl := clampTTL(rawTTL)
	if ttl <= 0 || len(addrs) == 0 {
		return
	}
	c.mu.Lock()
	c.entries[key] = cacheEntry{
		addrs:     slices.Clone(addrs),
		expiresAt: c.now().Add(ttl),
	}
	c.mu.Unlock()
}

// clampTTL converts a DNS RR TTL in seconds into a bounded cache duration.
// Zero or RFC 2181 out-of-range (> 2^31-1) TTLs are not cached.
func clampTTL(raw uint32) time.Duration {
	if raw == 0 || raw > math.MaxInt32 {
		return 0
	}
	d := time.Duration(raw) * time.Second
	if d < MinTTL {
		return MinTTL
	}
	if d > MaxTTL {
		return MaxTTL
	}
	return d
}

type flightCall struct {
	done  chan struct{}
	addrs []netip.Addr
	err   error
}

// flightGroup deduplicates concurrent resolutions for the same domain.
type flightGroup struct {
	mu    sync.Mutex
	calls map[string]*flightCall
}

func newFlightGroup() *flightGroup {
	return &flightGroup{
		calls: make(map[string]*flightCall),
	}
}

func (g *flightGroup) do(key string, fn func() ([]netip.Addr, error)) ([]netip.Addr, error) {
	g.mu.Lock()
	if call, ok := g.calls[key]; ok {
		g.mu.Unlock()
		<-call.done
		return slices.Clone(call.addrs), call.err
	}
	call := &flightCall{done: make(chan struct{})}
	g.calls[key] = call
	g.mu.Unlock()

	defer func() {
		g.mu.Lock()
		delete(g.calls, key)
		g.mu.Unlock()
		close(call.done)
	}()

	call.addrs, call.err = fn()
	return slices.Clone(call.addrs), call.err
}
