package proxy

import (
	"net"
	"strings"
)

// DefaultDiscordDomains returns the Discord domain suffixes eligible for DPI desync.
func DefaultDiscordDomains() []string {
	return []string{
		"discord.com",
		"discordapp.com",
		"discordapp.net",
		"discord.gg",
		"discord.media",
		"discordcdn.com",
	}
}

// Allowlist determines whether a target hostname belongs to Discord.
type Allowlist struct {
	domains []string
}

// NewAllowlist builds a domain allowlist; when domains is empty, DefaultDiscordDomains is used.
func NewAllowlist(domains []string) *Allowlist {
	if len(domains) == 0 {
		domains = DefaultDiscordDomains()
	}
	norm := make([]string, 0, len(domains))
	for _, d := range domains {
		d = normalizeHost(d)
		if d != "" {
			norm = append(norm, d)
		}
	}
	return &Allowlist{domains: norm}
}

// Match reports whether host matches any configured domain or its subdomains.
func (a *Allowlist) Match(host string) bool {
	if a == nil {
		return false
	}
	h := normalizeHost(host)
	if h == "" {
		return false
	}
	for _, d := range a.domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return true
		}
	}
	return false
}

func normalizeHost(host string) string {
	host = strings.TrimSpace(host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	host = strings.TrimPrefix(host, "[")
	host = strings.TrimSuffix(host, "]")
	host = strings.TrimSuffix(host, ".")
	return strings.ToLower(host)
}
