package egress

import (
	"net"
	"net/url"
	"strings"
)

// IsHostAllowed validates rawURL against allowedHosts.
// Only http and https schemes are accepted, userinfo is rejected, and host matching
// is exact (case-insensitive). Allowlist entries may be bare hostnames (e.g. "discord.com")
// or host:port pairs (e.g. "127.0.0.1:8080").
func IsHostAllowed(rawURL string, allowedHosts []string) bool {
	if len(allowedHosts) == 0 {
		return false
	}
	trimmed := strings.TrimSpace(rawURL)
	if trimmed == "" {
		return false
	}

	u, err := url.Parse(trimmed)
	if err != nil {
		return false
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "https" && scheme != "http" {
		return false
	}
	if u.User != nil {
		return false
	}
	hostname := strings.ToLower(u.Hostname())
	if hostname == "" {
		return false
	}
	port := u.Port()

	for _, rawEntry := range allowedHosts {
		entry := strings.ToLower(strings.TrimSpace(rawEntry))
		if entry == "" {
			continue
		}
		// Reject entries that include scheme, path, query, or userinfo.
		if strings.ContainsAny(entry, "/?#@") {
			continue
		}

		if allowHost, allowPort, err := net.SplitHostPort(entry); err == nil {
			allowHost = strings.Trim(allowHost, "[]")
			if allowHost == "" || allowPort == "" {
				continue
			}
			effectivePort := port
			if effectivePort == "" {
				if scheme == "https" {
					effectivePort = "443"
				} else {
					effectivePort = "80"
				}
			}
			if hostname == allowHost && effectivePort == allowPort {
				return true
			}
			continue
		}

		// Bare host (IPv4, DNS name, or bracketed/unbracketed IPv6).
		allowHost := strings.Trim(entry, "[]")
		if hostname == allowHost {
			return true
		}
	}

	return false
}
