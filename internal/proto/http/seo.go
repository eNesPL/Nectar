package httpproto

import (
	"fmt"
	"html"
	"net/netip"
	"strings"
)

// Embedded official Googlebot and Bingbot CIDR prefixes.
// Zero DNS lookups are performed at runtime (no egress).
var googlebotCIDRs = mustParsePrefixes([]string{
	// IPv4 (Google special-crawlers / common-crawlers)
	"64.233.160.0/19",
	"66.102.0.0/20",
	"66.249.64.0/19",
	"72.14.192.0/18",
	"74.125.0.0/16",
	"108.177.0.0/17",
	"142.250.0.0/15",
	"172.217.0.0/16",
	"173.194.0.0/16",
	"192.178.0.0/15",
	"209.85.128.0/17",
	"216.58.192.0/19",
	"216.239.32.0/19",
	// IPv6
	"2001:4860:4801::/48",
	"2001:4860:4802::/48",
	"2001:4860:4804::/48",
	"2001:4860:4806::/48",
	"2001:4860:4807::/48",
	"2001:4860:4808::/48",
	"2001:4860:480f::/48",
})

var bingbotCIDRs = mustParsePrefixes([]string{
	// IPv4
	"13.66.139.0/24",
	"13.66.144.0/24",
	"13.67.10.16/28",
	"13.69.66.240/28",
	"13.71.172.224/28",
	"20.36.108.32/27",
	"20.43.120.16/28",
	"40.77.167.0/24",
	"40.77.176.0/20",
	"40.77.188.0/22",
	"40.77.190.0/23",
	"40.77.192.0/18",
	"52.167.144.0/24",
	"65.52.104.0/24",
	"65.52.108.0/22",
	"65.55.24.0/24",
	"65.55.210.0/24",
	"131.253.24.0/22",
	"131.253.28.0/23",
	"131.253.30.0/23",
	"131.253.32.0/20",
	"131.253.46.0/23",
	"157.55.39.0/24",
	"199.30.16.0/20",
	"207.46.13.0/24",
	// IPv6
	"2001:4898:80e8::/48",
	"2a01:111:f400::/48",
})

func mustParsePrefixes(raw []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(raw))
	for _, s := range raw {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			panic(fmt.Sprintf("httpproto: invalid embedded CIDR %q: %v", s, err))
		}
		out = append(out, p)
	}
	return out
}

func ipInPrefixes(addr netip.Addr, prefixes []netip.Prefix) bool {
	if !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// checkSEOBot classifies whether the request comes from a verified Googlebot/Bingbot
// using User-Agent matching plus embedded CIDR lists (never DNS).
// Returns (verified, claimed).
func checkSEOBot(ua string, clientIP string) (verified bool, claimed bool) {
	lowerUA := strings.ToLower(ua)
	isGoogleUA := strings.Contains(lowerUA, "googlebot")
	isBingUA := strings.Contains(lowerUA, "bingbot")
	if !isGoogleUA && !isBingUA {
		return false, false
	}
	addr, err := netip.ParseAddr(strings.TrimSpace(clientIP))
	if err != nil {
		return false, true
	}
	if isGoogleUA && ipInPrefixes(addr, googlebotCIDRs) {
		return true, true
	}
	if isBingUA && ipInPrefixes(addr, bingbotCIDRs) {
		return true, true
	}
	return false, true
}

func cleanSEORobotsTxt() []byte {
	return []byte("User-agent: *\nAllow: /\n")
}

func cleanSEOPageHTML(hostname, domain string) []byte {
	site := hostname
	if domain != "" {
		site = hostname + "." + domain
	}
	if site == "" {
		site = "web-gateway"
	}
	esc := html.EscapeString(site)
	return []byte(fmt.Sprintf(`<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>%s</title>
</head>
<body>
<main>
<h1>%s</h1>
<p>Service is online and operating normally.</p>
</main>
</body>
</html>
`, esc, esc))
}
