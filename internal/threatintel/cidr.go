package threatintel

import (
	"net"
	"net/netip"
	"strings"
)

const (
	CategoryAICrawler = "ai_crawler"
	CategoryCloud     = "cloud"
)

type cidrEntry struct {
	prefix   netip.Prefix
	provider string
	category string
}

var (
	aiCrawlerPrefixes []cidrEntry
	cloudPrefixes     []cidrEntry
)

func init() {
	aiSpecs := []struct {
		provider string
		cidrs    []string
	}{
		{
			provider: "openai",
			cidrs: []string{
				"20.42.10.176/28",
				"20.171.206.0/24",
				"20.171.207.0/24",
				"23.98.142.176/28",
				"40.84.180.224/28",
				"52.230.152.0/24",
				"132.196.86.0/24",
				"172.182.202.0/25",
				"172.182.204.0/24",
				"172.182.207.0/24",
				"172.203.190.128/28",
				"191.233.9.0/24",
			},
		},
		{
			provider: "anthropic",
			cidrs: []string{
				"160.79.104.0/23",
				"2607:6bc0::/48",
			},
		},
		{
			provider: "deepseek",
			cidrs: []string{
				"119.8.128.0/19",
				"124.220.0.0/16",
				"43.134.128.0/18",
			},
		},
		{
			provider: "perplexity",
			cidrs: []string{
				"3.224.62.45/32",
				"18.97.1.228/30",
				"18.97.9.96/29",
				"18.97.14.80/28",
				"44.208.221.197/32",
				"54.157.89.115/32",
				"107.20.236.150/32",
			},
		},
		{
			provider: "bytespider",
			cidrs: []string{
				"47.128.0.0/16",
				"110.249.201.0/24",
				"110.249.202.0/24",
				"111.225.148.0/24",
				"111.225.149.0/24",
				"220.243.135.0/24",
				"220.243.136.0/24",
				"220.243.188.0/24",
				"220.243.189.0/24",
			},
		},
	}

	cloudSpecs := []struct {
		provider string
		cidrs    []string
	}{
		{
			provider: "aws",
			cidrs: []string{
				"3.0.0.0/9",
				"13.32.0.0/15",
				"18.32.0.0/11",
				"18.64.0.0/10",
				"18.128.0.0/9",
				"34.192.0.0/10",
				"35.160.0.0/11",
				"44.192.0.0/10",
				"52.0.0.0/11",
				"54.64.0.0/11",
				"54.144.0.0/12",
				"54.160.0.0/11",
				"54.192.0.0/11",
				"54.224.0.0/12",
				"107.20.0.0/14",
				"2600:1f00::/24",
			},
		},
		{
			provider: "gcp",
			cidrs: []string{
				"34.64.0.0/10",
				"34.128.0.0/10",
				"35.184.0.0/13",
				"35.192.0.0/12",
				"35.208.0.0/12",
				"35.224.0.0/12",
				"35.240.0.0/13",
				"104.196.0.0/14",
				"130.211.0.0/16",
				"2600:1900::/28",
			},
		},
		{
			provider: "azure",
			cidrs: []string{
				"13.64.0.0/11",
				"20.0.0.0/11",
				"20.33.0.0/16",
				"20.34.0.0/15",
				"20.36.0.0/14",
				"20.40.0.0/13",
				"20.48.0.0/12",
				"20.64.0.0/10",
				"20.128.0.0/10",
				"40.64.0.0/10",
				"52.136.0.0/13",
				"52.144.0.0/12",
				"52.160.0.0/11",
				"52.224.0.0/11",
				"104.40.0.0/13",
				"2603:1000::/24",
			},
		},
		{
			provider: "digitalocean",
			cidrs: []string{
				"104.131.0.0/16",
				"104.236.0.0/16",
				"134.122.0.0/16",
				"137.184.0.0/16",
				"138.68.0.0/16",
				"138.197.0.0/16",
				"139.59.0.0/16",
				"142.93.0.0/16",
				"143.110.0.0/16",
				"143.198.0.0/16",
				"146.190.0.0/16",
				"157.230.0.0/16",
				"159.65.0.0/16",
				"159.89.0.0/16",
				"159.203.0.0/16",
				"161.35.0.0/16",
				"164.90.0.0/16",
				"164.92.0.0/16",
				"165.22.0.0/16",
				"165.227.0.0/16",
				"167.71.0.0/16",
				"167.99.0.0/16",
				"167.172.0.0/16",
				"174.138.0.0/16",
				"178.62.0.0/16",
				"178.128.0.0/16",
				"188.166.0.0/16",
				"206.189.0.0/16",
				"209.97.0.0/16",
				"2604:a880::/32",
			},
		},
	}

	for _, spec := range aiSpecs {
		for _, raw := range spec.cidrs {
			aiCrawlerPrefixes = append(aiCrawlerPrefixes, cidrEntry{
				prefix:   netip.MustParsePrefix(raw),
				provider: spec.provider,
				category: CategoryAICrawler,
			})
		}
	}

	for _, spec := range cloudSpecs {
		for _, raw := range spec.cidrs {
			cloudPrefixes = append(cloudPrefixes, cidrEntry{
				prefix:   netip.MustParsePrefix(raw),
				provider: spec.provider,
				category: CategoryCloud,
			})
		}
	}
}

// AttributeIP maps an IP address to a known AI crawler or cloud provider.
// Specific AI crawler prefixes take precedence over broader cloud ranges.
func AttributeIP(ip net.IP) (provider, category string) {
	if len(ip) == 0 {
		return "", ""
	}
	addr, ok := netip.AddrFromSlice(ip)
	if !ok {
		return "", ""
	}
	return attributeAddr(addr.Unmap())
}

// AttributeIPString parses an IP string and maps it to a known AI crawler or cloud provider.
func AttributeIPString(ipStr string) (provider, category string) {
	s := strings.TrimSpace(ipStr)
	if s == "" {
		return "", ""
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", ""
	}
	return attributeAddr(addr.Unmap())
}

func attributeAddr(addr netip.Addr) (provider, category string) {
	if !addr.IsValid() {
		return "", ""
	}
	if p, c, ok := matchLongest(addr, aiCrawlerPrefixes); ok {
		return p, c
	}
	if p, c, ok := matchLongest(addr, cloudPrefixes); ok {
		return p, c
	}
	return "", ""
}

func matchLongest(addr netip.Addr, table []cidrEntry) (provider, category string, ok bool) {
	bestBits := -1
	for _, entry := range table {
		if entry.prefix.Contains(addr) && entry.prefix.Bits() > bestBits {
			bestBits = entry.prefix.Bits()
			provider = entry.provider
			category = entry.category
			ok = true
		}
	}
	return provider, category, ok
}
