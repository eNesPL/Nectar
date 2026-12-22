package telnet

import (
	"fmt"
	"strings"

	"github.com/nectar-honeypot/nectar/internal/core"
	"github.com/nectar-honeypot/nectar/internal/honeycreds"
)

type routerMode uint8

const (
	modeUserExec routerMode = iota
	modePrivExec
	modeConfig
)

type routerResult struct {
	handled bool
	output  string
	tokens  core.TokenCounts
	exit    bool
}

func (s *telnetSession) routerPrompt() string {
	host := s.hostname
	if host == "" {
		host = defaultHostname
	}
	switch s.mode {
	case modeConfig:
		return host + "(config)# "
	case modePrivExec:
		return host + "# "
	default:
		return host + "> "
	}
}

func (m *Module) execRouterCommand(sess *telnetSession, rawCmd string) routerResult {
	trimmed := strings.TrimSpace(rawCmd)
	if trimmed == "" {
		return routerResult{handled: true}
	}

	fields := strings.Fields(trimmed)
	if len(fields) == 0 {
		return routerResult{handled: true}
	}

	lowerFull := strings.ToLower(strings.Join(fields, " "))
	cmd0 := strings.ToLower(fields[0])

	switch {
	case cmd0 == "?" || cmd0 == "help":
		out := routerHelpText(sess.mode)
		return routerResult{
			handled: true,
			output:  out,
			tokens:  estimateTokens(len(out)),
		}

	case cmd0 == "enable" || cmd0 == "en":
		sess.mode = modePrivExec
		return routerResult{handled: true}

	case cmd0 == "disable":
		sess.mode = modeUserExec
		return routerResult{handled: true}

	case lowerFull == "configure terminal" || lowerFull == "conf t" || lowerFull == "configure" || lowerFull == "config t":
		sess.mode = modeConfig
		out := "Enter configuration commands, one per line.  End with CNTL/Z.\n"
		return routerResult{
			handled: true,
			output:  out,
			tokens:  estimateTokens(len(out)),
		}

	case cmd0 == "end":
		if sess.mode == modeConfig {
			sess.mode = modePrivExec
			out := fmt.Sprintf("%%SYS-5-CONFIG_I: Configured from console by %s on vty0\n", sess.username)
			return routerResult{
				handled: true,
				output:  out,
				tokens:  estimateTokens(len(out)),
			}
		}
		return routerResult{handled: true}

	case cmd0 == "exit" || cmd0 == "quit" || cmd0 == "logout":
		if sess.mode == modeConfig {
			sess.mode = modePrivExec
			return routerResult{handled: true}
		}
		return routerResult{handled: true, exit: true}

	case strings.HasPrefix(lowerFull, "terminal length") || strings.HasPrefix(lowerFull, "term len"):
		return routerResult{handled: true}

	case lowerFull == "show running-config" || lowerFull == "sh run" || lowerFull == "show run" || lowerFull == "show startup-config":
		out, tok := m.genRunningConfig(sess)
		return routerResult{handled: true, output: out, tokens: tok}

	case lowerFull == "show tech-support" || lowerFull == "sh tech" || lowerFull == "show tech":
		out, tok := m.genNetCLITable(sess, "show/tech-support", 32768, fmt.Sprintf(
			"------------------ show tech-support (%s) ------------------\n"+
				"System Image: flash0:/nxos64-cs.10.3.4a.M.bin\n"+
				"Hardware:     Cisco Nexus9000 C93180YC-FX3 Chassis\n\n",
			sess.hostname,
		))
		return routerResult{handled: true, output: out, tokens: tok}

	case strings.HasPrefix(lowerFull, "show ip bgp") || strings.HasPrefix(lowerFull, "sh ip bgp") || strings.HasPrefix(lowerFull, "show bgp"):
		out, tok := m.genNetCLITable(sess, "show/ip-bgp", 20480, fmt.Sprintf(
			"BGP table version is 4829104, local router ID is 10.255.0.14\n"+
				"Status codes: s suppressed, d damped, h history, * valid, > best, i - internal,\n"+
				"              r RIB-failure, S Stale, m multipath, b backup-path, f RT-Filter\n"+
				"Origin codes: i - IGP, e - EGP, ? - incomplete\n\n"+
				"   Network          Next Hop            Metric LocPrf Weight Path\n"+
				"*> 10.0.0.0/16      10.255.0.1               0    100      0 65001 65100 i\n"+
				"*> 172.16.0.0/12    10.255.0.2              10    150      0 65002 65210 i\n\n",
		))
		return routerResult{handled: true, output: out, tokens: tok}

	case strings.HasPrefix(lowerFull, "show access-lists") || strings.HasPrefix(lowerFull, "sh access-lists") || strings.HasPrefix(lowerFull, "show acl"):
		out, tok := m.genNetCLITable(sess, "show/access-lists", 16384, fmt.Sprintf(
			"Extended IP access list CORP-INGRESS-V4 (%s)\n"+
				"    10 permit tcp 10.0.0.0 0.255.255.255 any eq 443 (842910 matches)\n"+
				"    20 permit tcp 10.10.0.0 0.0.255.255 any eq 22 (19402 matches)\n"+
				"    30 permit udp 10.0.0.0 0.255.255.255 any eq domain (512839 matches)\n"+
				"    40 deny   ip any any log (49201 matches)\n\n",
			sess.hostname,
		))
		return routerResult{handled: true, output: out, tokens: tok}

	case strings.HasPrefix(lowerFull, "show logging") || strings.HasPrefix(lowerFull, "sh log"):
		out, tok := m.genNetCLITable(sess, "show/logging", 16384, fmt.Sprintf(
			"Syslog logging: enabled (0 messages dropped, 4 messages rate-limited)\n"+
				"    Console logging: level debugging, 14820 messages logged\n"+
				"    Buffer logging:  level informational, 65536 bytes\n"+
				"Log Buffer (%s):\n\n",
			sess.hostname,
		))
		return routerResult{handled: true, output: out, tokens: tok}

	case lowerFull == "show version" || lowerFull == "sh ver" || lowerFull == "show ver":
		out, tok := m.genShowVersion(sess)
		return routerResult{handled: true, output: out, tokens: tok}

	case strings.HasPrefix(lowerFull, "show interfaces") || strings.HasPrefix(lowerFull, "sh int") || strings.HasPrefix(lowerFull, "show ip interface"):
		out, tok := m.genNetCLITable(sess, "show/interfaces", 14336, fmt.Sprintf(
			"Interface              IP-Address      OK? Method Status                Protocol\n"+
				"Ethernet1/1            10.255.0.14     YES manual up                    up\n"+
				"Ethernet1/2            10.255.1.14     YES manual up                    up\n"+
				"Loopback0              10.255.255.14   YES manual up                    up\n"+
				"mgmt0                  192.168.100.14  YES manual up                    up\n\n",
		))
		return routerResult{handled: true, output: out, tokens: tok}
	}

	return routerResult{handled: false}
}

func (m *Module) genRunningConfig(sess *telnetSession) (string, core.TokenCounts) {
	cred := m.ensureSessionCred(sess)
	header := fmt.Sprintf(
		"Building configuration...\n\n"+
			"Current configuration : 22480 bytes\n"+
			"!\n"+
			"version 17.9\n"+
			"service timestamps debug datetime msec\n"+
			"service timestamps log datetime msec\n"+
			"hostname %s\n"+
			"!\n"+
			"aaa new-model\n"+
			"username %s privilege 15 secret 0 %s\n"+
			"username netops privilege 15 secret 5 $1$mERr$9cTjUIEqNGurQiFU.ZeCi1\n"+
			"!\n"+
			"snmp-server community corp_ro_2026 RO\n"+
			"tacacs-server host 10.255.0.50 key 0 tacacs_%s\n"+
			"!\n",
		sess.hostname,
		cred.Username,
		cred.Password,
		cred.ID,
	)

	return m.genNetCLITable(sess, "show/running-config", 18432, header)
}

func (m *Module) genShowVersion(sess *telnetSession) (string, core.TokenCounts) {
	header := fmt.Sprintf(
		"Cisco IOS XE Software, Version 17.09.04a\n"+
			"Cisco IOS Software [Cupertino], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 17.9.4a, RELEASE SOFTWARE (fc3)\n"+
			"Technical Support: http://www.cisco.com/techsupport\n"+
			"ROM: IOS-XE ROMMON\n\n"+
			"%s uptime is 142 days, 11 hours, 38 minutes\n"+
			"System image file is \"flash:packages.conf\"\n"+
			"cisco C9300-48P (X86) processor with 16777216K/6147K bytes of memory.\n"+
			"Processor board ID FDO25180K9L\n"+
			"48 Gigabit Ethernet interfaces\n"+
			"8 Ten Gigabit Ethernet interfaces\n"+
			"Configuration register is 0x102\n\n",
		sess.hostname,
	)
	return m.genNetCLITable(sess, "show/version", 10240, header)
}

func (m *Module) genNetCLITable(sess *telnetSession, resource string, targetBytes int, header string) (string, core.TokenCounts) {
	if m.deps != nil && m.deps.Gen != nil {
		doc := m.deps.Gen.Generate(core.GenRequest{
			Kind:        core.KindNetCLI,
			Protocol:    "telnet",
			Resource:    resource + "/" + sess.hostname,
			TargetBytes: targetBytes,
			Vars: map[string]string{
				"hostname": sess.hostname,
				"user":     sess.username,
			},
		})
		body := sanitizeNetCLIBody(string(doc.Body), sess.hostname)
		if !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		out := header + body
		tok := doc.Tokens
		tok.Add(estimateTokens(len(header)))
		if tok.O200k == 0 && len(out) > 0 {
			tok = estimateTokens(len(out))
		}
		return out, tok
	}

	// Deterministic offline fallback if Gen is nil in minimal unit tests.
	var sb strings.Builder
	sb.WriteString(header)
	for i := 0; sb.Len() < targetBytes; i++ {
		fmt.Fprintf(&sb, "interface GigabitEthernet1/0/%d\n description uplink-core-%02d\n ip address 10.%d.%d.1 255.255.255.252\n no shutdown\n!\n",
			(i%48)+1, i, (i/250)%250+1, (i%250)+1)
	}
	out := sb.String()
	return out, estimateTokens(len(out))
}

func (m *Module) ensureSessionCred(sess *telnetSession) honeycreds.Cred {
	sess.mu.Lock()
	if sess.issuedCredSet {
		c := sess.issuedCred
		sess.mu.Unlock()
		return c
	}
	campSeed := sess.campSeed
	ipHash := sess.ipHash
	campID := sess.campaignID
	sess.mu.Unlock()

	var c honeycreds.Cred
	if m.deps != nil && m.deps.Creds != nil {
		c = m.deps.Creds.Issue(campSeed, ipHash, "telnet")
	} else {
		c = honeycreds.Cred{
			ID:          "telnet_fallback01",
			Username:    "svc_netops_7f2a",
			Password:    "Ntc#49kP!xR",
			CampaignID:  campID,
			SourceProto: "telnet",
		}
	}

	sess.mu.Lock()
	if !sess.issuedCredSet {
		sess.issuedCred = c
		sess.issuedCredSet = true
	} else {
		c = sess.issuedCred
	}
	sess.mu.Unlock()
	return c
}

func routerHelpText(mode routerMode) string {
	if mode == modeConfig {
		return "Configure commands:\n" +
			"  end                 Exit from configure mode\n" +
			"  exit                Exit from configure mode\n" +
			"  hostname            Set system's network name\n" +
			"  interface           Select an interface to configure\n" +
			"  ip                  Global IP configuration subcommands\n" +
			"  logging             Modify message logging facilities\n" +
			"  username            Establish User Name Authentication\n"
	}
	return "Exec commands:\n" +
		"  configure terminal  Enter configuration mode\n" +
		"  disable             Turn off privileged commands\n" +
		"  enable              Turn on privileged commands\n" +
		"  exit                Exit from the EXEC\n" +
		"  show access-lists   List access lists\n" +
		"  show interfaces     Interface status and configuration\n" +
		"  show ip bgp         BGP information\n" +
		"  show logging        Show the contents of logging buffers\n" +
		"  show running-config Current operating configuration\n" +
		"  show tech-support   Show system information for Tech-Support\n" +
		"  show version        System hardware and software status\n"
}

func sanitizeNetCLIBody(body, hostname string) string {
	// core.Engine KindNetCLI wraps output with "<hostname># show ..." and trailing "<hostname>#".
	// Strip those so interactive clients (and Expect/Netmiko) only see the real session prompt.
	prefix := hostname + "#"
	if strings.HasPrefix(body, prefix) {
		if idx := strings.IndexByte(body, '\n'); idx >= 0 {
			body = body[idx+1:]
		}
	}
	trimmed := strings.TrimRight(body, "\r\n")
	if strings.HasSuffix(trimmed, "\n"+prefix) {
		body = trimmed[:len(trimmed)-len(prefix)]
	}
	return body
}

func estimateTokens(byteLen int) core.TokenCounts {
	if byteLen <= 0 {
		return core.TokenCounts{}
	}
	o200k := int64(byteLen)/3 + 1
	claude := int64(float64(o200k) * 1.10)
	sp := int64(float64(o200k) * 1.15)
	return core.TokenCounts{
		O200k:  o200k,
		Claude: claude,
		SP:     sp,
	}
}
