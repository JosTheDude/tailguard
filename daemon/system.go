package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

const dnsKey = "State:/Network/Service/io.github.josthedude.Tailguard/DNS"

func run(name string, args ...string) (string, error) { return runIn("", name, args...) }

// A variable, so tests can stand in for the system.
var runIn = func(stdin, name string, args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return string(out), fmt.Errorf("%s: %w: %s", name, err, bytes.TrimSpace(out))
	}
	return string(out), nil
}

// physicalRoute returns the Wi-Fi or Ethernet default route. Tunnels use /1 routes, so it stays visible under them.
// Interface-scoped routes (flag I) are skipped: one is ours, and none means the Mac is online.
func physicalRoute() (gateway, iface string, err error) {
	out, err := run("/usr/sbin/netstat", "-rnf", "inet")
	if err != nil {
		return "", "", err
	}
	return parseDefaultRoute(out)
}

func parseDefaultRoute(table string) (gateway, iface string, err error) {
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) >= 4 && f[0] == "default" && !strings.HasPrefix(f[3], "utun") && !strings.Contains(f[2], "I") {
			if _, err := netip.ParseAddr(f[1]); err == nil {
				return f[1], f[3], nil
			}
		}
	}
	return "", "", errors.New("no network connection")
}

// otherVPN names a tunnel that would fight ours for routes: one holding a tailnet address or a whole-internet route.
func otherVPN() string {
	ifs, _ := net.Interfaces()
	for _, i := range ifs {
		if !strings.HasPrefix(i.Name, "utun") || ourTun(i.Name) {
			continue
		}
		addrs, _ := i.Addrs()
		for _, a := range addrs {
			if p, err := netip.ParsePrefix(a.String()); err == nil && p.Addr().Is4() {
				return i.Name
			}
		}
	}
	return ""
}

// addRoute sends a network into a tunnel. mayExist is for routes where a network this Mac is already on should win.
func addRoute(p netip.Prefix, iface string, mayExist bool) error {
	family := "-inet"
	if p.Addr().Is6() {
		family = "-inet6"
	}
	out, err := run("/sbin/route", "-n", "add", family, "-net", p.String(), "-interface", iface)
	if err != nil && mayExist && strings.Contains(out, "File exists") {
		log.Printf("%s: skipped a route that already exists", iface)
		return nil
	}
	return err
}

func deleteRoute(p netip.Prefix, iface string) {
	family := "-inet"
	if p.Addr().Is6() {
		family = "-inet6"
	}
	run("/sbin/route", "-n", "delete", family, "-net", p.String(), "-interface", iface) // fails if the interface is gone, and the route with it
}

// setDNS makes the tunnel's resolver the default, or only the one for domains if there are any, without
// touching saved network settings: the dynamic store is cleared on reboot. /etc/resolver entries written by
// tailscaled still win for tailnet names.
func setDNS(servers []netip.Addr, domains []string) error {
	var b strings.Builder
	match := `""`
	if len(domains) > 0 {
		match = strings.Join(domains, " ")
	}
	b.WriteString("d.init\nd.add SearchOrder # 50000\nd.add SupplementalMatchDomains * " + match + "\nd.add ServerAddresses *")
	for _, s := range servers {
		b.WriteString(" " + s.String())
	}
	b.WriteString("\nset " + dnsKey + "\nquit\n")
	out, err := runIn(b.String(), "/usr/sbin/scutil")
	if err == nil && strings.TrimSpace(out) != "" {
		err = errors.New("scutil: " + strings.TrimSpace(out))
	}
	return err
}

func clearDNS() { runIn("remove "+dnsKey+"\nquit\n", "/usr/sbin/scutil") }

var dnsServers = []string{"1.1.1.1:53", "9.9.9.9:53"} // a variable for tests

// resolveEndpoint looks the VPN server up outside the tunnel, because normal DNS is blocked until it is up.
func resolveEndpoint(host string) (netip.Addr, error) {
	if a, err := netip.ParseAddr(host); err == nil {
		if !a.Is4() {
			return a, errors.New("IPv6 endpoints are not supported")
		}
		return a, nil
	}
	var last error
	for _, server := range dnsServers {
		r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, server)
		}}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		ips, err := r.LookupNetIP(ctx, "ip4", host+".")
		cancel()
		if err == nil && len(ips) > 0 {
			return ips[0].Unmap(), nil
		}
		last = err
	}
	return netip.Addr{}, fmt.Errorf("could not look up the VPN server: %w", last)
}

var (
	reIP   = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b|[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{0,4}){2,7}`)
	reTail = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)+ts\.net\b`)
	keepV6 = netip.MustParsePrefix("2000::/3")
	cgnat  = netip.MustParsePrefix("100.64.0.0/10")

	magicDNS = netip.MustParseAddr("100.100.100.100")
)

// redact strips what identifies a person or network: public addresses, MACs, tailnet addresses and names.
// magic is the tailnets' own domains, which on Headscale can be anything.
func redact(s string, magic ...string) string {
	s = reTail.ReplaceAllString(s, "<tailnet>.ts.net")
	for _, m := range magic {
		s = regexp.MustCompile(`(?i)\b(?:[a-z0-9-]+\.)*`+regexp.QuoteMeta(m)+`\b`).ReplaceAllString(s, "<tailnet>")
	}
	return reIP.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Count(m, ":") == 5 && !strings.Contains(m, "::") {
			return "<mac>"
		}
		a, err := netip.ParseAddr(m)
		switch {
		case err != nil:
			return m
		case m == "100.100.100.100" || a.IsUnspecified():
			return m
		case cgnat.Contains(a) && !strings.HasSuffix(m, ".0"):
			return "<tailnet-ip>"
		case a.Is4() && !cgnat.Contains(a) && !a.IsPrivate() && !a.IsLoopback() && !a.IsLinkLocalUnicast() && !a.IsMulticast() && a.As4()[0] < 224 && m != "128.0.0.0":
			return "<public-ip>"
		case keepV6.Contains(a) || a.Is6() && a.IsPrivate():
			return "<ipv6>"
		}
		return m
	})
}
