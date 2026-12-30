package main

import (
	"errors"
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
)

const (
	// The stock /etc/pf.conf evaluates com.apple/*, so a child anchor works without editing the main ruleset.
	pfAnchor = "com.apple/250.Tailguard"
	// Tailguard's processes run under this otherwise unused group. It is the only one allowed past the tunnel.
	transportGID = 847100
	wgTun        = "utun8471"
	tsTun        = "utun8472"
)

// pfRules fails closed: anything not listed cannot leave the Mac. Everything is stateless because pf states
// float between interfaces, so a flow allowed on the tunnel could otherwise continue on Wi-Fi after it drops.
func pfRules(allowLAN bool, extraTuns []string) string {
	r := []string{
		"pass quick on lo0 all no state",
		"pass quick on " + wgTun + " all no state",
		"pass quick on " + tsTun + " all no state",
		"pass quick on " + ciscoTun + " all no state",
		"pass quick on " + ovpnTun + " all no state",
		fmt.Sprintf("pass out quick proto { tcp, udp } from any to any group %d no state", transportGID),
		"pass out quick inet proto udp from any port 68 to any port 67 no state",
		"pass out quick inet6 proto udp from any port 546 to any port 547 no state",
		"pass out quick inet6 proto icmp6 all icmp6-type { 133, 134, 135, 136 } no state",
		"block return out quick proto { tcp, udp } from any to any port { 53, 853 }", // before LAN: the router's resolver is a leak
	}
	for _, tun := range extraTuns {
		r = slices.Insert(r, 0, "pass quick on "+tun+" all no state")
	}
	if allowLAN {
		r = append(r,
			"pass out quick inet from any to { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 169.254.0.0/16, 224.0.0.0/4, 255.255.255.255 } no state",
			"pass out quick inet6 from any to { fe80::/10, fc00::/7, ff00::/8 } no state")
	}
	return strings.Join(append(r, "block return out quick all"), "\n") + "\n"
}

var pfToken = regexp.MustCompile(`Token : (\d+)`)

func pfEnable(rules string) error {
	if _, err := runIn(rules, "/sbin/pfctl", "-q", "-a", pfAnchor, "-f", "-"); err != nil {
		return err
	}
	// Even if pf is already on: whoever turned it on can turn it off again, unless we hold a reference of our own.
	// Releasing ours never turns it off for anyone else.
	out, err := run("/sbin/pfctl", "-E")
	if err != nil {
		return err
	}
	if m := pfToken.FindStringSubmatch(out); m != nil {
		pfRelease()
		if err := os.WriteFile(tokenPath, []byte(m[1]), 0600); err != nil {
			return err
		}
	}
	return pfCheck()
}

func pfDisable() {
	run("/sbin/pfctl", "-q", "-a", pfAnchor, "-F", "rules")
	pfRelease()
}

func pfRelease() {
	if t, err := os.ReadFile(tokenPath); err == nil {
		run("/sbin/pfctl", "-X", string(t))
		os.Remove(tokenPath)
	}
}

// pfCheck asks the kernel whether the block is really in force, rather than trusting that we loaded it.
func pfCheck() error {
	info, err := run("/sbin/pfctl", "-s", "info")
	if err != nil {
		return err
	}
	if !strings.Contains(info, "Status: Enabled") {
		return errors.New("the packet filter is off")
	}
	mainRules, err := run("/sbin/pfctl", "-s", "rules")
	if err != nil {
		return err
	}
	if !strings.Contains(mainRules, `anchor "com.apple/*" all`) {
		return errors.New("another app replaced the packet filter rules")
	}
	ours, err := run("/sbin/pfctl", "-a", pfAnchor, "-s", "rules")
	if err != nil {
		return err
	}
	if !strings.Contains(ours, "block return out quick all") {
		return errors.New("the blocking rules are not loaded")
	}
	return nil
}
