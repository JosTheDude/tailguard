package main

import (
	"bufio"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// Profile is one imported WireGuard config. It holds keys: never log or send it to the app.
type Profile struct {
	PrivateKey   string // hex, as wireguard-go wants it
	PublicKey    string
	PresharedKey string `json:",omitempty"`
	Addresses    []netip.Prefix
	DNS          []netip.Addr
	AllowedIPs   []netip.Prefix
	Host         string
	Port         uint16
	MTU          int
	Keepalive    int
}

var profileName = regexp.MustCompile(`^[\p{L}\p{N}][\p{L}\p{N} ._()\-]{0,63}$`)

// parseProfile reads a wg-quick style config. Script hooks (PostUp and friends) are rejected, never run.
func parseProfile(text string) (*Profile, error) {
	p := &Profile{MTU: 1420, Keepalive: 25}
	section, peers := "", 0
	sc := bufio.NewScanner(strings.NewReader(text))
	for sc.Scan() {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			if section == "[peer]" {
				peers++
			}
			continue
		}
		key, val, ok := strings.Cut(line, "=")
		if !ok {
			return nil, errors.New("not a WireGuard config")
		}
		key, val = strings.ToLower(strings.TrimSpace(key)), strings.TrimSpace(val)
		var err error
		switch section + key {
		case "[interface]privatekey":
			p.PrivateKey, err = wgKey(val)
		case "[interface]address":
			err = eachItem(val, func(s string) error {
				if !strings.Contains(s, "/") {
					a, err := netip.ParseAddr(s)
					if err != nil {
						return err
					}
					p.Addresses = append(p.Addresses, netip.PrefixFrom(a, a.BitLen()))
					return nil
				}
				a, err := netip.ParsePrefix(s)
				p.Addresses = append(p.Addresses, a)
				return err
			})
		case "[interface]dns":
			err = eachItem(val, func(s string) error {
				a, err := netip.ParseAddr(s)
				p.DNS = append(p.DNS, a)
				return err
			})
		case "[interface]mtu":
			p.MTU, err = intIn(val, 1280, 1500)
		case "[interface]listenport", "[interface]table", "[interface]saveconfig":
		case "[peer]publickey":
			p.PublicKey, err = wgKey(val)
		case "[peer]presharedkey":
			p.PresharedKey, err = wgKey(val)
		case "[peer]allowedips":
			err = eachItem(val, func(s string) error {
				a, err := netip.ParsePrefix(s)
				p.AllowedIPs = append(p.AllowedIPs, a)
				return err
			})
		case "[peer]endpoint":
			var port string
			if p.Host, port, err = net.SplitHostPort(val); err == nil {
				var n int
				n, err = intIn(port, 1, 65535)
				p.Port = uint16(n)
			}
		case "[peer]persistentkeepalive":
			// 0 would let an idle handshake go stale, and handshake age is how we know the tunnel is alive.
			if n, e := intIn(val, 1, 120); e == nil {
				p.Keepalive = n
			}
		default:
			return nil, fmt.Errorf("unsupported setting %q", key)
		}
		if err != nil {
			return nil, fmt.Errorf("invalid %s", key) // val may be a key, so leave it out
		}
	}
	switch {
	case peers != 1:
		return nil, errors.New("the config needs exactly one [Peer]")
	case p.PrivateKey == "" || p.PublicKey == "":
		return nil, errors.New("the config is missing a key")
	case p.Host == "":
		return nil, errors.New("the config is missing an Endpoint")
	case len(p.DNS) == 0:
		return nil, errors.New("the config is missing DNS, so lookups would leak")
	case !p.hasIPv4():
		return nil, errors.New("the config is missing an IPv4 Address")
	case !p.routesAll():
		return nil, errors.New("AllowedIPs must include 0.0.0.0/0")
	}
	return p, nil
}

func (p *Profile) hasIPv4() bool {
	for _, a := range p.Addresses {
		if a.Addr().Is4() {
			return true
		}
	}
	return false
}

func (p *Profile) routesAll() bool {
	for _, a := range p.AllowedIPs {
		if a.Addr().Is4() && a.Bits() == 0 {
			return true
		}
	}
	return false
}

// uapi renders the wireguard-go configuration with the endpoint already resolved.
func (p *Profile) uapi(endpoint netip.Addr) string {
	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\nreplace_peers=true\npublic_key=%s\n", p.PrivateKey, p.PublicKey)
	if p.PresharedKey != "" {
		fmt.Fprintf(&b, "preshared_key=%s\n", p.PresharedKey)
	}
	fmt.Fprintf(&b, "endpoint=%s\npersistent_keepalive_interval=%d\n", netip.AddrPortFrom(endpoint, p.Port), p.Keepalive)
	for _, a := range p.AllowedIPs {
		fmt.Fprintf(&b, "allowed_ip=%s\n", a.Masked())
	}
	return b.String()
}

func wgKey(s string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) != 32 {
		return "", errors.New("bad key")
	}
	return hex.EncodeToString(b), nil
}

func intIn(s string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(s)
	if err != nil || n < lo || n > hi {
		return 0, errors.New("out of range")
	}
	return n, nil
}

func eachItem(s string, f func(string) error) error {
	for _, item := range strings.Split(s, ",") {
		if err := f(strings.TrimSpace(item)); err != nil {
			return err
		}
	}
	return nil
}
