package main

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

const key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

const good = `[Interface]
PrivateKey = ` + key + `
Address = 100.90.1.2/32
DNS = 10.255.255.2

[Peer]
PublicKey = ` + key + `
AllowedIPs = 0.0.0.0/0, ::/0
Endpoint = nyc-1-wg.example.com:443
PresharedKey = ` + key + `
`

func TestParseProfile(t *testing.T) {
	p, err := parseProfile(good)
	if err != nil {
		t.Fatal(err)
	}
	if p.Host != "nyc-1-wg.example.com" || p.Port != 443 || p.Keepalive != 25 || len(p.AllowedIPs) != 2 {
		t.Fatalf("parsed wrong: %+v", p)
	}
	for name, cfg := range map[string]string{
		"hook":        strings.Replace(good, "DNS =", "PostUp = rm -rf /\nDNS =", 1),
		"no routes":   strings.Replace(good, "0.0.0.0/0, ::/0", "", 1),
		"bad dns":     strings.Replace(good, "10.255.255.2", `x" y`, 1),
		"no dns":      strings.Replace(good, "DNS = 10.255.255.2", "", 1),
		"short key":   strings.Replace(good, key, "AAAA", 1),
		"two peers":   good + "[Peer]\n",
		"uapi inject": strings.Replace(good, "nyc-1-wg.example.com:443", "x:443\nprivate_key=00", 1),
		"empty":       "",
	} {
		_, err := parseProfile(cfg)
		if err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), key) {
			t.Errorf("%s: error leaks a key", name)
		}
	}
}

func TestProfileRoutes(t *testing.T) {
	const all = "[0.0.0.0/1 128.0.0.0/1 ::/1 8000::/1]"
	for allowed, want := range map[string]string{
		"0.0.0.0/0":                       all,
		"0.0.0.0/1, 128.0.0.0/1":          all,
		"192.168.7.9/24, fd00::/64, ::/0": "[192.168.7.0/24]", // no IPv6 address to send from
	} {
		p, err := parseProfile(strings.Replace(good, "0.0.0.0/0, ::/0", allowed, 1))
		if err != nil || fmt.Sprint(p.routes()) != want || p.routesAll() != (want == all) {
			t.Errorf("%s: %v %v", allowed, p, err)
		}
	}
	split := strings.NewReplacer("0.0.0.0/0, ::/0", "10.8.0.0/16, ::/0", "100.90.1.2/32", "10.8.0.2/32, fd00::2/128", "DNS = 10.255.255.2", "DNS = 10.8.0.1, home.arpa")
	p, err := parseProfile(split.Replace(good))
	if err != nil || fmt.Sprint(p.routes(), p.DNS, p.Domains) != "[10.8.0.0/16 ::/1 8000::/1] [10.8.0.1] [home.arpa]" {
		t.Errorf("%+v %v", p, err)
	}
}

// Settings saved by 0.1 must survive the update.
func TestOldConfig(t *testing.T) {
	var c Config
	if err := json.Unmarshal([]byte(`{"Windscribe":true,"Active":"NY","Profiles":{"NY":{"Host":"x"}}}`), &c); err != nil || !c.WireGuard || c.Profiles["NY"].Host != "x" {
		t.Errorf("%+v %v", c, err)
	}
}

func TestFirewallRules(t *testing.T) {
	for _, lan := range []bool{true, false} {
		rules := pfRules(lan, []string{"utun8475"})
		if !strings.HasSuffix(rules, "block return out quick all\n") {
			t.Error("rules must end by blocking everything")
		}
		if strings.Contains(rules, "192.168") != lan {
			t.Errorf("lan=%v not respected", lan)
		}
		if lan && strings.Index(rules, "port { 53, 853 }") > strings.Index(rules, "192.168") {
			t.Error("DNS to the router must be blocked before LAN is allowed")
		}
		for _, l := range strings.Split(strings.TrimSpace(rules), "\n") {
			if strings.HasPrefix(l, "pass") && !strings.HasSuffix(l, "no state") {
				t.Errorf("stateful rule could leak after the tunnel drops: %s", l)
			}
		}
		f := t.TempDir() + "/pf.conf"
		os.WriteFile(f, []byte(rules), 0600)
		if out, err := exec.Command("/sbin/pfctl", "-n", "-f", f).CombinedOutput(); err != nil {
			t.Errorf("pfctl rejects the rules: %s", out)
		}
	}
}

func TestDefaultRoute(t *testing.T) {
	gw, iface, err := parseDefaultRoute("Destination Gateway Flags Netif\ndefault link#27 UCSIg utun4\n0/1 utun9 UScg utun9\ndefault 192.168.1.9 UGScIg en0\ndefault 192.168.1.1 UGScg en0\n")
	if gw != "192.168.1.1" || iface != "en0" || err != nil {
		t.Fatal(gw, iface, err)
	}
	if _, _, err := parseDefaultRoute("default link#27 UCSg utun4\n"); err == nil {
		t.Fatal("a tunnel is not a physical route")
	}
	if _, _, err := parseDefaultRoute("default 192.168.1.1 UGScIg en0\n"); err == nil {
		t.Fatal("a scoped route left behind does not mean the Mac is online")
	}
}

func TestOverall(t *testing.T) {
	for _, c := range []struct {
		want  string
		retry bool
		s     Status
	}{
		{"off", true, Status{}},
		{"blocked", true, Status{Privacy: true, PrivacyActive: true}},
		{"partial", true, Status{Privacy: true}}, // pf is not working, so nothing is blocked
		{"partial", true, Status{Privacy: true, WireGuard: true, WireGuardUp: true, FullTunnel: true}},
		{"blocked", false, Status{Privacy: true, PrivacyActive: true, WireGuard: true}},
		{"blocked", true, Status{Privacy: true, PrivacyActive: true, Tailscale: true, TailscaleState: "Running"}},
		{"reconnecting", true, Status{WireGuard: true, Privacy: true, PrivacyActive: true, FullTunnel: true}},
		{"blocked", true, Status{WireGuard: true, Privacy: true, PrivacyActive: true}}, // a split tunnel never carries public traffic
		{"blocked", true, Status{WireGuard: true, WireGuardUp: true, Privacy: true, PrivacyActive: true, TailscaleState: "Running"}},
		{"connected", true, Status{WireGuard: true, WireGuardUp: true}},
		{"partial", false, Status{WireGuard: true}},
		{"connected", true, Status{Tailscale: true, TailscaleState: "Running"}},
		{"partial", true, Status{Tailscale: true, TailscaleState: "NeedsLogin"}},
		{"partial", true, Status{WireGuard: true, WireGuardUp: true, Tailscale: true}}, // tailscaled does not start
		{"reconnecting", true, Status{WireGuard: true, WireGuardUp: true, Tailscale: true, TailscaleState: "Starting"}},
		{"reconnecting", true, Status{WireGuard: true, Tailscale: true, TailscaleState: "Running"}},
		{"partial", true, Status{Tailscale: true, TailscaleState: "Running", Account: "1", Accounts: []Account{{ID: "1", On: true}, {ID: "2", On: true, State: "NeedsLogin"}}}},
		{"connected", true, Status{Cisco: true, CiscoUp: true}},
		{"reconnecting", true, Status{Cisco: true, WireGuard: true, WireGuardUp: true}},
		{"connected", true, Status{OpenVPN: true, OpenVPNUp: true}},
		{"reconnecting", true, Status{OpenVPN: true, Cisco: true, CiscoUp: true}},
		{"partial", true, Status{OpenVPN: true, Tailscale: true, TailscaleState: "NeedsLogin"}},
		{"blocked", true, Status{Privacy: true, PrivacyActive: true, OpenVPN: true, OpenVPNUp: true}}, // never carries public traffic
		{"connected", true, Status{WireGuard: true, WireGuardUp: true, Tailscale: true, TailscaleState: "Running"}},
		{"connected", true, Status{Tailscale: true, TailscaleState: "Running", ExitNode: "n", ExitUp: true}},
		{"connected", true, Status{Tailscale: true, TailscaleState: "Running", ExitNode: "n", ExitUp: true, Privacy: true, PrivacyActive: true}},
		{"blocked", true, Status{Tailscale: true, TailscaleState: "Running", ExitNode: "n", Privacy: true, PrivacyActive: true}}, // the exit node is offline
		{"partial", true, Status{WireGuard: true, WireGuardUp: true, Tailscale: true, TailscaleState: "Running", ExitNode: "n"}},
		{"partial", true, Status{WireGuard: true, WireGuardUp: true, Privacy: true, FullTunnel: true}}, // pf check failed
		{"connected", true, Status{WireGuard: true, WireGuardUp: true, Privacy: true, PrivacyActive: true, FullTunnel: true}},
	} {
		if got := overall(c.s, c.retry); got != c.want {
			t.Errorf("got %s, want %s for %+v", got, c.want, c.s)
		}
	}
}

func TestRedact(t *testing.T) {
	in := "8.8.4.4 100.90.1.2 100.64.0.0/10 192.168.1.1 100.100.100.100 host.tail1234.ts.net 2606:4700::1111 fd7a:115c:a1e0::1 fe80::1 a1:b2:c3:d4:e5:f6 128.0.0.0/1 127.0.0.1"
	want := "<public-ip> <tailnet-ip> 100.64.0.0/10 192.168.1.1 100.100.100.100 <tailnet>.ts.net <ipv6> <ipv6> fe80::1 <mac> 128.0.0.0/1 127.0.0.1"
	if got := redact(in); got != want {
		t.Errorf("\n got %s\nwant %s", got, want)
	}
	if got := redact("nas.Home.example.com home.example.com example.com", "home.example.com"); got != "<tailnet> <tailnet> example.com" {
		t.Errorf("Headscale names: %s", got)
	}
}

func TestControlURL(t *testing.T) {
	for in, want := range map[string]string{
		"": "", "hs.example.com": "https://hs.example.com", "http://192.168.1.5:8080/": "http://192.168.1.5:8080",
		"file:///etc/passwd": "error", "https://": "error", "https://a.example/web": "error", "https://me:pw@a.example": "error", "a b": "error",
	} {
		got, err := controlURL(in)
		if err != nil {
			got = "error"
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}

func TestParseHandshake(t *testing.T) {
	if !parseHandshake("last_handshake_time_sec=0\n").IsZero() {
		t.Error("0 means never")
	}
	if got := parseHandshake("public_key=ab\nlast_handshake_time_sec=1700000000\n"); !got.Equal(time.Unix(1700000000, 0)) {
		t.Error(got)
	}
}
