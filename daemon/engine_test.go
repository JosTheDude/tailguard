package main

import (
	"io"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"tailscale.com/client/local"
)

// fakeMac stands in for the commands that change the system, and records them.
type fakeMac struct {
	pfOn, broken bool
	calls        []string
}

func (m *fakeMac) run(stdin, name string, args ...string) (string, error) {
	c := filepath.Base(name) + " " + strings.Join(args, " ")
	m.calls = append(m.calls, c)
	switch {
	case strings.HasPrefix(c, "netstat"):
		return "default 192.0.2.1 UGScg en0\n", nil
	case c == "pfctl -E":
		m.pfOn = !m.broken
		return "Token : 42\n", nil
	case c == "pfctl -s info" && m.pfOn:
		return "Status: Enabled", nil
	case c == "pfctl -s rules":
		return `anchor "com.apple/*" all`, nil
	case strings.HasPrefix(c, "pfctl -a") && strings.HasSuffix(c, "-s rules"):
		return "block return out quick all", nil
	}
	return "", nil
}

func (m *fakeMac) count(call string) (n int) {
	for _, c := range m.calls {
		if strings.HasPrefix(c, call) {
			n++
		}
	}
	return n
}

// testEngine has a system of its own, so nothing here can reach the real one.
func testEngine(t *testing.T) (*Engine, *fakeMac, *[]Status) {
	m, said := &fakeMac{}, &[]Status{}
	oldRun, oldConfig, oldToken, oldResolver := runIn, configPath, tokenPath, resolverDir
	dir := t.TempDir()
	runIn, configPath, tokenPath, resolverDir = m.run, dir+"/config.json", dir+"/pf-token", dir
	e := newEngine(func(s Status) { *said = append(*said, s) })
	t.Cleanup(func() {
		e.timer.Stop()
		e.pfTimer.Stop()
		e.again.Stop()
		runIn, configPath, tokenPath, resolverDir = oldRun, oldConfig, oldToken, oldResolver
	})
	return e, m, said
}

// silent is a tailnet whose tailscaled does not answer.
func silent(t *testing.T, tun string) *tailnet {
	return &tailnet{tun: tun, client: &local.Client{Socket: filepath.Join(t.TempDir(), "none"), UseSocketOnly: true, OmitAuth: true}}
}

func TestPrivacyHoldsPF(t *testing.T) {
	e, m, said := testEngine(t)
	m.pfOn = true // another app's doing
	e.cfg.Privacy = true
	e.guard()
	if b, _ := os.ReadFile(tokenPath); m.count("pfctl -E") != 1 || string(b) != "42" {
		t.Errorf("did not take its own reference: %q", m.calls)
	}
	m.pfOn = false
	e.networkChanged(false) // WireGuard is off
	if !m.pfOn || e.pfErr != nil {
		t.Errorf("did not turn pf back on: %v", e.pfErr)
	}
	m.pfOn, m.broken = false, true
	e.recheck()
	if n := len(*said); n == 0 || (*said)[n-1].PrivacyActive || (*said)[n-1].PrivacyError == "" {
		t.Errorf("still says it is active: %+v", *said)
	}
	e.cfg.Privacy, m.calls = false, nil
	if e.recheck(); len(m.calls) != 0 {
		t.Errorf("touched pf with privacy mode off: %q", m.calls)
	}
}

func TestBusyTailscaleKeepsRoutes(t *testing.T) {
	e, m, _ := testEngine(t)
	device := netip.MustParsePrefix("100.64.0.9/32")
	names := filepath.Join(resolverDir, "b.ts.net")
	os.WriteFile(names, []byte(tailnetMark+"port 1\n"), 0644)
	e.ts, e.exit, e.exitVia = silent(t, tsTun), "node", path{gw: "192.0.2.1", iface: "en0"}
	e.more["tailscale-2"] = silent(t, "utun8475")
	e.peerRoutes[device] = "utun8475"
	e.cfg.SeveralTailnets = true
	e.cfg.Tailnets = []SavedTailnet{{ID: "tailscale", On: true}, {ID: "tailscale-2", On: true}}
	check := func(what string) {
		t.Helper()
		_, err := os.Stat(names)
		if m.count("route") != 0 || err != nil || !maps.Equal(e.peerRoutes, map[netip.Prefix]string{device: "utun8475"}) {
			t.Errorf("%s: %v, %q, %v", what, e.peerRoutes, m.calls, err)
		}
	}
	e.routeExit()
	check("both busy")
	if e.exit != "node" {
		t.Error("forgot the exit node")
	}
	e.ts, e.exitVia = nil, path{}
	e.routeExit()
	check("main one restarting")
	if e.exit != "" {
		t.Error("kept the exit node of a tailnet that is gone")
	}
	clear(e.more)
	e.routeExit()
	if _, err := os.Stat(names); err == nil || m.count("route") != 1 || len(e.peerRoutes) != 0 {
		t.Errorf("did not clean up after turning off: %v, %q", e.peerRoutes, m.calls)
	}
}

func TestDamagedConfig(t *testing.T) {
	e, _, _ := testEngine(t)
	if e.cfg.Privacy = true; e.save() != nil || !loadConfig().Privacy {
		t.Fatal("did not come back")
	}
	os.WriteFile(configPath, []byte(`{"Profiles":{"home`), 0600)
	if c := loadConfig(); c.Privacy || !c.Reconnect {
		t.Errorf("not fresh: %+v", c)
	}
	aside, _ := filepath.Glob(configPath + ".damaged-*")
	if len(aside) != 1 {
		t.Fatal("lost the damaged file")
	}
	if b, _ := os.ReadFile(aside[0]); !slices.Equal(b, []byte(`{"Profiles":{"home`)) {
		t.Errorf("changed it: %s", b)
	}
	os.WriteFile(tokenPath, []byte("42"), 0600)
	os.WriteFile(configPath, nil, 0600)
	if !loadConfig().Privacy {
		t.Error("unblocked a Mac that was blocked")
	}
}

// WireGuard's route to its own server is the only one that works for another VPN at the same address.
func TestSharedServer(t *testing.T) {
	server := netip.MustParseAddr("198.51.100.7")
	host := "-host " + server.String()
	for name, set := range map[string]func(*Engine, bool){
		"cisco": func(e *Engine, on bool) {
			if e.cisco = nil; on {
				e.cisco = &cisco{endpoint: server}
			}
		},
		"openvpn": func(e *Engine, on bool) {
			if e.ovpn = nil; on {
				e.ovpn = &openvpn{endpoint: server}
			}
		},
	} {
		e, m, _ := testEngine(t)
		route := func() string {
			m.calls = nil
			e.routeCisco()
			e.routeOpenVPN()
			return strings.Join(slices.DeleteFunc(m.calls, func(c string) bool { return !strings.Contains(c, host) }), "; ")
		}
		direct := "route -n delete " + host + "; route -n add " + host + " 192.0.2.1"
		set(e, true)
		if got := route(); got != direct {
			t.Errorf("%s: alone: %q", name, got)
		}
		e.tun = &tunnel{endpoint: server, gw: "192.0.2.1", iface: "en0", full: true}
		if got := route(); got != "" {
			t.Errorf("%s: WireGuard started: %q", name, got)
		}
		m.calls = nil
		if e.unroute(server); m.count("route") != 0 {
			t.Errorf("%s: took WireGuard's route: %q", name, m.calls)
		}
		e.tun = nil // which removes its route
		if got := route(); got != direct {
			t.Errorf("%s: WireGuard stopped: %q", name, got)
		}
		e.rerouteServer(server) // WireGuard failed to start
		if got := route(); got != direct {
			t.Errorf("%s: WireGuard failed: %q", name, got)
		}
		e.tun = &tunnel{endpoint: netip.MustParseAddr("198.51.100.8"), full: true}
		if got := route(); !strings.HasSuffix(got, host+" -interface "+wgTun) {
			t.Errorf("%s: another server: %q", name, got)
		}
		e.tun = nil
		set(e, false)
		m.calls = nil
		if e.unroute(server); m.count("route -n delete "+host) != 1 {
			t.Errorf("%s: left its route: %q", name, m.calls)
		}
	}
}

func TestTailnetAddressRefused(t *testing.T) {
	e, _, _ := testEngine(t)
	dir, _ := os.MkdirTemp("/tmp", "tstest") // a socket's path has to be short
	defer os.RemoveAll(dir)
	l, err := net.Listen("unix", dir+"/s")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"BackendState":"Running","TailscaleIPs":["100.90.1.1"],"Peer":{"nodekey:`+strings.Repeat("ab", 32)+`":{"ID":"n1","TailscaleIPs":["100.90.1.2"]}}}`)
	})}
	go srv.Serve(l)
	defer srv.Close()
	e.ts = &tailnet{tun: tsTun, client: &local.Client{Socket: dir + "/s", UseSocketOnly: true, OmitAuth: true}}
	for ip, ok := range map[string]bool{"100.90.1.1": false, "100.90.1.2": false, "100.90.1.3": true, "10.0.0.2": true} {
		if err := e.checkAddress(netip.MustParseAddr(ip)); (err == nil) != ok {
			t.Errorf("%s: %v", ip, err)
		}
	}
}

func TestDiagnosticsHideQuestion(t *testing.T) {
	e, _, _ := testEngine(t)
	e.ovpn = &openvpn{question: "Code sent to sam@example.org"}
	if d := e.diagnostics(); strings.Contains(d, "sam@") {
		t.Error("has the server's question")
	}
}

func TestLargeRequest(t *testing.T) {
	e, _, _ := testEngine(t)
	app, helper := net.Pipe()
	defer app.Close()
	go (&Server{conns: map[net.Conn]bool{}}).handle(helper, e)
	go io.WriteString(app, `{"op":"openvpn-import","config":"`+strings.Repeat("x", 200_000)+`"}`+"\n")
	b := make([]byte, 1000)
	n, err := app.Read(b)
	if err != nil || !strings.Contains(string(b[:n]), `"done":"openvpn-import"`) {
		t.Errorf("%s %v", b[:n], err)
	}
}
