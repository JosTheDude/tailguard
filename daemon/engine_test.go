package main

import (
	"maps"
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
