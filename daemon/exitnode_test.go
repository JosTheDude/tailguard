package main

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestRouteCommands(t *testing.T) {
	for in, want := range map[string]string{
		"-q -n add -inet 0.0.0.0/0 -iface utun8472":        "-q -n add -inet 0.0.0.0/1 -iface utun8472|-q -n add -inet 128.0.0.0/1 -iface utun8472",
		"-q -n delete -inet6 ::/0 -iface utun8472":         "-q -n delete -inet6 ::/1 -iface utun8472|-q -n delete -inet6 8000::/1 -iface utun8472",
		"-q -n delete -inet 100.64.0.0/10 -iface utun8472": "-q -n delete -inet 100.64.0.0/10 -iface utun8472",
	} {
		cmds, _ := routeCommands(strings.Fields(in))
		got := []string{}
		for _, c := range cmds {
			got = append(got, strings.Join(c, " "))
		}
		if !reflect.DeepEqual(got, strings.Split(want, "|")) {
			t.Errorf("%s: got %q", in, got)
		}
	}
}

func TestRouteInterface(t *testing.T) {
	if got := parseRouteInterface("   route to: default\ndestination: default\n       mask: 128.0.0.0\n  interface: utun8472\n      flags: <UP>\n"); got != "utun8472" {
		t.Error(got)
	}
	if got := parseRouteInterface("route: writing to routing socket: not in table\n"); got != "" {
		t.Error(got)
	}
}

func TestSetSearch(t *testing.T) {
	file := filepath.Join(t.TempDir(), "resolver", "search.tailguard")
	for _, c := range [][2]string{{"example.ts.net", searchMark + "search example.ts.net\n"}, {"", ""}, {"", ""}, {"bad\nnameserver 192.0.2.1", ""}} {
		if err := setSearch(file, c[0]); err != nil {
			t.Fatal(err)
		}
		if b, _ := os.ReadFile(file); string(b) != c[1] {
			t.Errorf("%q: got %q", c[0], b)
		}
	}
}

func TestCiscoPath(t *testing.T) {
	full, partial := &tunnel{full: true}, &tunnel{}
	for name, c := range map[string]struct {
		e    *Engine
		want path
	}{
		"WireGuard":                       {&Engine{tun: full}, path{tun: full}},
		"exit node":                       {&Engine{exit: "n"}, path{exit: true}},
		"exit node and partial WireGuard": {&Engine{exit: "n", tun: partial}, path{exit: true}},
	} {
		if got, _ := c.e.ciscoPath(); got != c.want {
			t.Errorf("%s: got %+v", name, got)
		}
	}
	if got, _ := (&Engine{tun: partial}).ciscoPath(); got.tun != nil || got.exit {
		t.Errorf("no carrier: got %+v", got)
	}
}
