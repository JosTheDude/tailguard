package main

import (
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
