package main

import (
	"context"
	"errors"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"tailscale.com/ipn"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
)

// tailscaled finds `route` on its PATH. Here that is a link to tailguardd, which runs routeShim.
const shimDir = home + "/shim"

// routeCommands turns tailscaled's exit node route, a literal default route, into two halves. The Mac's own
// default route already holds that slot: adding a second fails, and deleting it could take the Mac's instead.
func routeCommands(args []string) (cmds [][]string, halves []netip.Prefix) {
	for from, to := range map[string][]string{"0.0.0.0/0": {"0.0.0.0/1", "128.0.0.0/1"}, "::/0": {"::/1", "8000::/1"}} {
		if i := slices.Index(args, from); i >= 0 {
			for _, half := range to {
				c := slices.Clone(args)
				c[i] = half
				cmds, halves = append(cmds, c), append(halves, netip.MustParsePrefix(half))
			}
			return cmds, halves
		}
	}
	return [][]string{args}, nil
}

// skipRoute reports whether to leave a route to tailguardd. Every tailnet asks for the whole Tailscale range and the same
// DNS address, which only the main one can have. The others get a route per device from routeTailnets.
func skipRoute(args []string) bool {
	if len(args) == 0 {
		return false
	}
	tun := args[len(args)-1]
	i := slices.IndexFunc(args, func(a string) bool { return strings.Contains(a, "/") })
	if i < 0 || !ourTun(tun) {
		return false
	}
	p, err := netip.ParsePrefix(args[i])
	if err != nil {
		return false
	}
	if tun != tsTun && (p.Bits() == 0 || tsaddr.CGNATRange().Contains(p.Addr()) || tsaddr.TailscaleULARange().Contains(p.Addr())) {
		return true
	}
	// Two tailnets can offer the same subnet. The first one keeps it, so the other must not delete it.
	if slices.Contains(args, "delete") && p.Bits() > 0 {
		holder := routeInterface(p)
		return holder != tun && ourTun(holder)
	}
	return false
}

func routeShim(args []string) error {
	if skipRoute(args) {
		return nil
	}
	cmds, halves := routeCommands(args)
	for i, c := range cmds {
		if halves != nil && slices.Contains(args, "delete") && routeInterface(halves[i]) != tsTun {
			continue // WireGuard has it now
		}
		cmd := exec.Command("/sbin/route", c...)
		cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		if err := cmd.Run(); err != nil {
			return err
		}
	}
	return nil
}

// routeInterface asks the kernel which interface a network goes to.
func routeInterface(p netip.Prefix) string {
	family := "-inet"
	if p.Addr().Is6() {
		family = "-inet6"
	}
	out, _ := run("/sbin/route", "-n", "get", family, "-net", p.String())
	return parseRouteInterface(out)
}

func parseRouteInterface(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "interface: "); ok {
			return v
		}
	}
	return ""
}

// exitRouted reports whether public IPv4 traffic really enters the tailnet.
func exitRouted() bool {
	return routeInterface(netip.MustParsePrefix("0.0.0.0/1")) == tsTun && routeInterface(netip.MustParsePrefix("128.0.0.0/1")) == tsTun
}

// setExit chooses the peer that carries public traffic, or none. The local network stays reachable, as with WireGuard.
func (t *tailnet) setExit(ctx context.Context, id string) error {
	_, err := t.client.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:         ipn.Prefs{ExitNodeID: tailcfg.StableNodeID(id), ExitNodeAllowLANAccess: true},
		ExitNodeIDSet: true, ExitNodeIPSet: true, ExitNodeAllowLANAccessSet: true,
	})
	return err
}

func (t *tailnet) exitNode(ctx context.Context) (string, error) {
	p, err := t.client.GetPrefs(ctx)
	if err != nil {
		return "", err
	}
	return string(p.ExitNodeID), nil
}

// useExit moves public traffic to an exit node, taking over from WireGuard, or back to normal if id is empty.
func (e *Engine) useExit(t *tailnet, ctx context.Context, id string) error {
	if id != "" {
		// Checked before WireGuard is turned off for it
		st, err := t.status()
		if err != nil {
			return err
		}
		if !slices.ContainsFunc(devices(st, t.id), func(d Device) bool { return d.ID == id && d.Exit && d.Online }) {
			return errors.New("that exit node is offline or no longer offered")
		}
		if e.wireGuardFull() {
			e.cfg.WireGuard = false
			if err := e.save(); err != nil {
				return err
			}
			e.disconnect()
			e.wgErr = nil
		}
	}
	return t.setExit(ctx, id)
}

// wireGuardFull reports whether WireGuard is on with a profile that carries public traffic.
func (e *Engine) wireGuardFull() bool {
	p := e.cfg.Profiles[e.cfg.Active]
	return e.cfg.WireGuard && !e.cfg.Paused && p != nil && p.routesAll()
}

// routeExit keeps at most one carrier of public traffic. tailscaled remembers an exit node per tailnet, so one can
// come back with a restart or a switch; WireGuard wins then. It also gives tailscaled its own way out.
func (e *Engine) routeExit() {
	if e.ts == nil {
		e.exit = ""
	} else {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		// It cannot answer while it is starting or busy. That does not mean the exit node is gone.
		if id, err := e.ts.exitNode(ctx); err == nil {
			e.exit = id
		}
		if e.exit != "" && e.wireGuardFull() {
			if err := e.ts.setExit(ctx, ""); err != nil {
				log.Printf("exit node: %v", err)
			}
			for i := 0; i < 20 && routeInterface(netip.MustParsePrefix("0.0.0.0/1")) == tsTun; i++ {
				time.Sleep(100 * time.Millisecond) // WireGuard needs the same routes next
			}
			e.exit = ""
		}
	}
	e.routeTailnets()
	// tailscaled's sockets are bound to the physical interface, where the halves would hide the default route.
	// An open WireGuard tunnel already keeps this route, and deletes it when it closes.
	via := path{}
	if e.exit != "" && e.tun == nil {
		via.gw, via.iface, _ = physicalRoute()
	}
	if via == e.exitVia {
		return
	}
	if old := e.exitVia; old.gw != "" && (e.tun == nil || e.tun.gw != old.gw || e.tun.iface != old.iface) {
		scopedDefault("delete", old.gw, old.iface)
	}
	e.exitVia = via
	if via.gw != "" {
		scopedDefault("delete", via.gw, via.iface)
		if err := scopedDefault("add", via.gw, via.iface); err != nil {
			log.Printf("exit node: %v", err)
			e.exitVia = path{} // try again on the next change
		}
	}
}
