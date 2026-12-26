package main

import (
	"bufio"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

// WireGuard re-keys every two minutes while keepalives flow, so an older handshake means the tunnel is dead.
const handshakeStale = 180 * time.Second

type tunnel struct {
	dev      *device.Device
	endpoint netip.Addr
	gw       string
	iface    string
	since    time.Time
}

func openTunnel(p *Profile, endpoint netip.Addr) (t *tunnel, err error) {
	gw, iface, err := physicalRoute()
	if err != nil {
		return nil, err
	}
	nt, err := tun.CreateTUN(wgTun, p.MTU)
	if err != nil {
		return nil, fmt.Errorf("could not create the tunnel interface: %w", err)
	}
	dev := device.NewDevice(nt, conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf})
	t = &tunnel{dev: dev, endpoint: endpoint, gw: gw, iface: iface, since: time.Now()}
	defer func() {
		if err != nil {
			t.close()
			t = nil
		}
	}()

	var cmds [][]string
	v6 := false
	for _, a := range p.Addresses {
		ip := a.Addr().String()
		if a.Addr().Is4() {
			cmds = append(cmds, []string{"/sbin/ifconfig", wgTun, "inet", ip, ip, "netmask", "255.255.255.255", "alias"})
		} else {
			v6 = true
			cmds = append(cmds, []string{"/sbin/ifconfig", wgTun, "inet6", ip, "prefixlen", "128", "alias"})
		}
	}
	if !v6 {
		// Still claim IPv6, so it is dropped inside the tunnel instead of leaving around it.
		cmds = append(cmds, []string{"/sbin/ifconfig", wgTun, "inet6", "fe80::1", "prefixlen", "64", "alias"})
	}
	run("/sbin/route", "-n", "delete", "-host", endpoint.String()) // stale route from the previous network
	scopedDefault("delete", gw, iface)
	cmds = append(cmds,
		[]string{"/sbin/ifconfig", wgTun, "up"},
		[]string{"/sbin/route", "-n", "add", "-host", endpoint.String(), gw},
	)
	for _, d := range p.DNS {
		family := "-inet"
		if d.Is6() {
			family = "-inet6"
		}
		cmds = append(cmds, []string{"/sbin/route", "-n", "add", family, "-host", d.String(), "-interface", wgTun})
	}
	for _, r := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		cmds = append(cmds, []string{"/sbin/route", "-n", "add", "-inet", "-net", r, "-interface", wgTun})
	}
	for _, r := range []string{"::/1", "8000::/1"} {
		cmds = append(cmds, []string{"/sbin/route", "-n", "add", "-inet6", "-net", r, "-interface", wgTun})
	}
	// tailscaled binds its sockets to the physical interface, where the /1 routes would hide the default route.
	if err = scopedDefault("add", gw, iface); err != nil {
		return t, err
	}
	if err = dev.IpcSet(p.uapi(endpoint)); err != nil {
		return t, fmt.Errorf("WireGuard rejected the profile")
	}
	for _, c := range cmds {
		if _, err = run(c[0], c[1:]...); err != nil {
			return t, err
		}
	}
	if err = setDNS(p.DNS); err != nil {
		return t, err
	}
	return t, dev.Up()
}

func (t *tunnel) close() {
	clearDNS()
	run("/sbin/route", "-n", "delete", "-host", t.endpoint.String())
	scopedDefault("delete", t.gw, t.iface)
	t.dev.Close() // destroys the interface, and its routes with it
}

// handshake returns when the server last proved it holds the right key, or zero.
func (t *tunnel) handshake() time.Time {
	s, err := t.dev.IpcGet()
	if err != nil {
		return time.Time{}
	}
	return parseHandshake(s)
}

func parseHandshake(uapi string) time.Time {
	sc := bufio.NewScanner(strings.NewReader(uapi))
	for sc.Scan() {
		if v, ok := strings.CutPrefix(sc.Text(), "last_handshake_time_sec="); ok {
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				return time.Unix(n, 0)
			}
		}
	}
	return time.Time{}
}

// scopedDefault adds or deletes a default route that only sockets bound to iface can use.
func scopedDefault(op, gw, iface string) error {
	_, err := run("/sbin/route", "-n", op, "-inet", "-ifscope", iface, "-net", "default", gw)
	return err
}
