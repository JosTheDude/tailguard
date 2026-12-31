package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"golang.org/x/net/publicsuffix"
)

const (
	ciscoTun     = "utun8473"
	resolverMark = "# Added by Tailguard\n"
)

var resolverDir = "/etc/resolver" // a variable for tests

// path is how the VPN server is reached. A change means its host route must be replaced.
type path struct {
	tun       *tunnel // WireGuard, when it is up and carries public traffic
	exit      bool    // or the exit node, when one is chosen
	gw, iface string  // otherwise the physical network
}

// The kinds of other VPN, as openconnect names them. An app from before 0.5 sends none and means Cisco.
var vpnKinds = map[string]string{"cisco": "anyconnect", "": "anyconnect", "globalprotect": "gp", "fortinet": "fortinet"}

// cisco supervises openconnect, which only moves packets: the daemon sets the interface, routes and DNS.
// It runs every kind of VPN that is not WireGuard or Tailscale. Cisco was the first, and openconnect passes on all their settings under Cisco's names.
type cisco struct {
	cmd      *exec.Cmd
	events   *os.File // where its script's settings arrive
	proto    string
	host     string // with its port, if that is not 443
	endpoint netip.Addr
	token    string
	via      path
	ip       string // set once the tunnel is configured
	up       bool
	done     chan struct{}
}

// startOpenconnect runs openconnect. event gets the settings the server sent, and exited gets the last thing openconnect said.
func startOpenconnect(bin, script, proto, token string, args []string, event func(*cisco, map[string]string), exited func(*cisco, string)) (*cisco, error) {
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	args = append([]string{
		"--protocol=" + proto, "--non-inter", "--cookie-on-stdin", "--no-system-trust",
		"--reconnect-timeout=3600", "--interface=" + ciscoTun, "--script='" + script + "' cisco-event"}, args...)
	cmd := exec.Command(bin, args...)
	var stderr bytes.Buffer // short: errors only, progress goes to stdout
	cmd.Stdin, cmd.Stderr = strings.NewReader(token+"\n"), &stderr
	cmd.ExtraFiles = []*os.File{w} // fd 3, where cisco-event writes
	err = cmd.Start()
	w.Close()
	if err != nil {
		r.Close()
		return nil, err
	}
	c := &cisco{cmd: cmd, events: r, done: make(chan struct{})}
	go func() {
		defer r.Close()
		for d := json.NewDecoder(r); ; {
			var env map[string]string
			if err := d.Decode(&env); err != nil {
				return
			}
			event(c, env)
		}
	}()
	go func() {
		cmd.Wait()
		lines := strings.Split(strings.TrimSpace(stderr.String()), "\n")
		close(c.done)
		exited(c, lines[len(lines)-1])
	}()
	return c, nil
}

// stop ends openconnect. SIGHUP leaves the session on the server, so its token works again; SIGTERM logs it off.
func (c *cisco) stop(keep bool) {
	c.events.Close() // or its script, waiting for us to read, would keep done open for ever
	sig := syscall.SIGTERM
	if keep {
		sig = syscall.SIGHUP
	}
	c.cmd.Process.Signal(sig)
	select {
	case <-c.done:
	case <-time.After(5 * time.Second):
		c.cmd.Process.Kill()
		<-c.done
	}
}

// ciscoEvent is what openconnect runs as its script: it hands the settings to the daemon and changes nothing.
func ciscoEvent(w io.Writer) error {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if k == "reason" || strings.HasPrefix(k, "INTERNAL_IP4_") || strings.HasPrefix(k, "CISCO_SPLIT_") || k == "CISCO_DEF_DOMAIN" {
			env[k] = v
		}
	}
	return json.NewEncoder(w).Encode(env)
}

type ciscoNet struct {
	addr    netip.Addr
	mtu     int
	dns     []netip.Addr
	domains []string // names the DNS servers are used for
	routes  []netip.Prefix
}

// Each route is a command to run and each domain a file to write, while everything else waits.
const maxPushed = 500

// parseCisco refuses anything but a split tunnel, so public traffic is not handed to the server.
// shortcut: IPv4 only, upgrade when a server sends IPv6 routes.
func parseCisco(host string, env map[string]string) (n ciscoNet, err error) {
	if n.addr, err = netip.ParseAddr(env["INTERNAL_IP4_ADDRESS"]); err != nil {
		return n, errors.New("the server sent no address")
	}
	if n.addr == magicDNS || startsZero(n.addr) {
		return n, errors.New("the server sent an address that is not allowed")
	}
	if n.mtu, err = intIn(env["INTERNAL_IP4_MTU"], 576, 1500); err != nil {
		return n, errors.New("the server sent a bad MTU")
	}
	for _, s := range strings.Fields(env["INTERNAL_IP4_DNS"]) {
		a, err := netip.ParseAddr(s)
		if err != nil || startsZero(a) || cgnat.Contains(a) { // tailnet addresses, MagicDNS included, belong to tailscaled
			return n, errors.New("the server sent a bad DNS server")
		}
		if a.Is4() { // openconnect lists IPv6 servers here too, and the tunnel cannot reach them
			n.dns = append(n.dns, a)
		}
	}
	// The organisation's own domain always counts: servers often leave it out and rely on taking over all DNS
	names := strings.FieldsFunc(env["CISCO_SPLIT_DNS"]+" "+env["CISCO_DEF_DOMAIN"], func(r rune) bool { return r == ',' || r == ' ' })
	if own, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		names = append(names, own)
	}
	for _, d := range names {
		d = strings.ToLower(strings.Trim(d, "."))
		// Whole suffixes such as "com" are refused, and tailnet names belong to tailscaled
		if _, err := publicsuffix.EffectiveTLDPlusOne(d); err != nil || !domainName.MatchString(d) || d == "ts.net" || strings.HasSuffix(d, ".ts.net") {
			log.Printf("cisco: skipped a DNS domain the server sent")
		} else if !slices.Contains(n.domains, d) {
			n.domains = append(n.domains, d)
		}
	}
	public := 0
	count, _ := strconv.Atoi(env["CISCO_SPLIT_INC"])
	if max(count, len(n.domains), len(n.dns)) > maxPushed {
		return n, errors.New("the server sent too many routes or domains")
	}
	for i := range count {
		k := fmt.Sprintf("CISCO_SPLIT_INC_%d_", i)
		p, err := netip.ParsePrefix(env[k+"ADDR"] + "/" + env[k+"MASKLEN"])
		if err != nil || !p.Addr().Is4() {
			return n, errors.New("the server sent a bad route")
		}
		if p.Bits() < 8 {
			return n, errors.New("the VPN wants to carry all of your traffic, which Tailguard does not allow")
		}
		if startsZero(p.Addr()) {
			return n, errors.New("the server sent a bad route")
		}
		if p.Overlaps(cgnat) {
			log.Printf("cisco: skipped %s, it belongs to the tailnet", p)
			continue
		}
		p = p.Masked()
		if !p.Addr().IsPrivate() {
			public += 1 << (32 - p.Bits())
		}
		n.routes = append(n.routes, p)
	}
	if public > 1<<28 { // many narrow routes can add up to everything
		return n, errors.New("the VPN wants to carry most of your traffic, which Tailguard does not allow")
	}
	if len(n.routes) == 0 {
		return n, errors.New("the VPN wants to carry all of your traffic, which Tailguard does not allow. " +
			"If it has another group, try that")
	}
	return n, nil
}

// startsZero finds the addresses that macOS's route command reads as others: it takes 0.100.64.0/18 for 100.64.0.0/18.
func startsZero(a netip.Addr) bool { return a.Is4() && a.As4()[0] == 0 }

// checkAddress refuses this Mac an address that a tailnet already uses, because it would stop reaching that device.
func (e *Engine) checkAddress(ip netip.Addr) error {
	if !cgnat.Contains(ip) {
		return nil // skips asking tailscaled
	}
	s, a := e.status(), ip.String()
	if s.SelfIP == a || slices.ContainsFunc(s.Devices, func(d Device) bool { return d.IP == a }) ||
		slices.ContainsFunc(s.Accounts, func(t Account) bool { return t.IP == a }) {
		return errors.New("the server gave this Mac the address of a Tailscale device")
	}
	return nil
}

// apply sets up an interface. Resolver files start with mark, so only their owner removes them.
func (n ciscoNet) apply(tun, mark string) error {
	ip := n.addr.String()
	if _, err := run("/sbin/ifconfig", tun, "inet", ip, ip, "netmask", "255.255.255.255", "mtu", strconv.Itoa(n.mtu), "up"); err != nil {
		return err
	}
	routes := n.routes
	for _, d := range n.dns {
		routes = append(routes, netip.PrefixFrom(d, d.BitLen()))
	}
	for _, p := range routes {
		if err := addRoute(p, tun, true); err != nil {
			return err
		}
	}
	if len(n.dns) == 0 {
		return nil
	}
	text := mark
	for _, d := range n.dns {
		text += "nameserver " + d.String() + "\n"
	}
	if err := os.MkdirAll(resolverDir, 0755); err != nil {
		return err
	}
	for _, d := range n.domains {
		file := filepath.Join(resolverDir, d)
		if _, err := os.Lstat(file); err == nil {
			log.Printf("cisco: left %s alone, it is not ours", file) // ours were cleared before connecting
		} else if err := os.WriteFile(file, []byte(text), 0644); err != nil {
			return err
		}
	}
	return nil
}

func clearResolvers(mark string) {
	files, _ := filepath.Glob(resolverDir + "/*")
	for _, f := range files {
		if b, err := os.ReadFile(f); err == nil && strings.HasPrefix(string(b), mark) {
			os.Remove(f)
		}
	}
}

// startCisco connects with a session token from the app's sign-in window. The token is never written to disk, so a
// session that ends stays ended until the user signs in again.
func (e *Engine) startCisco(kind, server, token string) error {
	proto, ok := vpnKinds[kind]
	if !ok {
		return errors.New("unknown kind of VPN")
	}
	host, port, hasPort := strings.Cut(server, ":")
	if _, err := intIn(port, 1, 65535); hasPort && err != nil {
		return errors.New("that is not a port")
	}
	if !domainName.MatchString(host) || !strings.Contains(host, ".") {
		return errors.New("that is not a server name")
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.report()
	e.stopCisco(false)
	if o := otherVPN(); o != "" {
		return fmt.Errorf("another VPN is using %s. Quit it, then try again", o)
	}
	ip, err := e.lookup(host)
	if err != nil {
		return err
	}
	return e.openCisco(proto, server, ip, token)
}

// resumeCisco turns a kept session back on. If the server has ended it, openconnect exits and the user signs in again.
func (e *Engine) resumeCisco() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.report()
	if e.kept == nil {
		return errors.New("the session ended. Turn it on to sign in again")
	}
	// Checked first, so being offline does not use up the session
	if _, _, err := physicalRoute(); err != nil {
		return err
	}
	if o := otherVPN(); o != "" {
		return fmt.Errorf("another VPN is using %s. Quit it, then try again", o)
	}
	k := e.kept
	e.kept, e.ciscoErr = nil, nil
	return e.openCisco(k.proto, k.host, k.endpoint, k.token)
}

func (e *Engine) openCisco(proto, host string, ip netip.Addr, token string) error {
	c, err := runOpenconnect(proto, host, ip, token, e.ciscoChanged,
		func(c *cisco, last string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.cisco != c {
				return // we stopped it
			}
			log.Printf("cisco: openconnect exited: %s", last)
			e.stopCisco(false)
			e.ciscoErr = errors.New("the session ended. Turn it on to sign in again")
			e.report()
		})
	if err != nil {
		return err
	}
	c.proto, c.host, c.endpoint, c.token = proto, host, ip, token
	e.cisco = c
	e.routeCisco()
	return nil
}

func runOpenconnect(proto, host string, ip netip.Addr, token string, event func(*cisco, map[string]string), exited func(*cisco, string)) (*cisco, error) {
	name, _, _ := strings.Cut(host, ":")
	return startOpenconnect(filepath.Join(home, "openconnect"), filepath.Join(home, "tailguardd"), proto, token,
		[]string{"--cafile=/etc/ssl/cert.pem", "--resolve=" + name + ":" + ip.String(), host}, event, exited)
}

func (e *Engine) ciscoChanged(c *cisco, env map[string]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.cisco != c {
		return
	}
	switch env["reason"] {
	case "connect":
		n, err := parseCisco(strings.Split(c.host, ":")[0], env)
		if err == nil {
			err = e.checkAddress(n.addr)
		}
		if err == nil {
			err = n.apply(ciscoTun, resolverMark)
		}
		if err != nil {
			log.Printf("cisco: %v", err)
			e.stopCisco(false)
			e.ciscoErr = err
			break
		}
		c.ip, c.up = n.addr.String(), true
	case "attempt-reconnect":
		c.up = false
	case "reconnect":
		c.up = true
	}
	e.report()
}

// stopCisco turns the tunnel off. With keep the session stays signed in, to be resumed; without, any session is logged off.
func (e *Engine) stopCisco(keep bool) {
	e.ciscoErr = nil
	if c := e.cisco; c != nil {
		e.cisco = nil
		clearResolvers(resolverMark)
		c.stop(keep) // destroys the interface, and its routes with it
		e.unroute(c.endpoint)
		if keep {
			e.kept = c
		}
	}
	if k := e.kept; k != nil && !keep {
		e.kept = nil
		if err := logOff(func(event func(*cisco, map[string]string), exited func(*cisco, string)) (*cisco, error) {
			return runOpenconnect(k.proto, k.host, k.endpoint, k.token, event, exited)
		}); err != nil {
			log.Printf("cisco: could not log off, the session stays until the server ends it: %v", err)
		}
	}
}

// logOff ends a kept session. Only a connected openconnect can say goodbye, so it connects for a moment, without
// routes or DNS.
func logOff(start func(event func(*cisco, map[string]string), exited func(*cisco, string)) (*cisco, error)) error {
	connected, ended := make(chan struct{}, 9), make(chan string, 1)
	c, err := start(func(*cisco, map[string]string) { connected <- struct{}{} }, // the script only runs once connected
		func(_ *cisco, last string) { ended <- last })
	if err != nil {
		return err
	}
	select {
	case <-connected:
		c.stop(false)
		return nil
	case last := <-ended:
		return errors.New(last)
	case <-time.After(4 * time.Second): // quitting waits for this
		c.stop(false)
		return errors.New("the server did not answer")
	}
}

// ciscoPath is the way public traffic goes, so the session comes from the same address as the sign-in.
func (e *Engine) ciscoPath() (via path, to []string) {
	switch {
	case e.tun != nil && e.tun.full:
		return path{tun: e.tun}, []string{"-interface", wgTun}
	case e.exit != "":
		return path{exit: true}, []string{"-interface", tsTun}
	}
	via.gw, via.iface, _ = physicalRoute()
	return via, []string{via.gw}
}

// routeServer points the route to a VPN server the way public traffic goes, and says whether its connection has to move.
func (e *Engine) routeServer(ip netip.Addr, old *path) bool {
	via, to := e.ciscoPath()
	shared := e.tun != nil && e.tun.endpoint == ip
	if shared { // WireGuard's own route to it serves both. Through WireGuard, WireGuard would carry itself
		via = path{tun: e.tun, gw: e.tun.gw, iface: e.tun.iface}
	}
	if via == *old {
		return false
	}
	*old = via
	if shared {
		return true
	}
	run("/sbin/route", "-n", "delete", "-host", ip.String())
	if via == (path{}) {
		return false // offline
	}
	if _, err := run("/sbin/route", append([]string{"-n", "add", "-host", ip.String()}, to...)...); err != nil {
		log.Printf("route to the VPN server: %v", err)
	}
	return true
}

// unroute removes the route to a VPN server, unless another VPN that is on uses the same one.
func (e *Engine) unroute(ip netip.Addr) {
	if e.tun != nil && e.tun.endpoint == ip || e.cisco != nil && e.cisco.endpoint == ip || e.ovpn != nil && e.ovpn.endpoint == ip {
		return
	}
	run("/sbin/route", "-n", "delete", "-host", ip.String())
}

// rerouteServer makes the next check add the route to ip again, after WireGuard removed it.
func (e *Engine) rerouteServer(ip netip.Addr) {
	if e.cisco != nil && e.cisco.endpoint == ip {
		e.cisco.via = path{}
	}
	if e.ovpn != nil && e.ovpn.endpoint == ip {
		e.ovpn.via = path{}
	}
}

// routeCisco keeps the VPN server reachable outside its own tunnel.
func (e *Engine) routeCisco() {
	if e.cisco != nil && e.routeServer(e.cisco.endpoint, &e.cisco.via) && e.cisco.ip != "" {
		e.cisco.cmd.Process.Signal(syscall.SIGUSR2) // reconnect now rather than after a timeout
	}
}
