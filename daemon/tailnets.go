package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"maps"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/net/publicsuffix"
	"tailscale.com/ipn/ipnstate"
)

// SavedTailnet is one Tailscale login. Its ID is its folder in stateDir, which holds its keys.
type SavedTailnet struct {
	ID    string
	Name  string // as last seen, to list it while it is off
	Login string // empty until logged in
	On    bool
}

const (
	firstTailnet = "tailscale"
	maxTailnets  = 16
	// Every file for tailnets starts with this. Not resolverMark, because they have to outlive a Cisco session.
	tailnetMark = "# Added by Tailguard for Tailscale\n"
)

// Two tailscaleds would delete each other's DNS settings, so only the main one may write them.
const noDNSProfile = `(version 1)(allow default)
(deny file-write* (subpath "/private/etc/resolver"))
(deny process-exec (literal "/usr/sbin/scutil"))`

func (c *Config) tailnet(id string) *SavedTailnet {
	for i := range c.Tailnets {
		if c.Tailnets[i].ID == id {
			return &c.Tailnets[i]
		}
	}
	return nil
}

// fixTailnets makes sure there is a main tailnet and that it is on, alone unless several are allowed.
func (c *Config) fixTailnets() {
	if len(c.Tailnets) == 0 {
		c.Tailnets = []SavedTailnet{{ID: firstTailnet}} // also where 0.3 and earlier kept their only login
	}
	if m := c.tailnet(c.Main); m == nil || !m.On {
		i := max(0, slices.IndexFunc(c.Tailnets, func(s SavedTailnet) bool { return s.On }))
		c.Main, c.Tailnets[i].On = c.Tailnets[i].ID, true
	}
	for i := range c.Tailnets {
		c.Tailnets[i].On = c.Tailnets[i].On && (c.SeveralTailnets || c.Tailnets[i].ID == c.Main)
	}
}

// extras lists the tailnets that are on beside the main one.
func (c *Config) extras() (ids []string) {
	for _, s := range c.Tailnets {
		if s.On && s.ID != c.Main {
			ids = append(ids, s.ID)
		}
	}
	return ids
}

// turnOn connects a tailnet beside the main one, or instead of it unless several are allowed.
func (c *Config) turnOn(id string) {
	c.tailnet(id).On = true
	if !c.SeveralTailnets {
		c.Main = id
	}
	c.fixTailnets()
}

// freeTailnet turns on a login nobody finished, or a new one.
func (c *Config) freeTailnet() (string, error) {
	for i := range c.Tailnets {
		if c.Tailnets[i].Login == "" {
			id := c.Tailnets[i].ID
			c.turnOn(id)
			return id, nil
		}
	}
	for n := 1; n <= maxTailnets; n++ {
		id := firstTailnet
		if n > 1 {
			id += "-" + strconv.Itoa(n)
		}
		if c.tailnet(id) == nil {
			c.Tailnets = append(c.Tailnets, SavedTailnet{ID: id})
			c.turnOn(id)
			return id, nil
		}
	}
	return "", fmt.Errorf("Tailguard keeps up to %d tailnets. Remove one first", maxTailnets)
}

// extraTun names a tailnet's interface while it is not the main one: utun8474 and up.
func extraTun(id string) string {
	n, err := strconv.Atoi(strings.TrimPrefix(id, firstTailnet+"-"))
	if err != nil {
		n = 1
	}
	return "utun" + strconv.Itoa(8473+n)
}

func ourTun(name string) bool {
	n, err := strconv.Atoi(strings.TrimPrefix(name, "utun"))
	return err == nil && n >= 8470 && n <= 8473+maxTailnets
}

func (e *Engine) extraTuns() (tuns []string) {
	for _, id := range e.cfg.extras() {
		tuns = append(tuns, extraTun(id))
	}
	return tuns
}

// running returns a tailnet's tailscaled, or nil.
func (e *Engine) running(id string) *tailnet {
	if id == e.cfg.Main {
		return e.ts
	}
	return e.more[id]
}

// applyTailnets starts and stops tailscaleds to match the config. One that becomes the main tailnet, or stops being it, restarts.
func (e *Engine) applyTailnets() {
	c := &e.cfg
	on := c.Tailscale && !c.Paused
	var old []*tailnet
	if e.ts != nil && (!on || e.ts.id != c.Main) {
		old, e.ts = append(old, e.ts), nil
	}
	for id, t := range e.more {
		if !on || !slices.Contains(c.extras(), id) {
			old = append(old, t)
			delete(e.more, id)
		}
	}
	stopTailnets(old)
	e.tsErr = nil
	if !on {
		return
	}
	if e.ts == nil {
		e.exit = "" // it was the last one's
		e.ts, e.tsErr = e.startTailscale(c.Main, tsTun, tsSocket)
	}
	for _, id := range c.extras() {
		if e.more[id] != nil {
			continue
		}
		t, err := e.startTailscale(id, extraTun(id), filepath.Join(filepath.Dir(tsSocket), id+".sock"))
		if err != nil {
			e.tsErr = errors.Join(e.tsErr, err)
			continue
		}
		e.more[id] = t
		maps.DeleteFunc(e.peerRoutes, func(_ netip.Prefix, tun string) bool { return tun == t.tun }) // they went with the old interface
	}
}

func (e *Engine) startTailscale(id, tun, socket string) (*tailnet, error) {
	if o := otherVPN(); o != "" {
		return nil, fmt.Errorf("another VPN is using %s. Quit it, then reconnect", o)
	}
	started := time.Now()
	t, err := startTailnet(filepath.Join(home, "tailscaled"), filepath.Join(stateDir, id), socket, tun, id != e.cfg.Main, e.refresh, func(t *tailnet) {
		e.mu.Lock()
		if time.Since(started) > 5*time.Minute {
			e.crashes[id] = 0
		}
		wait := min(3*time.Second<<min(e.crashes[id], 7), 5*time.Minute)
		e.crashes[id]++
		e.mu.Unlock()
		time.Sleep(wait)
		e.mu.Lock()
		defer e.mu.Unlock()
		switch t {
		case e.ts:
			e.ts = nil
		case e.more[id]:
			delete(e.more, id)
		default:
			return
		}
		e.apply()
	})
	if err != nil {
		return nil, err
	}
	t.id = id
	return t, nil
}

func stopTailnets(all []*tailnet) {
	var wg sync.WaitGroup
	for _, t := range all {
		wg.Go(t.stop)
	}
	wg.Wait()
}

func (e *Engine) stopAllTailnets() {
	all := slices.Collect(maps.Values(e.more))
	if e.ts != nil {
		all = append(all, e.ts)
	}
	e.ts = nil
	clear(e.more)
	stopTailnets(all)
}

// addTailnet starts a new login.
func (e *Engine) addTailnet(server string) error {
	control, err := controlURL(server)
	if err != nil {
		return err
	}
	if !e.on() {
		return errors.New("turn Tailscale on first")
	}
	id := ""
	if err := e.change(func(c *Config) (err error) {
		if e.rememberTailnets() != nil { // a login still loading would look like an unfinished one, and be replaced
			return errors.New("Tailscale is still starting. Try again in a moment")
		}
		e.loginID = "none" // so a link from an earlier login is not opened
		id, err = c.freeTailnet()
		return err
	}); err != nil {
		return err
	}
	return e.withTailnet(id, func(t *tailnet, ctx context.Context) error {
		for { // it may have only just been started
			if _, err := t.client.StatusWithoutPeers(ctx); err == nil {
				return t.addAccount(ctx, control)
			}
			select {
			case <-ctx.Done():
				return errors.New("tailscaled did not start")
			case <-time.After(100 * time.Millisecond):
			}
		}
	})
}

func (e *Engine) on() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.cfg.Tailscale && !e.cfg.Paused
}

// turnTailnet connects or disconnects a saved tailnet.
func (c *Config) turnTailnet(id string, on bool) error {
	s := c.tailnet(id)
	switch {
	case s == nil:
		return errors.New("no such tailnet")
	case !on && s.On && !slices.ContainsFunc(c.Tailnets, func(o SavedTailnet) bool { return o.On && o.ID != id }):
		return errors.New("this is the only tailnet that is on. Turn Tailscale off instead")
	}
	if on {
		c.turnOn(id)
		return nil
	}
	s.On = false
	c.fixTailnets()
	return nil
}

func (c *Config) useTailnet(id string) error {
	s := c.tailnet(id)
	if s == nil {
		return errors.New("no such tailnet")
	}
	s.On, c.Main = true, id
	c.fixTailnets()
	return nil
}

// deleteTailnet forgets a login and its keys on this Mac only: the tailnet still lists the device.
func (e *Engine) deleteTailnet(id string) error {
	return e.change(func(c *Config) error {
		if c.tailnet(id) == nil {
			return errors.New("no such tailnet")
		}
		if t := e.running(id); t != nil {
			t.stop()
			if t == e.ts {
				e.ts = nil
			}
			delete(e.more, id)
		}
		if err := os.RemoveAll(filepath.Join(stateDir, id)); err != nil {
			return err
		}
		c.Tailnets = slices.DeleteFunc(c.Tailnets, func(s SavedTailnet) bool { return s.ID == id })
		c.fixTailnets()
		return nil
	})
}

// rememberTailnets saves the names of new logins, so they can be listed while they are off. It fails if it could not ask.
func (e *Engine) rememberTailnets() (err error) {
	changed := false
	for i := range e.cfg.Tailnets {
		s := &e.cfg.Tailnets[i]
		if t := e.running(s.ID); t != nil {
			name, login, aerr := t.account()
			if aerr != nil {
				err = aerr
			} else if login != "" && (name != s.Name || login != s.Login) {
				s.Name, s.Login, changed = name, login, true
			}
		}
	}
	if changed {
		if err := e.save(); err != nil {
			log.Printf("could not save the tailnet's name: %v", err)
		}
	}
	return err
}

// routeTailnets connects what tailscaled cannot for tailnets beside the main one: routes, because each would claim the
// whole Tailscale range, and names, because all of them answer on 100.100.100.100.
func (e *Engine) routeTailnets() {
	if e.ts == nil && len(e.more) > 0 {
		return // it is restarting, and without its devices we cannot tell which addresses clash
	}
	var mainStatus *ipnstate.Status
	var err error
	if e.ts != nil {
		if mainStatus, err = e.ts.status(); err != nil {
			e.again.Reset(30 * time.Second) // starting or busy: leave everything as it is until it answers
			return
		}
	}
	routes, files, search := map[netip.Prefix]string{}, map[string]string{}, []string{}
	taken := addresses(mainStatus)
	for _, id := range e.cfg.extras() {
		t := e.more[id]
		if t == nil {
			continue
		}
		st, err := t.status()
		if err != nil {
			e.again.Reset(30 * time.Second)
			return
		}
		if st.BackendState != "Running" {
			continue
		}
		if len(st.TailscaleIPs) == 0 || !hasAddress(t.tun, st.TailscaleIPs[0]) {
			e.again.Reset(500 * time.Millisecond) // a route added before its address would use the wrong one
			continue
		}
		for _, p := range st.Peer {
			for _, ip := range p.TailscaleIPs {
				if !taken[ip] {
					routes[netip.PrefixFrom(ip, ip.BitLen())] = t.tun
				}
			}
		}
		maps.Copy(taken, addresses(st))
		if d := magicDomain(st); d != "" && d != magicDomain(mainStatus) && t.names != nil {
			if _, err := publicsuffix.EffectiveTLDPlusOne(d); err != nil || !domainName.MatchString(d) {
				log.Printf("%s: left out a DNS domain that is too broad", id) // or its server could answer for all of .com
				continue
			}
			files[filepath.Join(resolverDir, d)] = fmt.Sprintf("nameserver 127.0.0.1\nport %d\n", t.names.LocalAddr().(*net.UDPAddr).Port)
			search = append(search, d)
		}
	}
	// With an exit node tailscaled replaces its files with a default resolver, and macOS ignores the search domain it sets there
	if d := magicDomain(mainStatus); domainName.MatchString(d) && (e.exit != "" || len(search) > 0) {
		search = slices.Insert(search, 0, d)
	}
	if len(search) > 0 {
		files[filepath.Join(resolverDir, "search.tailguard")] = "search " + strings.Join(search, " ") + "\n"
	}
	if err := writeResolvers(resolverDir, files); err != nil {
		log.Printf("tailnet names: %v", err)
	}

	for p, tun := range e.peerRoutes {
		if routes[p] != tun {
			deleteRoute(p, tun)
			delete(e.peerRoutes, p)
		}
	}
	for p, tun := range routes {
		if e.peerRoutes[p] == "" {
			if err := addRoute(p, tun, false); err != nil {
				log.Printf("%s: could not add a device's route: %v", tun, err)
				continue
			}
			e.peerRoutes[p] = tun
		}
	}
}

func addresses(st *ipnstate.Status) map[netip.Addr]bool {
	out := map[netip.Addr]bool{}
	if st == nil {
		return out
	}
	for _, ip := range st.TailscaleIPs {
		out[ip] = true
	}
	for _, p := range st.Peer {
		for _, ip := range p.TailscaleIPs {
			out[ip] = true
		}
	}
	return out
}

func magicDomain(st *ipnstate.Status) string {
	if st == nil || st.CurrentTailnet == nil || !st.CurrentTailnet.MagicDNSEnabled {
		return ""
	}
	return st.CurrentTailnet.MagicDNSSuffix
}

func hasAddress(iface string, ip netip.Addr) bool {
	i, err := net.InterfaceByName(iface)
	if err != nil {
		return false
	}
	addrs, _ := i.Addrs()
	return slices.ContainsFunc(addrs, func(a net.Addr) bool {
		p, err := netip.ParsePrefix(a.String())
		return err == nil && p.Addr() == ip
	})
}

// writeResolvers makes our files in dir exactly these, and leaves everyone else's alone.
func writeResolvers(dir string, files map[string]string) error {
	var errs []error
	old, _ := filepath.Glob(dir + "/*")
	have := map[string]string{}
	for _, f := range old {
		b, _ := os.ReadFile(f)
		text, ours := strings.CutPrefix(string(b), tailnetMark)
		if ours && files[f] == "" {
			errs = append(errs, os.Remove(f))
		} else if ours {
			have[f] = text
		} else if files[f] != "" {
			delete(files, f)
			errs = append(errs, fmt.Errorf("left %s alone, it is not ours", f))
		}
	}
	if len(files) > 0 {
		errs = append(errs, os.MkdirAll(dir, 0755))
	}
	for f, text := range files {
		if have[f] != text {
			errs = append(errs, os.WriteFile(f, []byte(tailnetMark+text), 0644))
		}
	}
	return errors.Join(errs...)
}

// serveNames answers macOS's lookups for one tailnet's devices, by asking its tailscaled over its socket.
func serveNames(conn net.PacketConn, ask func(ctx context.Context, name, kind string) ([]byte, error)) {
	for {
		buf := make([]byte, 1500)
		n, from, err := conn.ReadFrom(buf)
		if err != nil {
			return
		}
		go func() {
			if reply := answerName(buf[:n], ask); reply != nil {
				conn.WriteTo(reply, from)
			}
		}()
	}
}

func answerName(query []byte, ask func(ctx context.Context, name, kind string) ([]byte, error)) []byte {
	var p dnsmessage.Parser
	h, err := p.Start(query)
	if err != nil || h.Response {
		return nil
	}
	q, err := p.Question()
	if err != nil {
		return nil
	}
	var m dnsmessage.Message // devices only have addresses, so anything else gets an empty answer
	if q.Type == dnsmessage.TypeA || q.Type == dnsmessage.TypeAAAA {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		b, err := ask(ctx, q.Name.String(), strings.TrimPrefix(q.Type.String(), "Type"))
		if err != nil || m.Unpack(b) != nil {
			m = dnsmessage.Message{Header: dnsmessage.Header{RCode: dnsmessage.RCodeServerFailure}}
		}
	}
	m.ID, m.Response, m.RecursionDesired, m.RecursionAvailable = h.ID, true, h.RecursionDesired, true
	m.Questions = []dnsmessage.Question{q}
	reply, err := m.Pack()
	if err != nil {
		return nil
	}
	return reply
}
