package main

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"maps"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"tailscale.com/net/netmon"
	"tailscale.com/util/eventbus"
)

// Config is what the user asked for. It is saved root-only because profiles contain keys.
type Config struct {
	WireGuard       bool `json:"Windscribe"` // its name up to 0.1, kept so saved settings still load
	Tailscale       bool
	Privacy         bool
	LAN             bool
	Reconnect       bool
	KeepCisco       bool // turning Cisco off leaves its session signed in
	Paused          bool // the app was quit: leave the network alone until it is opened again
	Active          string
	Profiles        map[string]*Profile
	Tailnets        []SavedTailnet
	SeveralTailnets bool              // beta: more than one may be on
	Main            string            // the tailnet that has exit nodes and tailscaled's own routes and DNS
	Endpoints       map[string]string // last known server addresses, for when lookups fail
	WARP            *warpAccount      `json:",omitempty"` // this Mac's registration, whose profile is Profiles[warpName]
	LastProfile     string            // the WireGuard profile to go back to after WARP
	OpenVPN         map[string]*ovpnProfile
	ActiveOpenVPN   string
}

// Status is everything the app may see. It never contains keys.
type Status struct {
	Version         string    `json:"version"`
	State           string    `json:"state"` // off, connected, partial, reconnecting, blocked
	WireGuard       bool      `json:"wireguard"`
	WireGuardUp     bool      `json:"wireguardUp"`
	WireGuardError  string    `json:"wireguardError"`
	FullTunnel      bool      `json:"fullTunnel"` // the active profile carries public traffic
	Tailscale       bool      `json:"tailscale"`
	TailscaleState  string    `json:"tailscaleState"`
	TailscaleError  string    `json:"tailscaleError"`
	Tailnet         string    `json:"tailnet"`
	SelfIP          string    `json:"selfIP"`
	LoginURL        string    `json:"loginURL"`
	Accounts        []Account `json:"accounts"`
	Account         string    `json:"account"` // the main one's ID, which the fields around this describe
	SeveralTailnets bool      `json:"severalTailnets"`
	Devices         []Device  `json:"devices"`
	ExitNode        string    `json:"exitNode"` // the chosen one's ID, working or not
	ExitUp          bool      `json:"exitUp"`   // it carries public traffic
	Privacy         bool      `json:"privacy"`
	PrivacyActive   bool      `json:"privacyActive"`
	PrivacyError    string    `json:"privacyError"`
	LAN             bool      `json:"lan"`
	Reconnect       bool      `json:"reconnect"`
	Cisco           bool      `json:"cisco"`
	CiscoUp         bool      `json:"ciscoUp"`
	CiscoIP         string    `json:"ciscoIP"`
	CiscoError      string    `json:"ciscoError"`
	CiscoKept       bool      `json:"ciscoKept"` // off, but still signed in
	KeepCisco       bool      `json:"keepCisco"`
	Profiles        []string  `json:"profiles"`
	Active          string    `json:"active"`     // never WARP: the WireGuard profile that is or would be used
	WARP            bool      `json:"warp"`       // this Mac is registered
	WARPActive      bool      `json:"warpActive"` // WARP, not a WireGuard profile, is what the WireGuard fields above describe

	OpenVPN         bool             `json:"openvpn"`
	OpenVPNUp       bool             `json:"openvpnUp"`
	OpenVPNIP       string           `json:"openvpnIP"`
	OpenVPNError    string           `json:"openvpnError"`
	OpenVPNProfiles []OpenVPNProfile `json:"openvpnProfiles"`
	OpenVPNActive   string           `json:"openvpnActive"`
	OpenVPNURL      string           `json:"openvpnURL"`      // a web sign-in the server is waiting for, always https
	OpenVPNQuestion string           `json:"openvpnQuestion"` // what the server asks, such as for a one-time code
}

// OpenVPNProfile is what the app needs to know to connect. The config, which has keys, stays here.
type OpenVPNProfile struct {
	Name      string `json:"name"`
	Host      string `json:"host"`
	Login     bool   `json:"login"`     // needs a username and password
	Challenge string `json:"challenge"` // text of a question to ask together with them
}

type Engine struct {
	mu         sync.Mutex // held for every change, so routes, DNS and pf only ever have one writer
	cfg        Config
	tun        *tunnel
	ts         *tailnet                // the main tailnet
	more       map[string]*tailnet     // the others that are on
	peerRoutes map[netip.Prefix]string // the routes to their devices, and the interface of each
	loginID    string                  // the tailnet last asked to log in
	cisco      *cisco                  // not in Config: session tokens stay in memory
	kept       *cisco                  // turned off, but its session is still signed in
	exit       string                  // the chosen exit node's ID
	exitVia    path                    // the scoped default route it needs
	loaded     string                  // the pf rules in force
	pfErr      error
	wgErr      error
	tsErr      error
	ciscoErr   error
	ovpn       *openvpn // not in Config: like Cisco, it is started by hand
	ovpnErr    error
	failures   int
	network    string // the network last tried, so our own interface changes do not look like new ones
	timer      *time.Timer
	pfTimer    *time.Timer    // checks pf while privacy mode is on
	again      *time.Timer    // refreshes once a tailnet should be ready
	crashes    map[string]int // of each tailnet's tailscaled in a row
	publish    func(Status)
}

func newEngine(publish func(Status)) *Engine {
	e := &Engine{publish: publish, more: map[string]*tailnet{}, peerRoutes: map[netip.Prefix]string{}, crashes: map[string]int{}, cfg: loadConfig()}
	if e.cfg.Profiles == nil {
		e.cfg.Profiles = map[string]*Profile{}
	}
	if e.cfg.Endpoints == nil {
		e.cfg.Endpoints = map[string]string{}
	}
	if e.cfg.OpenVPN == nil {
		e.cfg.OpenVPN = map[string]*ovpnProfile{}
	}
	e.cfg.fixTailnets()
	e.cfg.fixWARP()
	e.timer = time.AfterFunc(time.Hour, e.tick)
	e.timer.Stop()
	e.pfTimer = time.AfterFunc(time.Hour, func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.recheck()
	})
	e.pfTimer.Stop()
	e.again = time.AfterFunc(time.Hour, e.refresh)
	e.again.Stop()
	return e
}

// loadConfig reads the saved config. A damaged one is set aside rather than overwritten, because it holds the
// profiles' keys, and privacy mode stays on if it was.
func loadConfig() Config {
	c := Config{Reconnect: true, LAN: true}
	b, err := os.ReadFile(configPath)
	if errors.Is(err, os.ErrNotExist) {
		return c
	}
	if err == nil {
		err = json.Unmarshal(b, &c)
	}
	if err != nil {
		aside := fmt.Sprintf("%s.damaged-%d", configPath, time.Now().Unix())
		log.Printf("config unreadable, starting fresh and keeping it as %s: %v", aside, errors.Join(err, os.Rename(configPath, aside)))
		if _, err := os.Stat(tokenPath); err == nil { // only there while privacy mode is on
			c.Privacy = true
		}
	}
	return c
}

func (e *Engine) save() error {
	b, err := json.Marshal(e.cfg)
	if err != nil {
		return err
	}
	tmp := configPath + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil { // synced, or losing power could leave it empty
		return err
	}
	return os.Rename(tmp, configPath)
}

func (e *Engine) start() {
	e.mu.Lock()
	defer e.mu.Unlock()
	clearDNS() // left behind if we crashed
	clearResolvers(resolverMark)
	clearResolvers(ovpnMark)
	for _, id := range e.cfg.extras() {
		if e.cfg.tailnet(id).Login == "" { // a login nobody finished
			os.RemoveAll(filepath.Join(stateDir, id))
			e.cfg.Tailnets = slices.DeleteFunc(e.cfg.Tailnets, func(s SavedTailnet) bool { return s.ID == id })
		}
	}
	for _, ip := range e.cfg.Endpoints {
		run("/sbin/route", "-n", "delete", "-host", ip)
	}
	if gw, iface, err := physicalRoute(); err == nil {
		scopedDefault("delete", gw, iface)
	}
	e.apply()
	mon, err := netmon.New(eventbus.New(), func(string, ...any) {})
	if err != nil {
		log.Printf("network monitor: %v", err)
		return
	}
	mon.RegisterChangeCallback(func(d *netmon.ChangeDelta) { e.networkChanged(d.TimeJumped()) })
	mon.Start()
}

// change edits the config, saves it, then makes the system match.
func (e *Engine) change(edit func(*Config) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if err := edit(&e.cfg); err != nil {
		return err
	}
	if err := e.save(); err != nil {
		return err
	}
	e.failures = 0
	e.apply()
	return nil
}

// apply makes the system match the config. Order matters: block first, unblock last.
func (e *Engine) apply() {
	c := &e.cfg
	if c.Paused {
		e.stopCisco(false) // first, because logging off can need WireGuard
		e.stopOpenVPN()
	}
	e.guard()
	e.routeExit() // first, because WireGuard may need its routes
	if c.WireGuard && !c.Paused {
		if e.tun == nil {
			e.connect()
		}
	} else {
		e.disconnect()
		e.wgErr = nil
	}
	e.applyTailnets()
	e.routeExit()
	e.routeCisco()
	e.routeOpenVPN()
	if !c.Privacy || c.Paused {
		pfDisable()
		e.loaded, e.pfErr = "", nil
	}
	e.report()
}

// guard blocks everything outside the tunnels while privacy mode is on, and repairs that if another app undid it.
func (e *Engine) guard() {
	if !e.cfg.Privacy || e.cfg.Paused {
		return
	}
	e.pfTimer.Reset(time.Minute)
	rules := pfRules(e.cfg.LAN, e.extraTuns())
	if e.loaded == rules && pfCheck() == nil {
		e.pfErr = nil
		return
	}
	e.pfErr = pfEnable(rules)
	e.loaded = rules
	if e.pfErr != nil {
		log.Printf("privacy mode: %v", e.pfErr)
	}
}

// recheck is guard for when nothing else is about to report.
func (e *Engine) recheck() {
	old := text(e.pfErr)
	e.guard()
	if text(e.pfErr) != old {
		e.report()
	}
}

func (e *Engine) connect() {
	e.wgErr = e.open()
	if e.wgErr != nil {
		log.Printf("wireguard: %v", e.wgErr)
		e.retry()
		return
	}
	e.timer.Reset(500 * time.Millisecond)
}

func (e *Engine) open() error {
	p := e.cfg.Profiles[e.cfg.Active]
	if p == nil {
		return errors.New("import a WireGuard profile first")
	}
	if o := otherVPN(); o != "" {
		return fmt.Errorf("another VPN is using %s. Quit it, then reconnect", o)
	}
	gw, iface, err := physicalRoute()
	if err != nil {
		return err
	}
	e.network = gw + iface
	ip, err := e.lookup(p.Host)
	if err != nil {
		return err
	}
	if e.tun, err = openTunnel(p, ip); err != nil {
		e.rerouteServer(ip)
	}
	return err
}

// lookup finds a VPN server's address, falling back to the last one that worked.
func (e *Engine) lookup(host string) (netip.Addr, error) {
	ip, err := resolveEndpoint(host)
	if err != nil {
		if last, perr := netip.ParseAddr(e.cfg.Endpoints[host]); perr == nil {
			return last, nil
		}
		return ip, err
	}
	if e.cfg.Endpoints[host] != ip.String() {
		e.cfg.Endpoints[host] = ip.String()
		return ip, e.save()
	}
	return ip, nil
}

func (e *Engine) disconnect() {
	e.timer.Stop()
	if e.tun != nil {
		e.tun.close()
		e.tun = nil
	}
}

// retry backs off from 5 seconds to 5 minutes. With no network at all it waits for one instead.
func (e *Engine) retry() {
	if _, _, err := physicalRoute(); err != nil || !e.cfg.Reconnect || e.cfg.Profiles[e.cfg.Active] == nil {
		return
	}
	e.timer.Reset(min(5*time.Second<<min(e.failures, 6), 5*time.Minute))
	e.failures++
}

// tick checks the tunnel: quickly while connecting, then once per handshake lifetime.
func (e *Engine) tick() {
	e.mu.Lock()
	defer e.mu.Unlock()
	var hs time.Time
	if e.tun != nil {
		hs = e.tun.handshake()
		if time.Since(hs) >= handshakeStale && time.Since(e.tun.since) < 15*time.Second {
			e.timer.Reset(500 * time.Millisecond)
			return // still connecting, so nothing new to do or report
		}
	}
	defer e.routeCisco()
	defer e.routeOpenVPN()
	defer e.routeExit()
	if !e.cfg.WireGuard || e.cfg.Paused {
		return
	}
	e.guard()
	if e.tun == nil {
		e.connect()
		e.report()
		return
	}
	switch {
	case time.Since(hs) < handshakeStale:
		e.failures, e.wgErr = 0, nil
		e.timer.Reset(time.Until(hs.Add(handshakeStale + time.Second)))
	default:
		// In privacy mode pf keeps blocking while the tunnel is down.
		e.disconnect()
		e.wgErr = errors.New("the VPN server is not responding")
		e.retry()
	}
	e.report()
}

func (e *Engine) networkChanged(woke bool) {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.routeCisco()
	defer e.routeOpenVPN()
	defer e.routeExit()
	e.recheck()
	if !e.cfg.WireGuard || e.cfg.Paused {
		return
	}
	gw, iface, err := physicalRoute()
	switch {
	case err != nil:
		e.disconnect()
		e.wgErr, e.network = err, ""
	case e.network != gw+iface && (e.tun != nil || e.cfg.Reconnect):
		e.disconnect()
		e.failures = 0
		e.connect()
	case woke && e.tun != nil:
		e.tun.since = time.Now() // time for a new handshake, the last one is from before the sleep
		e.timer.Reset(time.Second)
		return
	default:
		return
	}
	e.report()
}

func (e *Engine) reconnect() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.disconnect()
	e.stopAllTailnets()
	e.failures = 0
	e.apply()
}

func (e *Engine) refresh() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.guard()
	e.rememberTailnets()
	e.routeExit()
	e.routeCisco()
	e.routeOpenVPN()
	e.report()
}

// withTailnet runs a login or an exit node change, then reports the result. An empty ID means the main tailnet.
func (e *Engine) withTailnet(id string, f func(*tailnet, context.Context) error) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	id = cmp.Or(id, e.cfg.Main)
	t := e.running(id)
	if t == nil {
		return cmp.Or(e.tsErr, errors.New("turn Tailscale on first"))
	}
	e.loginID = id
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	defer e.report()
	defer e.routeCisco()
	defer e.routeOpenVPN()
	defer e.routeExit()
	return f(t, ctx)
}

// shutdown releases what we own. On a plain restart privacy mode keeps blocking, so there is no gap.
func (e *Engine) shutdown() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.stopCisco(false)
	e.stopOpenVPN()
	e.disconnect()
	e.stopAllTailnets()
	e.routeExit()
	if !e.cfg.Privacy || e.cfg.Paused {
		pfDisable()
	}
}

func (e *Engine) report() { e.publish(e.status()) }

func (e *Engine) status() Status {
	c := e.cfg
	s := Status{
		Version: version, WireGuard: c.WireGuard, Tailscale: c.Tailscale, Privacy: c.Privacy, LAN: c.LAN,
		Reconnect: c.Reconnect, Active: c.Active, Profiles: slices.Sorted(maps.Keys(c.Profiles)), Devices: []Device{}, Accounts: []Account{},
		WireGuardError: text(e.wgErr), TailscaleError: text(e.tsErr), PrivacyError: text(e.pfErr),
		Cisco: e.cisco != nil, CiscoError: text(e.ciscoErr), CiscoKept: e.kept != nil, KeepCisco: c.KeepCisco, SeveralTailnets: c.SeveralTailnets,
		PrivacyActive: c.Privacy && !c.Paused && e.loaded != "" && e.pfErr == nil,
	}
	if s.Profiles == nil {
		s.Profiles = []string{}
	}
	s.WireGuardUp = e.tun != nil && time.Since(e.tun.handshake()) < handshakeStale
	if e.cisco != nil {
		s.CiscoUp, s.CiscoIP = e.cisco.up, e.cisco.ip
	}
	if p := c.Profiles[c.Active]; p != nil {
		s.FullTunnel = p.routesAll()
	}
	if e.ts != nil {
		s.TailscaleState = "Starting"
		if st, err := e.ts.status(); err == nil {
			s.TailscaleState, s.Devices = st.BackendState, devices(st, c.Main)
			if e.loginID == "" || e.loginID == c.Main {
				s.LoginURL = st.AuthURL
			}
			s.ExitNode = e.exit
			s.ExitUp = e.exit != "" && st.BackendState == "Running" && exitRouted() &&
				slices.ContainsFunc(s.Devices, func(d Device) bool { return d.ID == e.exit && d.Online })
			if len(st.TailscaleIPs) > 0 {
				s.SelfIP = st.TailscaleIPs[0].String()
			}
			if st.CurrentTailnet != nil {
				s.Tailnet = st.CurrentTailnet.Name
			}
		}
	}
	e.tailnetStatus(&s)
	e.warpStatus(&s)
	e.openvpnStatus(&s)
	s.State = overall(s, c.Reconnect && c.Profiles[c.Active] != nil)
	return s
}

// tailnetStatus lists every saved tailnet, and the devices of the ones beside the main one.
func (e *Engine) tailnetStatus(s *Status) {
	s.Account = e.cfg.Main
	taken := map[string]bool{s.SelfIP: true}
	for _, d := range s.Devices {
		taken[d.IP] = true
	}
	for _, saved := range e.cfg.Tailnets {
		a := Account{ID: saved.ID, Tailnet: saved.Name, Login: saved.Login, On: saved.On}
		if saved.ID == e.cfg.Main {
			a.State, a.IP = s.TailscaleState, s.SelfIP
		} else if t := e.more[saved.ID]; t != nil {
			a.State = "Starting"
			if st, err := t.status(); err == nil {
				a.State = st.BackendState
				if len(st.TailscaleIPs) > 0 {
					a.IP = st.TailscaleIPs[0].String()
				}
				if saved.ID == e.loginID {
					s.LoginURL = st.AuthURL
				}
				more := devices(st, saved.ID)
				for i := range more {
					more[i].Exit, more[i].Clash = false, taken[more[i].IP]
				}
				for _, d := range more {
					taken[d.IP] = true
				}
				s.Devices = append(s.Devices, more...)
			}
		}
		if saved.Login != "" || saved.On && saved.ID != e.cfg.Main {
			s.Accounts = append(s.Accounts, a)
		}
	}
}

// overall reduces everything that is on to one word: people choose their own tools, so what is off does not count
// against it. It only trusts handshakes, tailscaled's own state and a live pf check.
func overall(s Status, retrying bool) string {
	tsUp := s.TailscaleState == "Running"
	switch {
	case s.Privacy && !s.PrivacyActive:
		return "partial" // nothing is blocked, whatever else works
	case s.Privacy && !s.ExitUp && !(s.FullTunnel && (s.WireGuardUp || s.WireGuard && retrying)):
		return "blocked"
	case !s.WireGuard && !s.Tailscale && !s.Cisco && !s.OpenVPN:
		return "off"
	case s.WireGuard && !s.WireGuardUp && retrying:
		return "reconnecting"
	case s.WireGuard && !s.WireGuardUp, s.ExitNode != "" && !s.ExitUp,
		s.Tailscale && !tsUp && s.TailscaleState != "Starting",
		slices.ContainsFunc(s.Accounts, func(a Account) bool { return s.Tailscale && a.On && a.ID != s.Account && a.State != "Running" }):
		return "partial"
	case s.Tailscale && !tsUp, s.Cisco && !s.CiscoUp, s.OpenVPN && !s.OpenVPNUp: // these two are only on while they connect or work
		return "reconnecting"
	}
	return "connected"
}

func (e *Engine) diagnostics() string {
	e.mu.Lock()
	defer e.mu.Unlock()
	s := e.status()
	for i := range s.Accounts {
		s.Accounts[i].Tailnet, s.Accounts[i].Login, s.Accounts[i].IP = "", "", ""
	}
	s.Devices, s.Tailnet, s.LoginURL, s.SelfIP, s.ExitNode, s.Active, s.Profiles, s.OpenVPNProfiles, s.OpenVPNActive, s.OpenVPNURL, s.OpenVPNQuestion = nil, "", "", "", "", "", nil, nil, "", "", ""
	js, _ := json.MarshalIndent(s, "", "  ")
	var b strings.Builder
	fmt.Fprintf(&b, "Tailguard %s\n%s\n", version, js)
	for _, c := range [][]string{
		{"/usr/bin/sw_vers"},
		{"/usr/sbin/netstat", "-rn"},
		{"/usr/sbin/scutil", "--dns"},
		{"/sbin/pfctl", "-s", "info"},
		{"/sbin/pfctl", "-a", pfAnchor, "-s", "rules"},
	} {
		out, _ := run(c[0], c[1:]...)
		fmt.Fprintf(&b, "\n$ %s\n%s", strings.Join(c, " "), out)
	}
	magic := []string{}
	for _, saved := range e.cfg.Tailnets {
		if t := e.running(saved.ID); t != nil {
			if st, err := t.status(); err == nil && st.CurrentTailnet != nil && st.CurrentTailnet.MagicDNSSuffix != "" {
				magic = append(magic, st.CurrentTailnet.MagicDNSSuffix)
			}
		}
	}
	return redact(b.String(), magic...)
}

func text(err error) string {
	if err == nil {
		return ""
	}
	return err.Error()
}
