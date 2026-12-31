package main

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/http"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// warpName is WARP's entry in Config.Profiles. It takes WireGuard's place, because only one can carry public traffic.
const warpName = "Cloudflare WARP"

// Cloudflare has no public API for this. The version is part of the path, and old ones keep working.
var warpAPI = "https://api.cloudflareclient.com/v0a5641/reg" // a variable for tests

var warpID = regexp.MustCompile(`^[A-Za-z0-9-]{1,64}$`)

var warpNet = netip.MustParsePrefix("162.159.192.0/22")

// warpMu keeps two requests from registering twice. The engine's own lock is not held while waiting for Cloudflare.
var warpMu sync.Mutex

// warpAccount is this Mac's registration, kept to delete it again.
type warpAccount struct{ ID, Token string }

func (e *Engine) turnWARP(on bool) error {
	warpMu.Lock()
	defer warpMu.Unlock()
	if !on {
		return e.change(func(c *Config) error {
			if c.Active == warpName {
				c.WireGuard = false
				e.leaveWARP()
			}
			return nil
		})
	}
	e.mu.Lock()
	registered := e.cfg.Profiles[warpName] != nil
	e.mu.Unlock()
	var account *warpAccount
	var profile *Profile
	if !registered {
		var err error
		if account, profile, err = registerWARP(); err != nil {
			return err
		}
	}
	return e.change(func(c *Config) error {
		if profile != nil {
			c.WARP, c.Profiles[warpName] = account, profile
		}
		if c.Active != warpName {
			c.LastProfile, c.Active = c.Active, warpName
			e.disconnect() // apply connects with the new keys
		}
		c.WireGuard = true
		return nil
	})
}

// deleteWARP forgets the registration here even when Cloudflare cannot be told.
func (e *Engine) deleteWARP() error {
	warpMu.Lock()
	defer warpMu.Unlock()
	var account *warpAccount
	err := e.change(func(c *Config) error {
		if c.Active == warpName {
			c.WireGuard = false
			e.leaveWARP()
		}
		if p := c.Profiles[warpName]; p != nil {
			delete(c.Endpoints, p.Host)
		}
		delete(c.Profiles, warpName)
		account, c.WARP = c.WARP, nil
		return nil
	})
	if account != nil {
		account.unregister()
	}
	return err
}

// leaveWARP gives the slot back to WireGuard. The caller holds the lock and applies the change.
func (e *Engine) leaveWARP() {
	if e.cfg.Active == warpName {
		e.cfg.Active = e.cfg.afterWARP()
		e.disconnect()
	}
}

// fixWARP renames a WireGuard profile that had WARP's name before 0.5, so it is not taken for WARP.
func (c *Config) fixWARP() {
	p := c.Profiles[warpName]
	if p == nil || c.WARP != nil || strings.HasSuffix("."+strings.ToLower(p.Host), ".cloudflareclient.com") {
		return
	}
	if ip, err := netip.ParseAddr(p.Host); err == nil && warpNet.Contains(ip) {
		return
	}
	name := warpName
	for i := 2; c.Profiles[name] != nil; i++ {
		name = fmt.Sprintf("%s %d", warpName, i)
	}
	c.Profiles[name] = p
	delete(c.Profiles, warpName)
	if c.Active == warpName {
		c.Active = name
	}
}

// afterWARP is the WireGuard profile that is used once WARP is off, or empty when there is none.
func (c *Config) afterWARP() string {
	if c.LastProfile != warpName && c.Profiles[c.LastProfile] != nil {
		return c.LastProfile
	}
	for _, name := range slices.Sorted(maps.Keys(c.Profiles)) {
		if name != warpName {
			return name
		}
	}
	return ""
}

func (e *Engine) warpStatus(s *Status) {
	s.WARP = e.cfg.Profiles[warpName] != nil
	s.Profiles = slices.DeleteFunc(s.Profiles, func(name string) bool { return name == warpName })
	if e.cfg.Active != warpName {
		return
	}
	s.Active, s.WARPActive = e.cfg.afterWARP(), e.cfg.WireGuard
	if !s.WARPActive { // an exit node or a reset turned it off, so the next one on is WireGuard's own profile
		p := e.cfg.Profiles[s.Active]
		s.FullTunnel = p != nil && p.routesAll()
	}
}

// registerWARP signs this Mac up as a new device without an account. It says it is Tailguard and sends only a key.
func registerWARP() (*warpAccount, *Profile, error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	body, _ := json.Marshal(map[string]string{
		"key": base64.StdEncoding.EncodeToString(key.PublicKey().Bytes()), "key_type": "curve25519", "tunnel_type": "wireguard",
		"tos": time.Now().UTC().Format(time.RFC3339), "locale": "en_US",
		"install_id": "", "fcm_token": "", "serial_number": "", // required, but may be empty
	})
	b, err := warpRequest("POST", warpAPI, "", body, 20*time.Second)
	if err != nil {
		return nil, nil, err
	}
	var r struct {
		ID, Token string
		Config    struct {
			Peers []struct {
				PublicKey string `json:"public_key"`
				Endpoint  struct {
					Host, V4 string
					Ports    []int
				}
			}
			Interface struct{ Addresses struct{ V4, V6 string } }
		}
	}
	unreadable := errors.New("Cloudflare sent an answer Tailguard does not understand")
	if json.Unmarshal(b, &r) != nil || !warpID.MatchString(r.ID) || r.Token == "" {
		return nil, nil, unreadable
	}
	account := &warpAccount{r.ID, r.Token}
	if len(r.Config.Peers) == 0 {
		account.unregister()
		return nil, nil, unreadable
	}
	peer := r.Config.Peers[0]
	endpoint := peer.Endpoint.Host
	if endpoint == "" {
		host, _, err := net.SplitHostPort(peer.Endpoint.V4) // comes with port 0
		if err != nil {
			host = peer.Endpoint.V4
		}
		port := 2408
		if len(peer.Endpoint.Ports) > 0 {
			port = peer.Endpoint.Ports[0]
		}
		endpoint = net.JoinHostPort(host, strconv.Itoa(port))
	}
	profile, err := warpProfile(base64.StdEncoding.EncodeToString(key.Bytes()), peer.PublicKey, endpoint, r.Config.Interface.Addresses.V4, r.Config.Interface.Addresses.V6)
	if err != nil {
		log.Printf("warp: %v", err)
		account.unregister()
		return nil, nil, unreadable
	}
	return account, profile, nil
}

// warpProfile checks what Cloudflare sent by reading it like any other profile. It may hand out no IPv6 address.
func warpProfile(key, peer, endpoint, v4, v6 string) (*Profile, error) {
	for _, s := range []string{peer, endpoint, v4, v6} {
		if strings.ContainsAny(s, "\r\n#,") {
			return nil, errors.New("a value has characters that do not belong there")
		}
	}
	host, _, err := net.SplitHostPort(endpoint)
	if _, ipErr := netip.ParseAddr(host); err != nil || ipErr != nil && !domainName.MatchString(host) {
		return nil, errors.New("the server is not a name or address")
	}
	address := v4
	if v6 != "" {
		address += ", " + v6
	}
	return parseProfile("[Interface]\nPrivateKey = " + key + "\nAddress = " + address +
		"\nDNS = 1.1.1.1, 1.0.0.1\nMTU = 1280\n[Peer]\nPublicKey = " + peer + "\nAllowedIPs = 0.0.0.0/0, ::/0\nEndpoint = " + endpoint + "\n")
}

func (a *warpAccount) unregister() {
	if _, err := warpRequest("DELETE", warpAPI+"/"+a.ID, a.Token, nil, 5*time.Second); err != nil {
		log.Printf("warp: could not delete the registration at Cloudflare: %v", err)
	}
}

// warpRequest looks the server up itself, because privacy mode blocks normal DNS.
func warpRequest(method, url, token string, body []byte, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "Tailguard/"+version)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	client := http.Client{
		Transport: &http.Transport{DisableKeepAlives: true, ForceAttemptHTTP2: true, DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			ip, err := resolveEndpoint(host)
			if err != nil {
				return nil, err
			}
			return (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		}},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }, // it would carry the token along
	}
	res, err := client.Do(req)
	if err != nil {
		log.Printf("warp: %v", errors.Unwrap(err)) // without the address, which has the registration's ID
		return nil, errors.New("could not reach Cloudflare")
	}
	defer res.Body.Close()
	switch {
	case res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusForbidden:
		return nil, errors.New("Cloudflare is not letting this Mac sign up right now. Try again later, or import a WARP profile under Cloudflare WARP")
	case res.StatusCode/100 != 2:
		return nil, fmt.Errorf("Cloudflare answered with an error (%d)", res.StatusCode)
	}
	return io.ReadAll(io.LimitReader(res.Body, 1<<20))
}
