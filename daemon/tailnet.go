package main

import (
	"cmp"
	"context"
	"errors"
	"log"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"slices"
	"strings"
	"syscall"
	"time"

	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/ipn/ipnstate"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tailcfg"
	"tailscale.com/types/views"
)

type Device struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Online  bool   `json:"online"`
	Exit    bool   `json:"exit"`    // can carry public traffic
	Tailnet string `json:"tailnet"` // its Account's ID
	Clash   bool   `json:"clash"`   // unreachable: a device in another tailnet has the same address
}

// Account is one saved Tailscale login.
type Account struct {
	ID      string `json:"id"`
	Tailnet string `json:"tailnet"`
	Login   string `json:"login"` // empty until logged in
	On      bool   `json:"on"`
	State   string `json:"state"`
	IP      string `json:"ip"`
}

// tailnet supervises the bundled, unmodified tailscaled. It handles its own routes, MagicDNS, ACLs and login.
type tailnet struct {
	id     string
	tun    string
	extra  bool           // beside the main one: tailguardd does its routes and MagicDNS
	names  net.PacketConn // where an extra one's MagicDNS answers
	cmd    *exec.Cmd
	cancel context.CancelFunc
	client *local.Client
	done   chan struct{}
}

func startTailnet(bin, stateDir, socket, tun string, extra bool, changed func(), exited func(*tailnet)) (*tailnet, error) {
	args := []string{bin, "--statedir=" + stateDir, "--socket=" + socket, "--tun=" + tun, "--port=0", "--no-logs-no-support"}
	if extra {
		args = append([]string{"/usr/bin/sandbox-exec", "-p", noDNSProfile}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+shimDir+":/usr/bin:/bin:/usr/sbin:/sbin")
	// Its output goes nowhere: it is chatty, and full of peer addresses
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &tailnet{tun: tun, extra: extra, cmd: cmd, cancel: cancel, client: &local.Client{Socket: socket, UseSocketOnly: true, OmitAuth: true}, done: make(chan struct{})}
	if extra {
		var err error
		if t.names, err = net.ListenPacket("udp4", "127.0.0.1:0"); err != nil {
			log.Printf("tailnet names: %v", err)
		} else {
			go serveNames(t.names, func(ctx context.Context, name, kind string) ([]byte, error) {
				b, _, err := t.client.QueryDNS(ctx, name, kind)
				return b, err
			})
		}
	}
	go func() {
		err := cmd.Wait()
		close(t.done)
		if t.names != nil {
			t.names.Close()
		}
		if ctx.Err() == nil {
			log.Printf("tailscaled exited: %v", err)
			exited(t)
		}
	}()
	go t.watch(ctx, changed)
	return t, nil
}

// watch blocks on tailscaled's notification bus, so nothing polls while the tailnet is quiet.
func (t *tailnet) watch(ctx context.Context, changed func()) {
	started, seen := false, map[netip.Prefix]bool{}
	for ctx.Err() == nil {
		w, err := t.client.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyPeerChanges)
		if err == nil {
			if !started {
				// Only the main tailnet can have an exit node, and an extra one may have been it before
				t.client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: true}, WantRunningSet: true, ExitNodeIDSet: t.extra, ExitNodeIPSet: t.extra})
				started = true
			}
			for {
				n, err := w.Next()
				if err != nil {
					break
				}
				if len(n.PeersRemoved) > 0 {
					clear(seen) // one that comes back needs its route again
				}
				newPeer := false
				for _, p := range n.PeersChanged {
					for _, a := range p.Addresses {
						newPeer = newPeer || t.extra && !seen[a] // it needs a route
						seen[a] = true
					}
				}
				if newPeer || n.State != nil || n.SelfChange != nil || n.BrowseToURL != nil || n.LoginFinished != nil || n.Prefs != nil || len(n.PeersRemoved) > 0 ||
					slices.ContainsFunc(n.PeersChanged, func(p *tailcfg.Node) bool { return tsaddr.ContainsExitRoutes(views.SliceOf(p.AllowedIPs)) }) {
					changed()
				}
			}
			w.Close()
		}
		select {
		case <-ctx.Done():
		case <-t.done:
			return
		case <-time.After(300 * time.Millisecond): // the socket appears shortly after launch
		}
	}
}

func (t *tailnet) stop() {
	t.cancel()
	t.cmd.Process.Signal(syscall.SIGTERM) // lets it remove its own routes and resolver files
	select {
	case <-t.done:
	case <-time.After(5 * time.Second):
		t.cmd.Process.Kill()
		<-t.done
	}
}

func (t *tailnet) login(ctx context.Context) error {
	// Accept approved subnet routes from the start. `tailscale set --accept-routes=false` still overrides it.
	_, err := t.client.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:          ipn.Prefs{WantRunning: true, RouteAll: true},
		WantRunningSet: true, RouteAllSet: true,
	})
	if err != nil {
		return err
	}
	return t.client.StartLoginInteractive(ctx)
}

// controlURL checks an address typed for a self-hosted control server such as Headscale. Empty means Tailscale's own.
func controlURL(typed string) (string, error) {
	if typed == "" {
		return "", nil
	}
	if !strings.Contains(typed, "://") {
		typed = "https://" + typed
	}
	u, err := url.Parse(typed)
	if err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Hostname() == "" || u.User != nil || strings.Trim(u.Path, "/") != "" || u.RawQuery != "" {
		return "", errors.New("type a server address such as https://vpn.example.com")
	}
	return u.Scheme + "://" + u.Host, nil
}

// addAccount starts a new login. control comes from controlURL.
func (t *tailnet) addAccount(ctx context.Context, control string) error {
	if err := t.client.SwitchToEmptyProfile(ctx); err != nil {
		return err
	}
	// Through Start, because EditPrefs does not move a running tailscaled to another server. Even without a
	// server this matters: an abandoned login leaves its server behind.
	prefs := ipn.NewPrefs()
	prefs.ControlURL = control
	if err := t.client.Start(ctx, ipn.Options{UpdatePrefs: prefs}); err != nil {
		return err
	}
	return t.login(ctx)
}

// account names the login, or returns nothing before there is one.
func (t *tailnet) account() (name, login string, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p, _, err := t.client.ProfileStatus(ctx)
	if err != nil || p.ID == "" {
		return "", "", err
	}
	name = cmp.Or(p.NetworkProfile.DomainName, p.Name)
	if u, err := url.Parse(p.ControlURL); err == nil && !ipn.IsLoginServerSynonym(p.ControlURL) {
		name = cmp.Or(u.Host, name) // Headscale's own names are often as short as "sam"
	}
	return name, p.Name, nil
}

func (t *tailnet) status() (*ipnstate.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return t.client.Status(ctx)
}

func devices(st *ipnstate.Status, tailnet string) []Device {
	out := []Device{}
	for _, p := range st.Peer {
		if len(p.TailscaleIPs) == 0 {
			continue
		}
		host := strings.TrimSuffix(p.DNSName, ".")
		name, _, _ := strings.Cut(host, ".")
		out = append(out, Device{ID: string(p.ID), Tailnet: tailnet, Exit: p.ExitNodeOption, Name: cmp.Or(name, p.HostName), Host: host, IP: p.TailscaleIPs[0].String(), Online: p.Online})
	}
	slices.SortFunc(out, func(a, b Device) int {
		if a.Online != b.Online {
			if a.Online {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Name, b.Name)
	})
	return out
}
