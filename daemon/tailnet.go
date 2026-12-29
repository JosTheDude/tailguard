package main

import (
	"cmp"
	"context"
	"errors"
	"io"
	"log"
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
	ID     string `json:"id"`
	Name   string `json:"name"`
	Host   string `json:"host"`
	IP     string `json:"ip"`
	Online bool   `json:"online"`
	Exit   bool   `json:"exit"` // can carry public traffic
}

// Account is one saved Tailscale login. Only one is active at a time.
type Account struct {
	ID      string `json:"id"`
	Tailnet string `json:"tailnet"`
	Login   string `json:"login"`
}

// tailnet supervises the bundled, unmodified tailscaled. It handles its own routes, MagicDNS, ACLs and login.
type tailnet struct {
	cmd    *exec.Cmd
	cancel context.CancelFunc
	client *local.Client
	done   chan struct{}
}

func startTailnet(bin, stateDir, socket, tun string, changed func(), exited func()) (*tailnet, error) {
	cmd := exec.Command(bin, "--statedir="+stateDir, "--socket="+socket, "--tun="+tun, "--port=0", "--no-logs-no-support")
	cmd.Env = append(os.Environ(), "PATH="+shimDir+":/usr/bin:/bin:/usr/sbin:/sbin")
	cmd.Stdout, cmd.Stderr = io.Discard, io.Discard // chatty, and full of peer addresses
	if err := cmd.Start(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(context.Background())
	t := &tailnet{cmd: cmd, cancel: cancel, client: &local.Client{Socket: socket, UseSocketOnly: true}, done: make(chan struct{})}
	go func() {
		err := cmd.Wait()
		close(t.done)
		if ctx.Err() == nil {
			log.Printf("tailscaled exited: %v", err)
			exited()
		}
	}()
	go t.watch(ctx, changed)
	return t, nil
}

// watch blocks on tailscaled's notification bus, so nothing polls while the tailnet is quiet.
func (t *tailnet) watch(ctx context.Context, changed func()) {
	started := false
	for ctx.Err() == nil {
		w, err := t.client.WatchIPNBus(ctx, ipn.NotifyInitialState|ipn.NotifyPeerChanges)
		if err == nil {
			if !started {
				t.client.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{WantRunning: true}, WantRunningSet: true})
				started = true
			}
			for {
				n, err := w.Next()
				if err != nil {
					break
				}
				if n.State != nil || n.SelfChange != nil || n.BrowseToURL != nil || n.LoginFinished != nil || n.Prefs != nil || len(n.PeersRemoved) > 0 ||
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

// addAccount leaves the current login saved and starts a new one.
func (t *tailnet) addAccount(ctx context.Context, server string) error {
	control, err := controlURL(server)
	if err != nil {
		return err
	}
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

func (t *tailnet) useAccount(ctx context.Context, id string) error {
	return t.client.SwitchProfile(ctx, ipn.ProfileID(id))
}

// deleteAccount forgets a login and its keys on this Mac only: the tailnet still lists the device.
func (t *tailnet) deleteAccount(ctx context.Context, id string) error {
	return t.client.DeleteProfile(ctx, ipn.ProfileID(id))
}

// accounts lists the saved logins. The active ID is empty while a new one is being added.
func (t *tailnet) accounts() (active string, all []Account, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	current, profiles, err := t.client.ProfileStatus(ctx)
	for _, p := range profiles {
		a := Account{ID: string(p.ID), Tailnet: cmp.Or(p.NetworkProfile.DomainName, p.Name), Login: p.Name}
		if u, err := url.Parse(p.ControlURL); err == nil && !ipn.IsLoginServerSynonym(p.ControlURL) {
			a.Tailnet = cmp.Or(u.Host, a.Tailnet) // Headscale's own names are often as short as "sam"
		}
		all = append(all, a)
	}
	return string(current.ID), all, err
}

func (t *tailnet) status() (*ipnstate.Status, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return t.client.Status(ctx)
}

func devices(st *ipnstate.Status) []Device {
	out := []Device{}
	for _, p := range st.Peer {
		if len(p.TailscaleIPs) == 0 {
			continue
		}
		host := strings.TrimSuffix(p.DNSName, ".")
		name, _, _ := strings.Cut(host, ".")
		out = append(out, Device{ID: string(p.ID), Exit: p.ExitNodeOption, Name: cmp.Or(name, p.HostName), Host: host, IP: p.TailscaleIPs[0].String(), Online: p.Online})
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
