package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/curve25519"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/tuntest"
	"tailscale.com/tstest/integration/testcontrol"
)

// Imports a profile and completes a real handshake with a second WireGuard device over loopback.
func TestHandshake(t *testing.T) {
	quiet := &device.Logger{Verbosef: device.DiscardLogf, Errorf: device.DiscardLogf}
	priv := func(b byte) []byte { return append(make([]byte, 31), b) }
	pub := func(k []byte) []byte { p, _ := curve25519.X25519(k, curve25519.Basepoint); return p }
	b64 := base64.StdEncoding.EncodeToString
	server := device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), quiet)
	defer server.Close()
	if err := server.IpcSet("private_key=" + hex.EncodeToString(priv(1)) + "\npublic_key=" + hex.EncodeToString(pub(priv(2))) + "\nallowed_ip=0.0.0.0/0\n"); err != nil {
		t.Fatal(err)
	}
	if err := server.Up(); err != nil {
		t.Fatal(err)
	}
	st, _ := server.IpcGet()
	_, port, _ := strings.Cut(st, "listen_port=")
	port, _, _ = strings.Cut(port, "\n")

	p, err := parseProfile("[Interface]\nPrivateKey=" + b64(priv(2)) + "\nAddress=100.90.1.2/32\nDNS=10.255.255.2\n[Peer]\nPublicKey=" +
		b64(pub(priv(1))) + "\nAllowedIPs=0.0.0.0/0\nEndpoint=127.0.0.1:" + port + "\n")
	if err != nil {
		t.Fatal(err)
	}
	tun := &tunnel{dev: device.NewDevice(tuntest.NewChannelTUN().TUN(), conn.NewDefaultBind(), quiet)}
	defer tun.dev.Close()
	if err := tun.dev.IpcSet(p.uapi(netip.MustParseAddr("127.0.0.1"))); err != nil {
		t.Fatal(err)
	}
	if err := tun.dev.Up(); err != nil {
		t.Fatal(err)
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if time.Since(tun.handshake()) < handshakeStale {
			return
		}
	}
	t.Fatal("no handshake: the keepalive in the profile should start one without traffic")
}

// Needs network: TAILSCALED=/path/to/tailscaled go test ./daemon -run Tailnet
func TestTailnetLogin(t *testing.T) {
	bin := os.Getenv("TAILSCALED")
	if bin == "" {
		t.Skip("TAILSCALED not set")
	}
	dir, err := os.MkdirTemp("/tmp", "tg") // t.TempDir is too long for a Unix socket path
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ts, err := startTailnet(bin, dir, dir+"/s", "userspace-networking", false, func() {}, func(*tailnet) {})
	if err != nil {
		t.Fatal(err)
	}
	loggedIn := false
	for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		st, err := ts.status()
		if err != nil || st.BackendState != "NeedsLogin" {
			continue
		}
		if !loggedIn {
			if err := ts.login(context.Background()); err != nil {
				t.Fatal(err)
			}
			loggedIn = true
		}
		if strings.HasPrefix(st.AuthURL, "https://login.tailscale.com/") {
			start := time.Now()
			ts.stop()
			if time.Since(start) > 4*time.Second {
				t.Error("tailscaled had to be killed, so it may not have cleaned up")
			}
			return
		}
	}
	ts.stop()
	t.Fatal("no login URL")
}

// Logs two bundled tailscaleds in to stand-in control servers at once, as a main tailnet and one beside it.
func TestTailnetPair(t *testing.T) {
	bin := os.Getenv("TAILSCALED")
	if bin == "" {
		t.Skip("TAILSCALED not set")
	}
	dir, err := os.MkdirTemp("/tmp", "tg")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	ctx := context.Background()
	wait := func(what string, ok func() bool) {
		t.Helper()
		for end := time.Now().Add(20 * time.Second); time.Now().Before(end); time.Sleep(50 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatal("timed out: " + what)
	}
	// Not BackendState: it stays at Starting because the stand-in has no relays
	ip := func(ts *tailnet) string {
		if st, err := ts.status(); err == nil && len(st.TailscaleIPs) > 0 {
			return st.TailscaleIPs[0].String()
		}
		return ""
	}
	start := func(name string, extra bool) *tailnet {
		t.Helper()
		ts, err := startTailnet(bin, dir+"/"+name, dir+"/"+name+".s", "userspace-networking", extra, func() {}, func(*tailnet) {})
		if err != nil {
			t.Fatal(err)
		}
		wait("start", func() bool { _, err := ts.status(); return err == nil })
		return ts
	}
	var both [2]*tailnet
	for i, name := range []string{"one", "two"} {
		control := httptest.NewServer(&testcontrol.Server{Logf: func(string, ...any) {}, MagicDNSDomain: name + ".example.com"})
		defer control.Close()
		both[i] = start(name, i == 1)
		defer func() { both[i].stop() }()
		if err := both[i].addAccount(ctx, control.URL); err != nil {
			t.Fatal(err)
		}
		wait("login", func() bool { _, login, _ := both[i].account(); return login != "" && ip(both[i]) != "" })
	}
	if ip(both[0]) == "" || ip(both[1]) == "" {
		t.Fatal("the second login ended the first")
	}

	// macOS asks the second one's names over UDP
	st, err := both[1].status()
	if err != nil {
		t.Fatal(err)
	}
	r := net.Resolver{PreferGo: true, Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "udp", both[1].names.LocalAddr().String())
	}}
	if got, err := r.LookupHost(ctx, st.Self.DNSName); err != nil || !slices.Contains(got, ip(both[1])) {
		t.Errorf("%s: got %v, %v", st.Self.DNSName, got, err)
	}

	was := ip(both[1])
	both[1].stop()
	both[1] = start("two", false) // it becomes the main one
	wait("restart", func() bool { return ip(both[1]) == was })
}
