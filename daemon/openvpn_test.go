package main

import (
	"bufio"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

func init() {
	if len(os.Args) > 1 && os.Args[1] == "openvpn-event" { // openvpn running this binary as its script
		openvpnEvent(os.NewFile(3, "daemon"))
		os.Exit(0)
	}
}

const (
	testCA  = "<ca>\nCertificate:\n  Data: up /tmp/x\n-----BEGIN CERTIFICATE-----\nTUlJ\n-----END CERTIFICATE-----\n</ca>\n"
	testKey = "<cert>\n-----BEGIN CERTIFICATE-----\nTUlJ\n-----END CERTIFICATE-----\n</cert>\n<key>\n-----BEGIN PRIVATE KEY-----\nTUlJ\n-----END PRIVATE KEY-----\n</key>\n"
)

func TestParseOpenVPN(t *testing.T) {
	p, err := parseOpenVPN("\ufeff# comment\r\nclient\r\ndev tun\r\nproto udp\r\nremote vpn.example.org 1195\r\nremote 192.0.2.7 443 tcp ; also\r\nremote 2001:db8::1\r\n" +
		"cipher AES-256-CBC\r\nauth SHA256\r\nverb 9\r\nsetenv UV_X \"y z\"\r\nauth-user-pass\r\nstatic-challenge \"Enter \\\"PIN\\\"\" 1\r\n" +
		"verify-x509-name 'CN=a b' name\r\nroute 10.0.0.0 255.0.0.0\r\ntls-auth [inline] 1\r\n" + testCA + testKey)
	if err != nil {
		t.Fatal(err)
	}
	want := `auth "SHA256"
verify-x509-name "CN=a b" "name"
route "10.0.0.0" "255.0.0.0"
key-direction 1
data-ciphers DEFAULT:AES-256-CBC
data-ciphers-fallback AES-256-CBC
auth-user-pass
<ca>
-----BEGIN CERTIFICATE-----
`
	if !strings.HasPrefix(p.Config, want) || strings.Contains(p.Config, "up /tmp/x") {
		t.Fatalf("config:\n%s", p.Config)
	}
	if !p.Login || p.Challenge != `Enter "PIN"` || p.Concat || fmt.Sprint(p.Remotes) != "[{vpn.example.org 1195 udp} {192.0.2.7 443 tcp}]" {
		t.Fatalf("got %+v %v", p.Remotes, p.Challenge)
	}
	if s := p.secret("pass", "123"); s != "SCRV1:cGFzcw==:MTIz" {
		t.Fatal(s)
	}
	if c := p.config("192.0.2.7", netip.MustParseAddr("192.0.2.7")); !strings.Contains(c, "remote 192.0.2.7 443 tcp4-client\n") || strings.Contains(c, "1195") {
		t.Fatal("wrong servers", c)
	}

	base := "client\ndev tun\nremote vpn.example.org\n" + testCA + testKey
	if p, err = parseOpenVPN(base); err != nil || !strings.Contains(p.Config, "remote-cert-tls server\n") {
		t.Fatal("a profile that does not check the server must be made to", err)
	}

	// Everything here could run a program, touch a file, weaken the tunnel or slip a setting past the parser
	for _, bad := range []string{
		"up /tmp/x", "--up /tmp/x", "\"up\" /tmp/x", "u\\p /tmp/x", "down x", "route-up x", "route-pre-down x", "ipchange x", "tls-verify x", "auth-user-pass-verify x via-env",
		"client-connect x", "learn-address x", "dns-updown x", "script-security 3", "plugin /tmp/x.so", "management 127.0.0.1 1", "management-client-user x",
		"log /etc/x", "log-append /etc/x", "status /etc/x", "writepid /etc/x", "replay-persist /etc/x", "tls-export-cert /tmp", "tmp-dir /tmp", "cd /", "chroot /", "daemon",
		"config /tmp/x", "askpass /tmp/x", "auth-user-pass /tmp/x", "ca /tmp/x", "cert x", "key x", "tls-auth ta.key 1", "tls-crypt x", "crl-verify x", "pkcs12 x", "capath /tmp",
		"pkcs11-providers x", "engine x", "providers legacy", "http-proxy x 1", "socks-proxy x", "secret x", "ifconfig 1.1.1.1 2.2.2.2", "server 10.0.0.0 255.0.0.0", "mode server",
		"dev tap", "dev tap0", "cipher none", "cipher BF-CBC", "auth none", "data-ciphers AES-256-GCM:none", "comp-lzo", "comp-lzo yes", "compress lz4", "tls-client-auth x",
		"remote -x", "remote a.b 1 udp x", "remote a.b 99999", "remote a/b", "proto unix", "route 10.0.0.0;up", "route a.example 255.0.0.0", "verify-x509-name \"a\nup /tmp/x\"",
		"verify-x509-name \"a", "auth SHA256\rup /tmp/x", "setenv a \x00", "tun-mtu 1x", "remote-cert-tls client", "dns server 1 address $(x)",
		"<connection>\nremote a.b\n</connection>", "<up>\nx\n</up>", "<ca>\nx", "<ca>\n-----BEGIN CERTIFICATE-----\n</ca >\nup x\n-----END CERTIFICATE-----\n</ca>",
		"<tls-crypt>\n-----BEGIN CERTIFICATE-----\nTUlJ\n-----END CERTIFICATE-----\n</tls-crypt>", "<ca>\n</ca>", "nonsense",
	} {
		if p, err := parseOpenVPN(base + bad + "\n"); err == nil {
			t.Errorf("%q was accepted:\n%s", bad, p.Config)
		}
	}
	for _, bad := range []string{"", "client\n" + testCA + testKey, "remote a.example\n" + testKey, "remote a.example\n" + testCA, strings.Repeat("#", 300<<10)} {
		if _, err := parseOpenVPN(bad); err == nil {
			t.Errorf("%.40q was accepted", bad)
		}
	}
	for text, want := range map[string]string{"tls-auth ta.key 1": "one file", "plugin x": `"plugin"`} {
		if _, err := parseOpenVPN(base + text); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
}

func TestOpenVPNProfiles(t *testing.T) {
	e, _, _ := testEngine(t)
	text := "client\nremote vpn.example.org\nauth-user-pass\nstatic-challenge PIN 0 concat\n" + testCA
	for _, name := range []string{"work", "home"} {
		if err := e.importOpenVPN(name, text); err != nil {
			t.Fatal(err)
		}
	}
	if e.importOpenVPN("../x", text) == nil || e.useOpenVPN("other") == nil || e.answerOpenVPN("x") == nil {
		t.Fatal("accepted something wrong")
	}
	if err := e.startOpenVPN("", "x", ""); err == nil || !strings.Contains(err.Error(), "username") {
		t.Fatal(err)
	}
	if err := e.startOpenVPN("someone", "x\nsignal SIGHUP", ""); err == nil || !strings.Contains(err.Error(), "character") {
		t.Fatal(err)
	}
	var s Status
	e.openvpnStatus(&s)
	if s.OpenVPNActive != "work" || fmt.Sprint(s.OpenVPNProfiles) != "[{home vpn.example.org true PIN} {work vpn.example.org true PIN}]" {
		t.Fatalf("got %q %v", s.OpenVPNActive, s.OpenVPNProfiles)
	}
	if err := e.useOpenVPN("home"); err != nil || e.deleteOpenVPN("home") != nil || e.cfg.ActiveOpenVPN != "" || len(e.cfg.OpenVPN) != 1 {
		t.Fatal(err, e.cfg.ActiveOpenVPN)
	}
}

func TestParseOpenVPNNet(t *testing.T) {
	env := func(kv ...string) map[string]string {
		m := map[string]string{"ifconfig_local": "10.8.0.6", "ifconfig_netmask": "255.255.255.0", "tun_mtu": "1500", "route_vpn_gateway": "10.8.0.1", "route_net_gateway": "192.168.1.1"}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	lan := []string{"route_network_1", "172.16.0.0", "route_netmask_1", "255.240.0.0", "route_gateway_1", "10.8.0.1"}
	n, err := parseOpenVPNNet("vpn.example.org", env(append(lan, "route_redirect_gateway_ipv4", "1",
		"route_network_2", "198.51.100.1", "route_netmask_2", "255.255.255.255", "route_gateway_2", "192.168.1.1",
		"foreign_option_1", "dhcp-option DNS 172.16.0.53", "foreign_option_2", "dhcp-option DNS 1.1.1.1", "foreign_option_3", "dhcp-option DNS 100.100.100.100",
		"foreign_option_4", "dhcp-option DOMAIN corp.example.com")...))
	if err != nil || fmt.Sprint(n.addr, n.routes, n.dns, n.domains, n.mtu) != "10.8.0.6 [10.8.0.0/24 172.16.0.0/12] [172.16.0.53] [corp.example.com] 1500" {
		t.Fatalf("got %+v %v", n, err)
	}
	n, err = parseOpenVPNNet("vpn.example.org", env("ifconfig_netmask", "", "ifconfig_remote", "10.8.0.5"))
	if err != nil || fmt.Sprint(n.routes, n.domains) != "[10.8.0.5/32] [example.org]" {
		t.Fatalf("point to point: %+v %v", n, err)
	}
	for want, e := range map[string]map[string]string{
		"all of your traffic": env("route_redirect_gateway_ipv4", "2", "route_network_1", "10.8.0.1", "route_netmask_1", "255.255.255.255",
			"route_network_2", "10.8.0.0", "route_netmask_2", "255.255.255.0"),
		"all of your traffic, ": env("route_network_1", "0.0.0.0", "route_netmask_1", "128.0.0.0"),
		"Tailscale":             env("ifconfig_local", "100.96.1.2", "ifconfig_netmask", "255.255.255.240"),
		"bad route":             env("route_network_1", "10.0.0.0", "route_netmask_1", "255.0.255.0"),
		"no address":            {"tun_mtu": "1500", "route_network_1": "10.0.0.0", "route_netmask_1": "255.0.0.0"},
		"bad MTU":               env("tun_mtu", "9000"),
		"bad route, ":           env("route_network_1", "0.100.64.0", "route_netmask_1", "255.255.192.0"),
		"not allowed":           env(append(lan, "ifconfig_local", "100.100.100.100", "ifconfig_netmask", "255.255.255.255")...),
	} {
		if _, err := parseOpenVPNNet("vpn.example.org", e); err == nil || !strings.Contains(err.Error(), strings.TrimSuffix(want, ", ")) {
			t.Errorf("want %q, got %v", want, err)
		}
	}
}

// ovpnServer is a stand-in server: the same program, which needs no root without an interface. Its management socket decides who gets in.
type ovpnServer struct {
	port, ca, cert, key string
	conn                net.Conn
	lines               chan string
}

func newOvpnServer(t *testing.T, bin string, usage x509.ExtKeyUsage, more ...string) *ovpnServer {
	s := &ovpnServer{lines: make(chan string, 99)}
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	issue := func(cn string, serial int64, usage x509.ExtKeyUsage) (cert, key string) {
		k := caKey
		c := &x509.Certificate{SerialNumber: big.NewInt(serial), Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), KeyUsage: x509.KeyUsageDigitalSignature}
		parent := &x509.Certificate{Subject: pkix.Name{CommonName: "Test CA"}}
		if usage == 0 {
			c.IsCA, c.BasicConstraintsValid, c.KeyUsage, parent = true, true, x509.KeyUsageCertSign, c
		} else {
			k, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			c.ExtKeyUsage = []x509.ExtKeyUsage{usage}
		}
		der, err := x509.CreateCertificate(rand.Reader, c, parent, &k.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		pk, _ := x509.MarshalPKCS8PrivateKey(k)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pk}))
	}
	s.ca, _ = issue("Test CA", 1, 0)
	cert, key := issue("server", 2, usage)
	s.cert, s.key = issue("client", 3, x509.ExtKeyUsageClientAuth)

	u, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, s.port, _ = net.SplitHostPort(u.LocalAddr().String())
	u.Close()
	dir, _ := os.MkdirTemp("/tmp", "ovpntest") // a socket's path has to be short
	t.Cleanup(func() { os.RemoveAll(dir) })
	l, err := net.Listen("unix", filepath.Join(dir, "s"))
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	cmd := exec.Command(bin, "--config", "stdin", "--management", filepath.Join(dir, "s"), "unix", "--management-client", "--management-client-auth")
	cmd.Stdin = strings.NewReader("mode server\ntls-server\ndev null\ntopology subnet\nifconfig 10.8.0.1 255.255.255.0\nifconfig-pool 10.8.0.2 10.8.0.99 255.255.255.0\n" +
		"proto udp4\nlocal 127.0.0.1\nport " + s.port + "\ndh none\nverb 3\nkeepalive 1 5\nauth-user-pass-optional\n" +
		"push \"topology subnet\"\npush \"route-gateway 10.8.0.1\"\npush \"route 172.16.0.0 255.240.0.0\"\npush \"redirect-gateway def1\"\n" +
		strings.Join(more, "\n") + "\npush \"dns search-domains corp.example.com\"\npush \"dns server 1 address 172.16.0.53\"\n" +
		"<ca>\n" + s.ca + "</ca>\n<cert>\n" + cert + "</cert>\n<key>\n" + key + "</key>\n")
	out := &strings.Builder{}
	cmd.Stdout, cmd.Stderr = out, out
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
		if t.Failed() {
			t.Logf("server:\n%s", out)
		}
	})
	l.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	if s.conn, err = l.Accept(); err != nil {
		t.Fatalf("the server did not start: %v", err)
	}
	go func() {
		for sc := bufio.NewScanner(s.conn); sc.Scan(); {
			s.lines <- sc.Text()
		}
	}()
	return s
}

// login waits for someone to sign in, and returns their ID and what they sent.
func (s *ovpnServer) login(t *testing.T) (id, user, password string) {
	t.Helper()
	for deadline := time.After(20 * time.Second); ; {
		select {
		case line := <-s.lines:
			if f := strings.Split(line, ","); strings.HasPrefix(line, ">CLIENT:CONNECT") || strings.HasPrefix(line, ">CLIENT:REAUTH") {
				id = f[1] + " " + f[2]
			} else if v, ok := strings.CutPrefix(line, ">CLIENT:ENV,username="); ok {
				user = v
			} else if v, ok := strings.CutPrefix(line, ">CLIENT:ENV,password="); ok {
				password = v
			} else if line == ">CLIENT:ENV,END" && id != "" {
				return id, user, password
			}
		case <-deadline:
			t.Fatal("nobody signed in")
		}
	}
}

func (s *ovpnServer) tell(format string, args ...any) {
	fmt.Fprintf(s.conn, format+"\n", args...)
}

// Runs the bundled openvpn against a stand-in server, through the engine's own handlers.
func TestOpenVPNSession(t *testing.T) {
	bin := os.Getenv("OPENVPN")
	if bin == "" {
		t.Skip("set OPENVPN to the bundled binary")
	}
	s := newOvpnServer(t, bin, x509.ExtKeyUsageServerAuth)
	root := filepath.Join(t.TempDir(), "with space")
	os.Mkdir(root, 0755)
	script := filepath.Join(root, "script")
	self, _ := os.Executable()
	if err := copyFile(self, script); err != nil {
		t.Fatal(err)
	}
	e, mac, _ := testEngine(t)
	profileFor := func(s *ovpnServer) string {
		return "client\ndev tun\nremote 127.0.0.1 " + s.port + "\nauth-user-pass\nhand-window 20\n<ca>\n" + s.ca + "</ca>\n<cert>\n" + s.cert + "</cert>\n<key>\n" + s.key + "</key>\n"
	}
	profile := profileFor(s)

	start := func(text, user, password string) *openvpn {
		t.Helper()
		p, err := parseOpenVPN(text)
		if err != nil {
			t.Fatal(err)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.stopOpenVPN()
		o, err := startOpenVPNProgram(bin, script, "/tmp", p.config("127.0.0.1", netip.MustParseAddr("127.0.0.1")), []string{"--dev", "null"},
			e.openvpnChanged, e.openvpnSaid, func(o *openvpn, last string) {
				e.mu.Lock()
				defer e.mu.Unlock()
				if e.ovpn == o {
					e.failOpenVPN(fmt.Errorf("exited: %s", last))
				}
			})
		if err != nil {
			t.Fatal(err)
		}
		o.profile, o.host, o.endpoint, o.user, o.password = p, "vpn.example.org", netip.MustParseAddr("127.0.0.1"), user, password
		e.ovpn = o
		return o
	}
	t.Cleanup(func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		e.stopOpenVPN()
	})
	until := func(t *testing.T, what string, ok func(Status) bool) {
		t.Helper()
		var st Status
		for range 200 {
			e.mu.Lock()
			st = Status{}
			e.openvpnStatus(&st)
			e.mu.Unlock()
			if ok(st) {
				return
			}
			time.Sleep(100 * time.Millisecond)
		}
		t.Fatalf("never %s: %+v", what, st)
	}
	up := func(s Status) bool { return s.OpenVPNUp && s.OpenVPNIP == "10.8.0.2" && s.OpenVPNError == "" }

	t.Run("connects and applies only the specific routes", func(t *testing.T) {
		o := start(profile, `a "quoted\ user`, `p"a\s s`)
		id, user, password := s.login(t)
		if user != `a "quoted\ user` || password != `p"a\s s` {
			t.Fatalf("the server got %q and %q", user, password)
		}
		s.tell("client-auth-nt %s", id)
		until(t, "up", up)
		if calls := strings.Join(mac.calls, "\n"); !strings.Contains(calls, "ifconfig "+ovpnTun+" inet 10.8.0.2") || !strings.Contains(calls, "172.16.0.0/12") ||
			!strings.Contains(calls, "172.16.0.53") || strings.Contains(calls, "0.0.0.0") {
			t.Fatalf("not what the server sent:\n%s", calls)
		}
		if b, _ := os.ReadFile(filepath.Join(resolverDir, "corp.example.com")); string(b) != ovpnMark+"nameserver 172.16.0.53\n" {
			t.Fatalf("resolver %q", b)
		}
		o.cmd.Process.Signal(syscall.SIGUSR1) // as when the network changes
		id, _, password = s.login(t)
		if password != `p"a\s s` {
			t.Fatalf("it signed in again with %q", password)
		}
		s.tell("client-auth-nt %s", id)
		until(t, "up again", up)
		e.mu.Lock()
		e.stopOpenVPN()
		e.mu.Unlock()
		<-o.done
		if _, err := os.Stat(filepath.Join(resolverDir, "corp.example.com")); err == nil {
			t.Fatal("the resolver file is still there")
		}
	})

	t.Run("reconnects when the server changes its settings", func(t *testing.T) {
		s := newOvpnServer(t, bin, x509.ExtKeyUsageServerAuth, `push "route 172.18.0.0 255.255.0.0"`)
		o := start(profileFor(s), "someone", "right")
		var id string
		for i := range 2 { // the update takes back every route but its own, and the new connection brings what the server's config has
			id, _, _ = s.login(t)
			mac.calls = nil
			s.tell("client-auth-nt %s", id)
			until(t, "up", up)
			e.mu.Lock()
			if calls := strings.Join(mac.calls, "\n"); !strings.Contains(calls, "172.18.0.0/16") || strings.Contains(calls, "172.20.0.0/16") {
				t.Errorf("connection %d: %s", i+1, calls)
			}
			e.mu.Unlock()
			s.tell(`push-update-broad "route 172.20.0.0 255.255.0.0"`)
		}
		until(t, "given up", func(s Status) bool { return !s.OpenVPN && strings.Contains(s.OpenVPNError, "keeps changing") })
		<-o.done
	})

	t.Run("stops while its script waits to be read", func(t *testing.T) {
		var routes []string
		for i := range 1500 {
			routes = append(routes, fmt.Sprintf(`push "route 10.%d.%d.0 255.255.255.0"`, 20+i/250, i%250))
		}
		s := newOvpnServer(t, bin, x509.ExtKeyUsageServerAuth, routes...)
		o := start(profileFor(s), "someone", "right")
		id, _, _ := s.login(t)
		e.mu.Lock() // busy, as while looking a name up
		s.tell("client-auth-nt %s", id)
		for deadline := time.After(20 * time.Second); ; { // an update sent before the server's settings would replace them
			select {
			case line := <-s.lines:
				if !strings.HasPrefix(line, ">CLIENT:ESTABLISHED") {
					continue
				}
			case <-deadline:
				t.Fatal("not connected")
			}
			break
		}
		s.tell(`push-update-broad "route 172.20.0.0 255.255.0.0"`)
		time.Sleep(2 * time.Second)
		e.mu.Unlock()
		select {
		case <-o.done:
		case <-time.After(10 * time.Second):
			t.Fatal("still stopping")
		}
		until(t, "refused", func(s Status) bool { return !s.OpenVPN && strings.Contains(s.OpenVPNError, "too many") })
	})

	t.Run("stops after one wrong password", func(t *testing.T) {
		o := start(profile, "someone", "wrong")
		id, _, _ := s.login(t)
		s.tell(`client-deny %s "no"`, id)
		until(t, "refused", func(s Status) bool { return !s.OpenVPN && strings.Contains(s.OpenVPNError, "did not accept") })
		<-o.done
	})

	t.Run("asks the server's question", func(t *testing.T) {
		o := start(profile, "someone", "right")
		id, _, _ := s.login(t)
		s.tell(`client-deny %s "more" "CRV1:R,E:state1:%s:Code: from your app"`, id, base64.StdEncoding.EncodeToString([]byte("someone")))
		until(t, "asked", func(s Status) bool { return s.OpenVPNQuestion == "Code: from your app" })
		if err := e.answerOpenVPN("123456"); err != nil {
			t.Fatal(err)
		}
		id, user, password := s.login(t)
		if user != "someone" || password != "CRV1::state1::123456" {
			t.Fatalf("the server got %q and %q", user, password)
		}
		s.tell("client-auth-nt %s", id)
		until(t, "up", up)
		o.conn.Close() // as when the daemon dies
		until(t, "ended", func(s Status) bool { return !s.OpenVPN && strings.Contains(s.OpenVPNError, "exited") })
	})

	t.Run("sign-in page and code while pending", func(t *testing.T) {
		start(profile, "someone", "right")
		id, _, _ := s.login(t)
		s.tell("client-pending-auth %s WEB_AUTH::http://sso.example.org/x 30", id)
		s.tell("client-pending-auth %s WEB_AUTH::https://sso.example.org/x?y=1 30", id)
		until(t, "given a page", func(s Status) bool { return s.OpenVPNURL == "https://sso.example.org/x?y=1" })
		s.tell("client-pending-auth %s \"CR_TEXT:R,E:Your code\" 30", id)
		until(t, "asked", func(s Status) bool { return s.OpenVPNQuestion == "Your code" })
		if err := e.answerOpenVPN("654321"); err != nil {
			t.Fatal(err)
		}
		for deadline := time.After(10 * time.Second); ; {
			select {
			case line := <-s.lines:
				if !strings.HasPrefix(line, ">CLIENT:CR_RESPONSE") {
					continue
				}
				if !strings.HasSuffix(line, base64.StdEncoding.EncodeToString([]byte("654321"))) {
					t.Fatal(line)
				}
			case <-deadline:
				t.Fatal("the server got no answer")
			}
			break
		}
		s.tell("client-auth-nt %s", id)
		until(t, "up", func(st Status) bool { return up(st) && st.OpenVPNURL == "" && st.OpenVPNQuestion == "" })
	})

	t.Run("refuses a server with another name or only a client's certificate", func(t *testing.T) {
		refused := func(s Status) bool { return strings.Contains(s.OpenVPNError, "certificate is not the one") }
		start(strings.Replace(profile, "client\n", "client\nverify-x509-name other name\n", 1), "someone", "right")
		until(t, "refused", refused)
		start(profileFor(newOvpnServer(t, bin, x509.ExtKeyUsageClientAuth)), "someone", "right")
		until(t, "refused", refused)
	})
}

// Several names that nobody answers for must not hold everything up for 6 seconds each.
func TestOpenVPNLookupBudget(t *testing.T) {
	if o := otherVPN(); o != "" {
		t.Skipf("another VPN is using %s", o)
	}
	e, _, _ := testEngine(t)
	silent, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer silent.Close()
	old := dnsServers
	dnsServers = []string{silent.LocalAddr().String(), silent.LocalAddr().String()}
	defer func() { dnsServers = old }()
	p := &ovpnProfile{}
	for i := range 4 {
		p.Remotes = append(p.Remotes, ovpnRemote{Host: fmt.Sprintf("vpn%d.example.org", i), Port: "1194", Proto: "udp"})
	}
	e.cfg.OpenVPN["work"], e.cfg.ActiveOpenVPN = p, "work"
	started := time.Now()
	if err := e.startOpenVPN("", "", ""); err == nil || !strings.Contains(err.Error(), "look up") || time.Since(started) > 10*time.Second {
		t.Fatalf("%v after %v", err, time.Since(started))
	}
}
