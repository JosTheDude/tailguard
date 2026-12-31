package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMain(m *testing.M) {
	if len(os.Args) > 1 && os.Args[1] == "cisco-event" { // openconnect running this binary as its script
		ciscoEvent(os.NewFile(3, "daemon"))
		time.Sleep(time.Hour) // with --script-tun the script is the tunnel, so it has to stay
	}
	os.Exit(m.Run())
}

func TestParseCisco(t *testing.T) {
	good := map[string]string{
		"INTERNAL_IP4_ADDRESS": "172.19.1.2", "INTERNAL_IP4_MTU": "1390", "INTERNAL_IP4_DNS": "198.18.1.10 2001:db8::1 198.18.1.11",
		"CISCO_SPLIT_INC": "2", "CISCO_SPLIT_INC_0_ADDR": "198.18.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "16",
		"CISCO_DEF_DOMAIN": "AD.example.org", "CISCO_SPLIT_DNS": "lab.internal,com,co.uk,../passwd,x.ts.net,example.edu",
		"CISCO_SPLIT_INC_1_ADDR": "100.64.0.0", "CISCO_SPLIT_INC_1_MASKLEN": "10",
	}
	n, err := parseCisco("vpn.example.edu", good)
	if err != nil || n.mtu != 1390 || len(n.dns) != 2 || fmt.Sprint(n.domains) != "[lab.internal example.edu ad.example.org]" || len(n.routes) != 1 || n.routes[0].String() != "198.18.0.0/16" {
		t.Fatalf("%+v %v", n, err)
	}
	wide := map[string]string{"CISCO_SPLIT_INC": "17"}
	for i := range 17 {
		wide[fmt.Sprintf("CISCO_SPLIT_INC_%d_ADDR", i)] = fmt.Sprintf("%d.0.0.0", 20+i)
		wide[fmt.Sprintf("CISCO_SPLIT_INC_%d_MASKLEN", i)] = "8"
	}
	many := map[string]string{"CISCO_SPLIT_INC": "501"}
	for i := range 501 {
		many[fmt.Sprintf("CISCO_SPLIT_INC_%d_ADDR", i)] = fmt.Sprintf("10.0.%d.%d", i/256, i%256)
		many[fmt.Sprintf("CISCO_SPLIT_INC_%d_MASKLEN", i)] = "32"
	}
	domains := ""
	for i := range 501 {
		domains += fmt.Sprintf("x%d.example.org,", i)
	}
	for name, change := range map[string]map[string]string{
		"too many routes":  many,
		"too many domains": {"CISCO_SPLIT_DNS": domains},
		"leading zero":     {"CISCO_SPLIT_INC_0_ADDR": "0.100.64.0", "CISCO_SPLIT_INC_0_MASKLEN": "18"},
		"leading zero dns": {"INTERNAL_IP4_DNS": "0.100.100.100"},
		"MagicDNS address": {"INTERNAL_IP4_ADDRESS": "100.100.100.100"},
		"no split routes":  {"CISCO_SPLIT_INC": ""},
		"default route":    {"CISCO_SPLIT_INC_0_ADDR": "0.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "0"},
		"half route":       {"CISCO_SPLIT_INC_0_ADDR": "128.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "1"},
		"many wide routes": wide,
		"IPv6 route":       {"CISCO_SPLIT_INC_0_ADDR": "2001:db8::", "CISCO_SPLIT_INC_0_MASKLEN": "48"},
		"missing route":    {"CISCO_SPLIT_INC": "3"},
		"no address":       {"INTERNAL_IP4_ADDRESS": ""},
		"bad dns":          {"INTERNAL_IP4_DNS": "x"},
		"tailnet dns":      {"INTERNAL_IP4_DNS": "100.100.100.100"},
	} {
		env := maps.Clone(good)
		maps.Copy(env, change)
		if _, err := parseCisco("vpn.example.edu", env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// standIn starts a fake VPN server and returns what startOpenconnect needs to reach it.
func standIn(t *testing.T, handler http.HandlerFunc) (bin, script string, args []string) {
	bin = os.Getenv("OPENCONNECT")
	if bin == "" {
		t.Skip("set OPENCONNECT to the bundled binary")
	}
	srv := httptest.NewUnstartedServer(handler)
	tlsOnly := httptest.NewTLSServer(nil) // for its certificate
	tlsOnly.Close()
	srv.Listener = hostless{tls.NewListener(srv.Listener, &tls.Config{Certificates: tlsOnly.TLS.Certificates, NextProtos: []string{"http/1.1"}})}
	srv.Config.SetKeepAlivesEnabled(false) // on a reused connection, the server can have read the first byte that hostless looks for
	srv.Start()
	t.Cleanup(srv.Close)

	root := filepath.Join(t.TempDir(), "with space")
	os.Mkdir(root, 0755)
	script = filepath.Join(root, "script")
	self, _ := os.Executable()
	if err := copyFile(self, script); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsOnly.Certificate().Raw}), 0600)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	return bin, script, []string{"--cafile=" + ca, "--resolve=example.com:127.0.0.1", "--script-tun", "--no-dtls", "example.com:" + port}
}

// hostless lets in GlobalProtect's tunnel request, which has no Host header, by calling it HTTP/1.0.
type hostless struct{ net.Listener }
type hostlessConn struct{ net.Conn }

func (l hostless) Accept() (net.Conn, error) {
	c, err := l.Listener.Accept()
	return hostlessConn{c}, err
}

func (c hostlessConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if bytes.HasPrefix(p[:n], []byte("GET /ssl-tunnel")) {
		copy(p, bytes.Replace(p[:n], []byte(" HTTP/1.1\r\n\r\n"), []byte(" HTTP/1.0\r\n\r\n"), 1))
	}
	return n, err
}

// Runs the bundled openconnect against a stand-in server. Needs no root: the
// script takes the tunnel's place, so no interface is made.
func TestCiscoSession(t *testing.T) {
	const token = "secret-token"
	loggedOff := make(chan bool, 1)
	bin, script, args := standIn(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method != "CONNECT" || !strings.Contains(r.Header.Get("Cookie"), token) {
			w.WriteHeader(401)
			return
		}
		c, rw, _ := w.(http.Hijacker).Hijack()
		defer c.Close()
		fmt.Fprint(rw, "HTTP/1.1 200 OK\r\nX-CSTP-Version: 1\r\nX-CSTP-Address: 172.19.1.2\r\nX-CSTP-Netmask: 255.255.255.0\r\n"+
			"X-CSTP-MTU: 1390\r\nX-CSTP-DNS: 198.18.1.10\r\nX-CSTP-Default-Domain: corp.example.com\r\nX-CSTP-Split-DNS: lab.internal\r\nX-CSTP-Split-Include: 198.18.0.0/255.255.0.0\r\n\r\n")
		rw.Flush()
		serveCSTP(c, rw.Reader, loggedOff)
	})

	start := func(token string) (*cisco, chan map[string]string, chan string) {
		events, exits := make(chan map[string]string, 9), make(chan string, 1)
		c, err := startOpenconnect(bin, script, "anyconnect", token, args,
			func(_ *cisco, env map[string]string) { events <- env }, func(_ *cisco, last string) { exits <- last })
		if err != nil {
			t.Fatal(err)
		}
		return c, events, exits
	}

	_, _, exits := start("wrong")
	select {
	case last := <-exits:
		if !strings.Contains(last, "Cookie was rejected") {
			t.Errorf("rejected session: %q", last)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("a rejected session did not end")
	}

	c, events, exits := start(token)
	select {
	case env := <-events:
		n, err := parseCisco("vpn.example.com", env)
		if err != nil || n.addr.String() != "172.19.1.2" || len(n.routes) != 1 || n.routes[0].String() != "198.18.0.0/16" || len(n.dns) != 1 || fmt.Sprint(n.domains) != "[lab.internal corp.example.com example.com]" {
			t.Errorf("%+v %v from %v", n, err, env)
		}
	case last := <-exits:
		t.Fatalf("openconnect exited: %s", last)
	case <-time.After(15 * time.Second):
		t.Fatal("no settings arrived")
	}
	c.stop(true)
	select {
	case <-loggedOff:
		t.Error("keeping the session logged it off")
	case <-time.After(500 * time.Millisecond):
	}

	// The kept token connects again, and logging off reaches the server
	open := func(token string) func(func(*cisco, map[string]string), func(*cisco, string)) (*cisco, error) {
		return func(event func(*cisco, map[string]string), exited func(*cisco, string)) (*cisco, error) {
			return startOpenconnect(bin, script, "anyconnect", token, args, event, exited)
		}
	}
	if err := logOff(open(token)); err != nil {
		t.Error(err)
	}
	select {
	case <-loggedOff:
	case <-time.After(5 * time.Second):
		t.Error("stopping did not log the session off")
	}
	if err := logOff(open("wrong")); err == nil {
		t.Error("logging off a session the server had ended gave no error")
	}
}

// serveCSTP reads packets until the client says goodbye (type 5).
func serveCSTP(c net.Conn, r *bufio.Reader, loggedOff chan bool) {
	for h := make([]byte, 8); ; {
		if _, err := io.ReadFull(r, h); err != nil {
			return
		}
		io.CopyN(io.Discard, r, int64(h[4])<<8|int64(h[5]))
		switch h[6] {
		case 3: // are you there?
			c.Write([]byte{'S', 'T', 'F', 1, 0, 0, 4, 0})
		case 5:
			loggedOff <- true
			return
		}
	}
}

// The kinds besides Cisco: the settings arrive under Cisco's names, and turning one off logs off or keeps the session.
func TestOtherVPNSessions(t *testing.T) {
	const gpToken = "authcookie=secret&portal=P&user=sam&domain=D&computer=mac"
	for kind, c := range map[string]struct {
		token, logout, addr, routes, domains string
		tunnel                               func(net.Conn, *bufio.Reader)
		pages                                map[string]string
	}{
		"globalprotect": {gpToken, "/ssl-vpn/logout.esp", "10.9.1.2", "[198.18.0.0/16]", "[corp.example.com lab.internal example.com]", serveGP, map[string]string{
			"/ssl-vpn/getconfig.esp": `<response><ip-address>10.9.1.2</ip-address><netmask>255.255.255.255</netmask><mtu>1400</mtu><gw-address>127.0.0.1</gw-address>
				<dns><member>198.18.1.10</member></dns><dns-suffix><member>corp.example.com</member><member>lab.internal</member></dns-suffix>
				<access-routes><member>198.18.0.0/16</member></access-routes><ssl-tunnel-url>/ssl-tunnel-connect.sslvpn</ssl-tunnel-url></response>`,
			"/ssl-vpn/hipreportcheck.esp": `<response status="success"><hip-report-needed>yes</hip-report-needed></response>`,
			"/ssl-vpn/logout.esp":         `<response status="success"/>`,
		}},
		"fortinet": {"SVPNCOOKIE=secret", "/remote/logout", "10.9.1.2", "[198.18.0.0/16]", "[corp.example.com example.com]", servePPP, map[string]string{
			"/remote/fortisslvpn_xml": `<?xml version="1.0"?><sslvpn-tunnel ver="2" dtls="1"><auth-ses tun-connect-without-reauth="1" check-src-ip="0" tun-user-ses-timeout="240"/>
				<ipv4><dns ip="198.18.1.10" domain="corp.example.com"/><assigned-addr ipv4="10.9.1.2"/>
				<split-tunnel-info><addr ip="198.18.0.0" mask="255.255.0.0"/></split-tunnel-info></ipv4></sslvpn-tunnel>`,
			"/remote/logout": "bye",
		}},
	} {
		t.Run(kind, func(t *testing.T) {
			loggedOff := make(chan bool, 9)
			bin, script, args := standIn(t, func(w http.ResponseWriter, r *http.Request) {
				r.ParseForm()
				if !strings.Contains(r.Header.Get("Cookie")+r.Form.Get("authcookie"), "secret") {
					w.WriteHeader(403)
				} else if page, ok := c.pages[r.URL.Path]; ok {
					if r.URL.Path == c.logout {
						loggedOff <- true
					}
					io.WriteString(w, page)
				} else if strings.Contains(r.URL.Path, "tunnel") {
					conn, rw, _ := w.(http.Hijacker).Hijack()
					defer conn.Close()
					c.tunnel(conn, rw.Reader)
				}
			})
			connect := func(event func(*cisco, map[string]string), exited func(*cisco, string)) (*cisco, error) {
				return startOpenconnect(bin, script, vpnKinds[kind], c.token, args, event, exited)
			}
			events, exits := make(chan map[string]string, 9), make(chan string, 9)
			session, err := connect(func(_ *cisco, env map[string]string) { events <- env }, func(_ *cisco, last string) { exits <- last })
			if err != nil {
				t.Fatal(err)
			}
			select {
			case env := <-events:
				n, err := parseCisco("vpn.example.com", env)
				if err != nil || n.addr.String() != c.addr || fmt.Sprint(n.routes) != c.routes || fmt.Sprint(n.domains) != c.domains || fmt.Sprint(n.dns) != "[198.18.1.10]" {
					t.Errorf("%+v %v from %v", n, err, env)
				}
			case last := <-exits:
				t.Fatalf("openconnect exited: %s", last)
			case <-time.After(15 * time.Second):
				session.stop(false)
				t.Fatal("no settings arrived")
			}
			session.stop(true)
			select {
			case <-loggedOff:
				t.Error("keeping the session logged it off")
			case <-time.After(500 * time.Millisecond):
			}
			if err := logOff(connect); err != nil { // which first has to resume it
				t.Error(err)
			}
			select {
			case <-loggedOff:
			case <-time.After(5 * time.Second):
				t.Error("the server never heard the log off")
			}
		})
	}
}

// serveGP accepts the tunnel and echoes keepalives, which are packets with no contents.
func serveGP(c net.Conn, r *bufio.Reader) {
	io.WriteString(c, "START_TUNNEL")
	for h := make([]byte, 16); ; {
		if _, err := io.ReadFull(r, h); err != nil {
			return
		}
		if n := int64(h[6])<<8 | int64(h[7]); n == 0 {
			c.Write(h)
		} else {
			io.CopyN(io.Discard, r, n)
		}
	}
}

// servePPP agrees to whatever the client asks for, and asks for nothing itself.
func servePPP(c net.Conn, r *bufio.Reader) {
	send := func(p []byte) {
		c.Write(append([]byte{0, byte(len(p) + 6), 0x50, 0x50, 0, byte(len(p))}, p...))
	}
	for h := make([]byte, 6); ; {
		if _, err := io.ReadFull(r, h); err != nil {
			return
		}
		p := make([]byte, int(h[4])<<8|int(h[5]))
		if _, err := io.ReadFull(r, p); err != nil {
			return
		}
		at := 0
		if p[0] == 0xff { // address and control bytes, which may be left out
			at = 2
		}
		if p[at] != 0xc0 && p[at] != 0x80 {
			continue // not PPP's own
		}
		switch code := &p[at+2]; *code {
		case 1: // configure: accept it, and ask with no options
			send(append(append([]byte{}, p[:at+2]...), 1, 1, 0, 4))
			*code = 2
			send(p)
		case 9: // echo
			*code = 10
			send(p)
		}
	}
}

// A script that nobody reads from any more keeps the program's output open, which must not hold up stopping it.
func TestCiscoStopsWithScriptStuck(t *testing.T) {
	bin := filepath.Join(t.TempDir(), "openconnect")
	os.WriteFile(bin, []byte("#!/bin/sh\necho '{}' >&3\nhead -c 300000 /dev/zero >&3 &\nexec sleep 60\n"), 0755)
	inEvent, release := make(chan bool), make(chan bool)
	defer close(release)
	c, err := startOpenconnect(bin, "", "", "", nil, func(*cisco, map[string]string) { inEvent <- true; <-release }, func(*cisco, string) {})
	if err != nil {
		t.Fatal(err)
	}
	<-inEvent // as when it waits for the engine's lock, which the one who stops it holds
	stopped := make(chan bool)
	go func() { c.stop(false); close(stopped) }()
	select {
	case <-stopped:
	case <-time.After(10 * time.Second):
		t.Fatal("still stopping")
	}
}
