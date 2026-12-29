package main

import (
	"bufio"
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
		"INTERNAL_IP4_ADDRESS": "172.19.1.2", "INTERNAL_IP4_MTU": "1390", "INTERNAL_IP4_DNS": "198.18.1.10 198.18.1.11",
		"CISCO_SPLIT_INC": "2", "CISCO_SPLIT_INC_0_ADDR": "198.18.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "16",
		"CISCO_DEF_DOMAIN": "AD.example.org", "CISCO_SPLIT_DNS": "lab.internal,com,co.uk,../passwd,x.ts.net,example.edu",
		"CISCO_SPLIT_INC_1_ADDR": "100.64.0.0", "CISCO_SPLIT_INC_1_MASKLEN": "10",
	}
	n, err := parseCisco("vpn.example.edu", good)
	if err != nil || n.mtu != 1390 || len(n.dns) != 2 || fmt.Sprint(n.domains) != "[lab.internal example.edu ad.example.org]" || len(n.routes) != 1 || n.routes[0].String() != "198.18.0.0/16" {
		t.Fatalf("%+v %v", n, err)
	}
	for name, change := range map[string]map[string]string{
		"no split routes": {"CISCO_SPLIT_INC": ""},
		"default route":   {"CISCO_SPLIT_INC_0_ADDR": "0.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "0"},
		"half route":      {"CISCO_SPLIT_INC_0_ADDR": "128.0.0.0", "CISCO_SPLIT_INC_0_MASKLEN": "1"},
		"missing route":   {"CISCO_SPLIT_INC": "3"},
		"no address":      {"INTERNAL_IP4_ADDRESS": ""},
		"bad dns":         {"INTERNAL_IP4_DNS": "x"},
		"tailnet dns":     {"INTERNAL_IP4_DNS": "100.100.100.100"},
	} {
		env := maps.Clone(good)
		maps.Copy(env, change)
		if _, err := parseCisco("vpn.example.edu", env); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// Runs the bundled openconnect against a stand-in server. Needs no root: the
// script takes the tunnel's place, so no interface is made.
func TestCiscoSession(t *testing.T) {
	bin := os.Getenv("OPENCONNECT")
	if bin == "" {
		t.Skip("set OPENCONNECT to the bundled binary")
	}
	const token = "secret-token"
	loggedOff := make(chan bool, 1)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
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
	}))
	srv.TLS = &tls.Config{NextProtos: []string{"http/1.1"}}
	srv.StartTLS()
	defer srv.Close()

	root := filepath.Join(t.TempDir(), "with space")
	os.Mkdir(root, 0755)
	script := filepath.Join(root, "script")
	self, _ := os.Executable()
	if err := copyFile(self, script); err != nil {
		t.Fatal(err)
	}
	ca := filepath.Join(root, "ca.pem")
	os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0600)
	_, port, _ := net.SplitHostPort(srv.Listener.Addr().String())
	args := []string{"--cafile=" + ca, "--resolve=example.com:127.0.0.1", "--script-tun", "--no-dtls", "example.com:" + port}

	start := func(token string) (*cisco, chan map[string]string, chan string) {
		events, exits := make(chan map[string]string, 9), make(chan string, 1)
		c, err := startOpenconnect(bin, script, token, args,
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
			return startOpenconnect(bin, script, token, args, event, exited)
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
