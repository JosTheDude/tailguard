package main

import (
	"bufio"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"
	"unicode"
)

const (
	ovpnTun  = "utun8470"
	ovpnMark = "# Added by Tailguard for OpenVPN\n"
)

// ovpnProfile is one imported .ovpn file, rebuilt from settings known to be safe. It holds keys: never log or send it to the app.
type ovpnProfile struct {
	Config    string // without the servers
	Remotes   []ovpnRemote
	Login     bool
	Challenge string `json:",omitempty"`
	Concat    bool   `json:",omitempty"` // the answer goes after the password, rather than beside it
}

type ovpnRemote struct{ Host, Port, Proto string }

const (
	ovpnNumber = `\d{1,9}`
	ovpnText   = `[^\x00-\x1f\x7f]{1,200}`
)

// ovpnKept are the settings passed on, with the arguments each may have. openvpn runs as root and its config can
// run programs and write files, so whatever is in neither list is refused.
var ovpnKept = func() map[string]*regexp.Regexp {
	list := map[string]string{
		"key-direction": `[01]`, "topology": `subnet|net30|p2p`, "float": ``, "route-nopull": ``,
		"remote-cert-tls": `server`, "verify-x509-name": ovpnText + `( (subject|name|name-prefix))?`,
		"auth": `(?i)sha-?(1|224|256|384|512)`, "data-ciphers": `[A-Za-z0-9:?-]{1,200}`, "data-ciphers-fallback": `[A-Za-z0-9-]{1,40}`,
		"comp-lzo": `no`, "compress": `|stub|stub-v2|migrate`,
		"route":            `[\d.]{7,15}( [\d.]{7,15}( (vpn_gateway|net_gateway|default|[\d.]{7,15})( ` + ovpnNumber + `)?)?)?`,
		"redirect-gateway": `[a-z0-9 -]{0,100}`, "dns": `[A-Za-z0-9.:\[\] _-]{1,200}`,
		"dhcp-option": `(DNS [\d.]{7,15}|(DOMAIN|DOMAIN-SEARCH|ADAPTER_DOMAIN_SUFFIX) [A-Za-z0-9._-]{1,200})`,
		"pull-filter": `(accept|ignore|reject) ` + ovpnText, "keepalive": ovpnNumber + ` ` + ovpnNumber,
		"mssfix": `(` + ovpnNumber + `( mtu| fixed)?)?`, "explicit-exit-notify": `\d?`,
	}
	for _, d := range strings.Fields("tun-mtu fragment ping ping-restart ping-exit reneg-sec hand-window tran-window server-poll-timeout connect-timeout") {
		list[d] = ovpnNumber
	}
	out := map[string]*regexp.Regexp{}
	for d, args := range list {
		out[d] = regexp.MustCompile(`^(?:` + args + `)$`)
	}
	return out
}()

// ovpnDropped are settings that make no difference here, or that we decide.
var ovpnDropped = strings.Fields(`client tls-client pull nobind bind lport local dev-type dev-node persist-key persist-tun persist-local-ip
	persist-remote-ip resolv-retry remote-random remote-random-hostname verb mute mute-replay-warnings replay-window auth-nocache auth-retry
	setenv setenv-safe push-peer-info user group sndbuf rcvbuf fast-io tls-cipher tls-ciphersuites tls-groups tls-version-max tls-cert-profile
	ecdh-curve connect-retry connect-retry-max max-routes route-metric route-delay route-method route-ipv6 ifconfig-ipv6 tun-ipv6 ip-win32
	win-sys windows-driver block-outside-dns register-dns block-ipv6 ignore-unknown-option allow-compression key-method tls-exit mtu-disc
	mtu-test link-mtu tun-mtu-extra disable-occ disable-dco ncp-disable passtos nice mlock tls-timeout remap-usr1 single-session`)

var ovpnCipher = regexp.MustCompile(`^(?i)(AES-(128|192|256)-(CBC|GCM)|CHACHA20-POLY1305)$`)

// ovpnBlocks are the inline files, and what the PEM blocks in them may be called.
var ovpnBlocks = map[string]*regexp.Regexp{
	"ca": regexp.MustCompile(`^CERTIFICATE$`), "cert": regexp.MustCompile(`^CERTIFICATE$`), "extra-certs": regexp.MustCompile(`^CERTIFICATE$`),
	"key":      regexp.MustCompile(`^((RSA|EC|ENCRYPTED) )?PRIVATE KEY$`),
	"tls-auth": regexp.MustCompile(`^OpenVPN Static key V1$`), "tls-crypt": regexp.MustCompile(`^OpenVPN Static key V1$`),
	"tls-crypt-v2": regexp.MustCompile(`^OpenVPN tls-crypt-v2 client key$`),
}

// pemLine is all that may be inside a PEM block, so nothing in one can end the inline file early.
var pemLine = regexp.MustCompile(`^([A-Za-z0-9+/=]*|(Proc-Type|DEK-Info): [A-Za-z0-9,-]+)$`)

// parseOpenVPN reads an .ovpn file and writes a new config from it. Nothing is copied over unread.
func parseOpenVPN(text string) (*ovpnProfile, error) {
	if len(text) > 256<<10 {
		return nil, errors.New("the profile is too big")
	}
	p, blocks := &ovpnProfile{}, map[string]string{}
	var out strings.Builder
	proto, port, cipher, ciphers, checksServer := "udp", "1194", "", false, false
	lines := strings.Split(strings.TrimPrefix(text, "\ufeff"), "\n")
	for i := 0; i < len(lines); i++ {
		args, err := ovpnWords(lines[i])
		if err != nil {
			return nil, fmt.Errorf("line %d of the profile is not readable", i+1)
		}
		if len(args) == 0 {
			continue
		}
		name := strings.TrimPrefix(args[0], "--")
		if tag, ok := strings.CutPrefix(name, "<"); ok && strings.HasSuffix(tag, ">") {
			tag = strings.TrimSuffix(tag, ">")
			start := i + 1
			for i++; i < len(lines) && strings.TrimSpace(lines[i]) != "</"+tag+">"; i++ {
			}
			if i >= len(lines) {
				return nil, fmt.Errorf("the profile's %q part has no end", tag)
			}
			if tag == "auth-user-pass" { // a saved login: the user types it instead
				p.Login = true
				continue
			}
			if ovpnBlocks[tag] == nil {
				return nil, fmt.Errorf("the profile uses %q, which Tailguard does not support", tag)
			}
			if blocks[tag], err = ovpnPEM(lines[start:i], ovpnBlocks[tag]); err != nil {
				return nil, fmt.Errorf("the profile's %q part is not valid", tag)
			}
			continue
		}
		args = args[1:]
		joined := strings.Join(args, " ")
		bad := fmt.Errorf("the profile's %q setting has a value Tailguard does not support", name)
		switch {
		case ovpnBlocks[name] != nil:
			if len(args) > 0 && args[0] == "[inline]" {
				if len(args) == 2 && name == "tls-auth" && (args[1] == "0" || args[1] == "1") {
					fmt.Fprintf(&out, "key-direction %s\n", args[1])
				}
				continue
			}
			return nil, fmt.Errorf("the profile needs another file for %q. Ask for a profile that is one file, with everything in it", name)
		case name == "dev":
			if !strings.HasPrefix(joined, "tun") {
				return nil, errors.New("the profile is for a TAP (Ethernet) VPN, which macOS does not support")
			}
		case name == "proto":
			if proto = ovpnProto(joined); proto == "" {
				return nil, bad
			}
		case name == "port" || name == "rport":
			if _, err := intIn(joined, 1, 65535); err != nil {
				return nil, bad
			}
			port = joined
		case name == "remote":
			r := ovpnRemote{}
			if len(args) < 1 || len(args) > 3 {
				return nil, bad
			}
			r.Host = args[0]
			if len(args) > 1 {
				r.Port = args[1]
				if _, err := intIn(r.Port, 1, 65535); err != nil {
					return nil, bad
				}
			}
			if len(args) > 2 {
				if r.Proto = ovpnProto(args[2]); r.Proto == "" {
					return nil, bad
				}
			}
			if a, err := netip.ParseAddr(r.Host); err == nil && !a.Is4() {
				continue // the network is only looked up for IPv4
			}
			if !domainName.MatchString(r.Host) || len(p.Remotes) >= 64 {
				return nil, bad
			}
			p.Remotes = append(p.Remotes, r)
		case name == "auth-user-pass":
			if len(args) > 0 && args[0] != "[inline]" {
				return nil, errors.New("the profile reads its login from another file. Remove that file's name from the auth-user-pass line")
			}
			p.Login = true
		case name == "static-challenge":
			if len(args) < 2 || len(args) > 3 || len(args) == 3 && args[2] != "scrv1" && args[2] != "concat" {
				return nil, bad
			}
			p.Challenge, p.Concat = ovpnShown(args[0]), len(args) == 3 && args[2] == "concat"
		case name == "cipher":
			if !ovpnCipher.MatchString(joined) {
				return nil, fmt.Errorf("the profile uses the cipher %q, which is not safe any more", ovpnShown(joined))
			}
			cipher = joined
		case name == "tls-version-min":
			if joined == "1.3" { // anything lower would only weaken openvpn's own minimum
				out.WriteString("tls-version-min 1.3\n")
			}
		case name == "ns-cert-type": // the old name of the same check
			if joined != "server" {
				return nil, bad
			}
			checksServer = true
			out.WriteString("remote-cert-tls server\n")
		case ovpnKept[name] != nil || name == "ncp-ciphers":
			if name == "ncp-ciphers" {
				name = "data-ciphers"
			}
			if !ovpnKept[name].MatchString(joined) || len(joined) > 220 {
				return nil, bad
			}
			if name == "data-ciphers" {
				for _, c := range strings.Split(joined, ":") {
					if c = strings.TrimPrefix(c, "?"); c != "DEFAULT" && !ovpnCipher.MatchString(c) {
						return nil, fmt.Errorf("the profile uses the cipher %q, which is not safe any more", c)
					}
				}
				ciphers = true
			}
			if name == "data-ciphers-fallback" && !ovpnCipher.MatchString(joined) {
				return nil, bad
			}
			checksServer = checksServer || name == "remote-cert-tls" || name == "verify-x509-name"
			out.WriteString(name)
			for _, a := range args {
				out.WriteString(" " + ovpnQuote(a))
			}
			out.WriteString("\n")
		case slices.Contains(ovpnDropped, name):
		default:
			return nil, fmt.Errorf("the profile uses %q, which Tailguard does not support", ovpnShown(name))
		}
	}
	switch {
	case len(p.Remotes) == 0:
		return nil, errors.New("the profile has no server with a name or an IPv4 address")
	case blocks["ca"] == "":
		return nil, errors.New("the profile has no server certificate (ca) in it")
	case (blocks["cert"] == "") != (blocks["key"] == ""):
		return nil, errors.New("the profile has only one of your certificate and its key")
	case blocks["cert"] == "" && !p.Login:
		return nil, errors.New("the profile has no way to sign in: it needs a certificate or a username and password")
	}
	for i := range p.Remotes {
		if p.Remotes[i].Port == "" {
			p.Remotes[i].Port = port
		}
		if p.Remotes[i].Proto == "" {
			p.Remotes[i].Proto = proto
		}
	}
	if !checksServer { // without it, anyone with a certificate for the same VPN could pose as the server
		out.WriteString("remote-cert-tls server\n")
	}
	if cipher != "" && !ciphers { // 2.6 and later ignore cipher, which older servers depend on
		fmt.Fprintf(&out, "data-ciphers DEFAULT:%s\ndata-ciphers-fallback %s\n", cipher, cipher)
	}
	if p.Login {
		out.WriteString("auth-user-pass\n")
	}
	for _, tag := range slices.Sorted(maps.Keys(blocks)) {
		fmt.Fprintf(&out, "<%s>\n%s</%s>\n", tag, blocks[tag], tag)
	}
	p.Config = out.String()
	return p, nil
}

func ovpnProto(s string) string {
	switch s {
	case "udp", "udp4", "udp6":
		return "udp"
	case "tcp", "tcp4", "tcp6", "tcp-client", "tcp4-client", "tcp6-client":
		return "tcp"
	}
	return ""
}

// ovpnWords splits a line the way openvpn does, quotes, backslashes and comments included.
func ovpnWords(line string) (words []string, err error) {
	var word strings.Builder
	in, quote, escaped := false, rune(0), false
	for _, r := range strings.TrimRight(line, "\r") {
		if r != '\t' && unicode.IsControl(r) || r == unicode.ReplacementChar {
			return nil, errors.New("control character")
		}
		switch {
		case escaped:
			word.WriteRune(r)
			escaped = false
		case r == '\\' && quote != '\'':
			in, escaped = true, true
		case quote != 0:
			if r == quote {
				quote = 0
			} else {
				word.WriteRune(r)
			}
		case r == ' ' || r == '\t':
			if in {
				words = append(words, word.String())
				word.Reset()
				in = false
			}
		case !in && (r == '#' || r == ';'):
			return words, nil
		case !in && (r == '"' || r == '\''):
			in, quote = true, r
		default:
			in = true
			word.WriteRune(r)
		}
	}
	if quote != 0 || escaped {
		return nil, errors.New("unfinished")
	}
	if in {
		words = append(words, word.String())
	}
	return words, nil
}

func ovpnQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// ovpnPEM keeps the PEM blocks of an inline file and leaves out the text around them.
func ovpnPEM(lines []string, label *regexp.Regexp) (string, error) {
	var b strings.Builder
	inside := ""
	for _, line := range lines {
		line = strings.TrimSpace(line)
		name, begins := strings.CutPrefix(line, "-----BEGIN ")
		switch {
		case inside == "" && begins:
			if inside = strings.TrimSuffix(name, "-----"); !label.MatchString(inside) {
				return "", errors.New("unexpected " + ovpnShown(inside))
			}
		case inside == "":
			continue
		case line == "-----END "+inside+"-----":
			inside = ""
		case !pemLine.MatchString(line):
			return "", errors.New("not PEM")
		}
		if len(line) > 250 { // openvpn would split it
			return "", errors.New("line too long")
		}
		b.WriteString(line + "\n")
	}
	if inside != "" || b.Len() == 0 {
		return "", errors.New("incomplete")
	}
	return b.String(), nil
}

// ovpnShown makes text from a profile or a server fit to show.
func ovpnShown(s string) string {
	r := []rune(strings.Map(func(r rune) rune {
		if !unicode.IsPrint(r) {
			return -1
		}
		return r
	}, s))
	return string(r[:min(len(r), 200)])
}

// openvpn supervises the openvpn program, which only moves packets: the daemon sets the interface, routes and DNS.
type openvpn struct {
	cmd       *exec.Cmd
	events    *os.File // where its script's settings arrive
	conn      net.Conn // its management socket, where it asks for passwords
	profile   *ovpnProfile
	host      string
	endpoint  netip.Addr
	via       path
	ip        string // set once the tunnel is configured
	connected bool
	ever      bool // it has been connected
	settled   bool // the server's settings for this connection have arrived
	updated   time.Time
	user      string
	password  string // with the answer to the profile's challenge, emptied once sent
	sent      bool
	asked     string // what the question is for: cr, crv1 or key
	crv1      []string
	url       string
	question  string
	problem   atomic.Value // string: why it does not work, from its log
	done      chan struct{}
}

// startOpenVPNProgram runs openvpn, with its config on standard input so that the keys never touch the disk.
// event gets the settings the server sent, line what its management socket says, and exited its last words.
func startOpenVPNProgram(bin, script, dir, config string, args []string, event func(*openvpn, map[string]string), line func(*openvpn, string), exited func(*openvpn, string)) (*openvpn, error) {
	dir, err := os.MkdirTemp(dir, "ovpn") // only its owner can open it
	if err != nil {
		return nil, err
	}
	defer os.RemoveAll(dir)
	socket := filepath.Join(dir, "s")
	l, err := net.Listen("unix", socket)
	if err != nil {
		return nil, err
	}
	defer l.Close()
	r, w, err := os.Pipe()
	if err != nil {
		return nil, err
	}
	// Later options win, so what matters for safety comes after the config
	cmd := exec.Command(bin, append([]string{
		"--config", "stdin", "--client", "--nobind", "--persist-tun", "--verb", "2", "--suppress-timestamps",
		"--auth-retry", "interact", "--setenv", "IV_SSO", "webauth,openurl,crtext",
		"--management", socket, "unix", "--management-client", "--management-query-passwords", "--management-hold",
		"--ifconfig-noexec", "--route-noexec", "--dns-updown", "disable",
		"--up", "/usr/bin/true", // with an up script, openvpn also puts the newer dns option in the environment
		"--script-security", "2", "--route-up", "'" + script + "' openvpn-event"}, args...)...)
	cmd.Stdin = strings.NewReader(config)
	cmd.ExtraFiles = []*os.File{w} // fd 3, where openvpn-event writes
	cmd.Env = []string{}
	out, err := cmd.StdoutPipe()
	if err == nil {
		cmd.Stderr = cmd.Stdout
		err = cmd.Start()
	}
	w.Close()
	if err != nil {
		r.Close()
		return nil, err
	}
	o, last := &openvpn{cmd: cmd, events: r, done: make(chan struct{})}, "" // last is complete once done is closed
	go func() {
		defer r.Close()
		for d := json.NewDecoder(r); ; {
			var env map[string]string
			if err := d.Decode(&env); err != nil {
				return
			}
			event(o, env)
		}
	}()
	go func() {
		for sc := bufio.NewScanner(out); sc.Scan(); {
			if s := strings.TrimSpace(sc.Text()); s != "" && !strings.HasPrefix(s, "Exiting due to") && !strings.HasPrefix(s, "Use --help") {
				last = s
			}
			if p := ovpnProblem(sc.Text()); p != "" {
				o.problem.Store(p)
			}
		}
		io.Copy(io.Discard, out) // a line too long for the scanner must not block it
		cmd.Wait()
		close(o.done)
		l.Close()
		exited(o, last)
	}()
	l.(*net.UnixListener).SetDeadline(time.Now().Add(5 * time.Second))
	if o.conn, err = l.Accept(); err != nil {
		r.Close()
		cmd.Process.Kill()
		<-o.done
		return nil, fmt.Errorf("OpenVPN did not start: %s", ovpnShown(last))
	}
	go func() {
		defer o.conn.Close()
		for sc := bufio.NewScanner(o.conn); sc.Scan(); {
			line(o, sc.Text())
		}
	}()
	return o, o.tell("state on\nhold off\nhold release")
}

// ovpnProblem explains the lines of openvpn's log that have a cause the user can do something about.
func ovpnProblem(line string) string {
	switch {
	case strings.Contains(line, "certificate has expired"), strings.Contains(line, "certificate expired"):
		return "a certificate has expired. Ask for a new profile"
	case strings.Contains(line, "VERIFY") && strings.Contains(line, "ERROR"):
		return "the server's certificate is not the one the profile expects"
	case strings.Contains(line, "Opening utun"):
		return "could not create the tunnel interface"
	}
	return ""
}

func (o *openvpn) tell(command string) error {
	o.conn.SetWriteDeadline(time.Now().Add(time.Second))
	_, err := io.WriteString(o.conn, command+"\n")
	return err
}

func (o *openvpn) stop() {
	o.events.Close() // or its script, waiting for us to read, would keep done open for ever
	o.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case <-o.done:
	case <-time.After(5 * time.Second):
		o.cmd.Process.Kill()
		<-o.done
	}
}

// openvpnEvent is what openvpn runs once it is connected: it hands the settings to the daemon and changes nothing.
func openvpnEvent(w io.Writer) error {
	env := map[string]string{}
	for _, kv := range os.Environ() {
		k, v, _ := strings.Cut(kv, "=")
		if k == "tun_mtu" || strings.HasPrefix(k, "ifconfig_") || strings.HasPrefix(k, "route_") || strings.HasPrefix(k, "foreign_option_") {
			env[k] = v
		}
	}
	return json.NewEncoder(w).Encode(env)
}

// parseOpenVPNNet puts the settings under Cisco's names, so the same limits apply to them.
// shortcut: IPv4 only, and not the resolve-domains of the newer dns option, which openvpn hands only to its own DNS script.
// Upgrade when a server needs them.
func parseOpenVPNNet(host string, env map[string]string) (ciscoNet, error) {
	c := map[string]string{"INTERNAL_IP4_ADDRESS": env["ifconfig_local"], "INTERNAL_IP4_MTU": env["tun_mtu"]}
	var routes []netip.Prefix
	tailnet := false
	add := func(addr, mask string) error {
		a, err := netip.ParseAddr(addr)
		m, err2 := netip.ParseAddr(mask)
		if err != nil || err2 != nil || !a.Is4() || !m.Is4() {
			return errors.New("the server sent a bad route")
		}
		bits, size := net.IPMask(m.AsSlice()).Size()
		if size == 0 {
			return errors.New("the server sent a bad route")
		}
		p := netip.PrefixFrom(a, bits).Masked()
		if bits >= cgnat.Bits() && p.Overlaps(cgnat) { // a wider one is for parseCisco to refuse
			tailnet = true
		} else if !slices.Contains(routes, p) {
			routes = append(routes, p)
		}
		return nil
	}
	// The VPN's own network, which openvpn would otherwise reach through the interface's netmask
	own, mask := env["ifconfig_local"], env["ifconfig_netmask"]
	if mask == "" {
		own, mask = env["ifconfig_remote"], "255.255.255.255"
	}
	if own != "" {
		if err := add(own, mask); err != nil {
			return ciscoNet{}, err
		}
	}
	specific := false // a route to more than the VPN's own machines, beside the one for everything
	ownNet := slices.Clone(routes)
	for i := 1; env[fmt.Sprintf("route_network_%d", i)] != ""; i++ {
		gw := env[fmt.Sprintf("route_gateway_%d", i)]
		if gw != "" && gw == env["route_net_gateway"] && gw != env["route_vpn_gateway"] {
			continue // meant to go around the VPN
		}
		network, mask := env[fmt.Sprintf("route_network_%d", i)], env[fmt.Sprintf("route_netmask_%d", i)]
		if err := add(network, mask); err != nil {
			return ciscoNet{}, err
		}
		a, _ := netip.ParseAddr(network)
		specific = specific || mask != "255.255.255.255" && !slices.ContainsFunc(ownNet, func(p netip.Prefix) bool { return p.Contains(a) })
	}
	if all := env["route_redirect_gateway_ipv4"]; all != "" && all != "0" && !specific {
		return ciscoNet{}, errors.New("the VPN wants to carry all of your traffic, which Tailguard does not allow")
	}
	if len(routes) == 0 && tailnet {
		return ciscoNet{}, errors.New("the VPN uses the same addresses as Tailscale, so Tailguard cannot reach it")
	}
	for i, p := range routes {
		c[fmt.Sprintf("CISCO_SPLIT_INC_%d_ADDR", i)] = p.Addr().String()
		c[fmt.Sprintf("CISCO_SPLIT_INC_%d_MASKLEN", i)] = strconv.Itoa(p.Bits())
	}
	c["CISCO_SPLIT_INC"] = strconv.Itoa(len(routes))

	var dns, domains []string
	for i := 1; env[fmt.Sprintf("foreign_option_%d", i)] != ""; i++ {
		f := strings.Fields(env[fmt.Sprintf("foreign_option_%d", i)])
		if len(f) != 3 || f[0] != "dhcp-option" {
			continue
		}
		switch f[1] {
		case "DOMAIN", "DOMAIN-SEARCH", "ADAPTER_DOMAIN_SUFFIX":
			domains = append(domains, f[2])
		case "DNS":
			// A public resolver outside the VPN's networks may be the one this Mac uses, so it is not taken over
			a, err := netip.ParseAddr(f[2])
			if err == nil && !cgnat.Contains(a) && (a.IsPrivate() || slices.ContainsFunc(routes, func(p netip.Prefix) bool { return p.Contains(a) })) {
				dns = append(dns, a.String())
			}
		}
	}
	c["INTERNAL_IP4_DNS"], c["CISCO_SPLIT_DNS"] = strings.Join(dns, " "), strings.Join(domains, " ")
	if _, err := netip.ParseAddr(host); err == nil || len(domains) > 0 {
		host = "" // its domain is only a guess for when the server names none
	}
	return parseCisco(host, c)
}

func (e *Engine) importOpenVPN(name, text string) error {
	p, err := parseOpenVPN(text)
	if err != nil {
		return err
	}
	if !profileName.MatchString(name) {
		return errors.New("the profile name has unsupported characters")
	}
	return e.change(func(c *Config) error {
		c.OpenVPN[name] = p
		if c.ActiveOpenVPN == "" || c.ActiveOpenVPN == name {
			c.ActiveOpenVPN = name
			e.stopOpenVPN()
		}
		return nil
	})
}

func (e *Engine) useOpenVPN(name string) error {
	return e.change(func(c *Config) error {
		if c.OpenVPN[name] == nil {
			return errors.New("no such profile")
		}
		if c.ActiveOpenVPN != name {
			c.ActiveOpenVPN = name
			e.stopOpenVPN()
		}
		return nil
	})
}

func (e *Engine) deleteOpenVPN(name string) error {
	return e.change(func(c *Config) error {
		if c.ActiveOpenVPN == name {
			c.ActiveOpenVPN = ""
			e.stopOpenVPN()
		}
		if p := c.OpenVPN[name]; p != nil {
			for _, r := range p.Remotes {
				delete(c.Endpoints, r.Host)
			}
		}
		delete(c.OpenVPN, name)
		return nil
	})
}

func (e *Engine) startOpenVPN(user, password, code string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	defer e.report()
	e.stopOpenVPN()
	p := e.cfg.OpenVPN[e.cfg.ActiveOpenVPN]
	if p == nil {
		return errors.New("import an OpenVPN profile first")
	}
	if p.Login && user == "" {
		return errors.New("this profile needs a username")
	}
	password = p.secret(password, code)
	for _, s := range []string{user, password} {
		if err := ovpnTypable(s); err != nil {
			return err
		}
	}
	if o := otherVPN(); o != "" {
		return fmt.Errorf("another VPN is using %s. Quit it, then try again", o)
	}
	started := time.Now()
	// shortcut: only the first server name that can be looked up, upgrade when someone's profile needs failover to another
	var ip netip.Addr
	var host string
	var err error
	for _, r := range p.Remotes {
		if host == r.Host {
			continue // just tried
		}
		host = r.Host
		if ip, err = e.lookup(host); err == nil || time.Since(started) > 4*time.Second {
			break // one can take 6 seconds, and everything else waits meanwhile
		}
	}
	if err != nil {
		return err
	}
	o, err := startOpenVPNProgram(filepath.Join(home, "openvpn"), filepath.Join(home, "tailguardd"), filepath.Dir(socketPath), p.config(host, ip),
		[]string{"--dev", "tun", "--dev-node", ovpnTun}, e.openvpnChanged, e.openvpnSaid,
		func(o *openvpn, last string) {
			e.mu.Lock()
			defer e.mu.Unlock()
			if e.ovpn != o {
				return // we stopped it
			}
			log.Printf("openvpn: exited: %s", last)
			e.failOpenVPN(errors.New(o.reason("the connection ended")))
		})
	if err != nil {
		if o != nil {
			o.stop()
		}
		return err
	}
	o.profile, o.host, o.endpoint, o.user, o.password = p, host, ip, user, password
	e.ovpn = o
	e.routeOpenVPN()
	return nil
}

// config is what openvpn reads. The server is given by address, because looking up its name is blocked in privacy mode.
func (p *ovpnProfile) config(host string, ip netip.Addr) string {
	var b strings.Builder
	b.WriteString("connect-timeout 15\n") // a profile's own comes later and wins
	for _, r := range p.Remotes {
		if r.Host == host {
			proto := "udp4"
			if r.Proto == "tcp" {
				proto = "tcp4-client"
			}
			fmt.Fprintf(&b, "remote %s %s %s\n", ip, r.Port, proto)
		}
	}
	return b.String() + p.Config
}

// secret puts the answer to the profile's challenge with the password, the way the server expects them.
func (p *ovpnProfile) secret(password, code string) string {
	switch {
	case p.Challenge == "":
		return password
	case p.Concat:
		return password + code
	}
	return "SCRV1:" + base64.StdEncoding.EncodeToString([]byte(password)) + ":" + base64.StdEncoding.EncodeToString([]byte(code))
}

// ovpnTypable refuses what openvpn cannot take: it would cut a longer password short, or read a line break as a command.
func ovpnTypable(s string) error {
	if strings.ContainsFunc(s, unicode.IsControl) {
		return errors.New("that has a character in it that cannot be sent")
	}
	if len(s) > 127 {
		return errors.New("that username, password or code is too long for OpenVPN")
	}
	return nil
}

func (o *openvpn) reason(otherwise string) string {
	if p, _ := o.problem.Load().(string); p != "" {
		return p
	}
	return otherwise
}

// openvpnSaid handles one line from the management socket. They are described in openvpn's doc/management-notes.txt.
func (e *Engine) openvpnSaid(o *openvpn, line string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ovpn != o {
		return
	}
	kind, text, _ := strings.Cut(line, ":")
	switch kind {
	case ">STATE":
		f := strings.Split(text, ",")
		if len(f) < 2 {
			return
		}
		switch f[1] {
		case "CONNECTED":
			o.connected, o.ever, e.ovpnErr = true, true, nil
			o.url, o.question, o.asked = "", "", ""
			o.problem.Store("")
		case "RECONNECTING":
			o.connected, o.settled, o.url = false, false, ""
			if o.asked == "cr" {
				o.question, o.asked = "", ""
			}
			if !o.ever && len(o.crv1) == 0 && !strings.HasPrefix(slices.Concat(f, []string{"", ""})[2], "auth-failure") {
				e.ovpnErr = errors.New(o.reason("the server is not answering. Still trying"))
			}
		default:
			return
		}
	case ">PASSWORD":
		if !e.openvpnPassword(o, text) {
			return
		}
	case ">INFOMSG":
		if !o.pending(text) {
			return
		}
	case ">FATAL":
		log.Printf("openvpn: %s", text)
		return
	default:
		return
	}
	e.report()
}

// openvpnPassword answers a request for a login, and says whether anything changed.
func (e *Engine) openvpnPassword(o *openvpn, text string) bool {
	switch {
	case strings.HasPrefix(text, "Need 'Auth'"):
		switch {
		case len(o.crv1) > 0:
			o.question, o.asked = ovpnShown(o.crv1[4]), "crv1"
			return true
		case o.sent:
			e.failOpenVPN(errors.New("the server did not accept the sign-in. Turn it on to try again"))
			return false
		}
		o.sent = true
		o.login(o.user, o.password)
		o.password = ""
	case strings.HasPrefix(text, "Need 'Private Key'"):
		o.question, o.asked = "Password of the profile's private key", "key"
		return true
	case strings.HasPrefix(text, "Verification Failed: 'Private Key'"):
		o.problem.Store("the password of the profile's private key is wrong")
	case strings.HasPrefix(text, "Verification Failed: 'Auth'"):
		if _, challenge, ok := strings.Cut(text, "['CRV1:"); ok {
			f := strings.SplitN("CRV1:"+strings.TrimSuffix(challenge, "']"), ":", 5) // CRV1, flags, state, username, question
			if len(f) == 5 && ovpnTypable(f[2]) == nil {
				o.crv1 = f
				return false
			}
		}
		if !o.profile.Login { // it would go on for ever, as there is nothing to ask again
			e.failOpenVPN(errors.New("the server did not accept the sign-in. Turn it on to try again"))
		}
	}
	return false
}

func (o *openvpn) login(user, password string) {
	o.tell(`username "Auth" ` + ovpnQuote(user) + "\n" + `password "Auth" ` + ovpnQuote(password))
}

// pending takes in what the server wants before it finishes a sign-in, and says whether that changed anything.
func (o *openvpn) pending(text string) bool {
	method, rest, _ := strings.Cut(text, ":")
	switch method {
	case "WEB_AUTH", "OPEN_URL":
		if method == "WEB_AUTH" {
			_, rest, _ = strings.Cut(rest, ":") // flags, such as how big the window should be
		}
		u, err := url.Parse(rest)
		if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil {
			log.Printf("openvpn: ignored a sign-in page that is not https")
			return false
		}
		o.url = u.String()
	case "CR_TEXT":
		_, rest, _ = strings.Cut(rest, ":")
		o.question, o.asked = ovpnShown(rest), "cr"
	default:
		return false
	}
	return true
}

func (e *Engine) answerOpenVPN(text string) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	o := e.ovpn
	if o == nil || o.asked == "" {
		return errors.New("the server is not waiting for an answer any more")
	}
	if err := ovpnTypable(text); err != nil {
		return err
	}
	switch o.asked {
	case "cr":
		o.tell("cr-response " + base64.StdEncoding.EncodeToString([]byte(text)))
	case "crv1":
		user, err := base64.StdEncoding.DecodeString(o.crv1[3])
		answer := "CRV1::" + o.crv1[2] + "::" + text
		if err != nil || ovpnTypable(string(user)) != nil || ovpnTypable(answer) != nil {
			return errors.New("the server asked in a way Tailguard does not understand")
		}
		o.crv1 = nil
		o.login(string(user), answer)
	case "key":
		o.tell(`password "Private Key" ` + ovpnQuote(text))
	}
	o.question, o.asked = "", ""
	e.report()
	return nil
}

func (e *Engine) openvpnChanged(o *openvpn, env map[string]string) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.ovpn != o {
		return
	}
	if o.settled {
		// The server changed its settings (PUSH_UPDATE). openvpn leaves the routes it took back in the environment, so only a
		// new connection shows which are left. A server that does this every time would keep it reconnecting.
		if time.Since(o.updated) < time.Minute {
			e.failOpenVPN(errors.New("the server keeps changing its settings"))
			return
		}
		o.updated = time.Now()
		o.cmd.Process.Signal(syscall.SIGUSR1)
		return
	}
	o.settled = true
	n, err := parseOpenVPNNet(o.host, env)
	if err == nil {
		err = e.checkAddress(n.addr)
	}
	if err == nil {
		clearResolvers(ovpnMark) // the server can send other settings when it reconnects
		err = n.apply(ovpnTun, ovpnMark)
	}
	if err != nil {
		log.Printf("openvpn: %v", err)
		e.failOpenVPN(err)
		return
	}
	o.ip = n.addr.String()
	e.report()
}

// failOpenVPN turns it off and says why.
func (e *Engine) failOpenVPN(err error) {
	e.stopOpenVPN()
	e.ovpnErr = err
	e.report()
}

func (e *Engine) stopOpenVPN() {
	e.ovpnErr = nil
	if o := e.ovpn; o != nil {
		e.ovpn = nil
		clearResolvers(ovpnMark)
		o.stop() // destroys the interface, and its routes with it
		e.unroute(o.endpoint)
	}
}

// routeOpenVPN keeps the server reachable outside its own tunnel, the same way as Cisco's.
func (e *Engine) routeOpenVPN() {
	if e.ovpn != nil && e.routeServer(e.ovpn.endpoint, &e.ovpn.via) && e.ovpn.ip != "" {
		e.ovpn.cmd.Process.Signal(syscall.SIGUSR1) // reconnect now rather than after a timeout
	}
}

func (e *Engine) openvpnStatus(s *Status) {
	s.OpenVPNActive, s.OpenVPNError, s.OpenVPNProfiles = e.cfg.ActiveOpenVPN, text(e.ovpnErr), []OpenVPNProfile{}
	for _, name := range slices.Sorted(maps.Keys(e.cfg.OpenVPN)) {
		p := e.cfg.OpenVPN[name]
		s.OpenVPNProfiles = append(s.OpenVPNProfiles, OpenVPNProfile{Name: name, Host: p.Remotes[0].Host, Login: p.Login, Challenge: p.Challenge})
	}
	if o := e.ovpn; o != nil {
		s.OpenVPN, s.OpenVPNIP, s.OpenVPNUp = true, o.ip, o.connected && o.ip != ""
		s.OpenVPNURL, s.OpenVPNQuestion = o.url, o.question
	}
}
