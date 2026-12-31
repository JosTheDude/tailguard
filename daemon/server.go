package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Request is the whole IPC surface: one JSON object per line. Each gets {"done": op}, plus
// {"error"} or {"diagnostics"}. {"status"} is pushed whenever it changes.
type Request struct {
	Op     string `json:"op"`
	Key    string `json:"key"`
	Value  bool   `json:"value"`
	Name   string `json:"name"`
	Config string `json:"config"`
}

type Reply struct {
	Status      *Status `json:"status,omitempty"`
	Diagnostics string  `json:"diagnostics,omitempty"`
	Error       string  `json:"error,omitempty"`
	Done        string  `json:"done,omitempty"`
}

type Server struct {
	mu    sync.Mutex
	conns map[net.Conn]bool
	last  []byte
}

func (s *Server) publish(st Status) {
	b, _ := json.Marshal(Reply{Status: &st})
	s.mu.Lock()
	defer s.mu.Unlock()
	if string(b) == string(s.last) {
		return
	}
	s.last = b
	for c := range s.conns {
		send(c, b)
	}
}

func send(c net.Conn, b []byte) {
	c.SetWriteDeadline(time.Now().Add(time.Second)) // a stuck client must not stall the daemon
	if _, err := c.Write(append(b, '\n')); err != nil {
		c.Close()
	}
}

// listen makes a socket only the installing user (and root) can open.
func listen(path string, uid int) (net.Listener, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
		return nil, err
	}
	os.Remove(path)
	l, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := errors.Join(os.Chmod(path, 0600), os.Chown(path, uid, -1)); err != nil {
		l.Close()
		return nil, err
	}
	return l, nil
}

func (s *Server) serve(l net.Listener, e *Engine) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go s.handle(c, e)
	}
}

func (s *Server) handle(c net.Conn, e *Engine) {
	s.mu.Lock()
	s.conns[c] = true
	if s.last != nil {
		send(c, s.last)
	}
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
		c.Close()
	}()
	sc := bufio.NewScanner(c)
	sc.Buffer(nil, 1<<20) // a profile with its certificates can be larger than the usual 64 KB
	for sc.Scan() {
		var r Request
		reply := Reply{}
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			reply.Error = "bad request"
		} else if r.Op == "diagnostics" {
			reply.Diagnostics = e.diagnostics()
		} else if err := e.do(r); err != nil {
			reply.Error = err.Error()
		}
		reply.Done = r.Op
		b, _ := json.Marshal(reply)
		s.mu.Lock()
		send(c, b)
		s.mu.Unlock()
	}
}

func (e *Engine) do(r Request) error {
	switch r.Op {
	case "refresh":
		e.refresh()
		return nil
	case "reconnect":
		e.reconnect()
		return nil
	case "login":
		return e.withTailnet(r.Name, (*tailnet).login)
	case "account-add": // name is a self-hosted control server, or empty for Tailscale
		return e.addTailnet(r.Name)
	case "account": // name is the ID from Status, value whether it is on
		return e.change(func(c *Config) error { return c.turnTailnet(r.Name, r.Value) })
	case "account-main":
		return e.change(func(c *Config) error { return c.useTailnet(r.Name) })
	case "account-delete":
		return e.deleteTailnet(r.Name)
	case "exit": // name is a device's ID, or empty for none
		return e.withTailnet("", func(t *tailnet, ctx context.Context) error { return e.useExit(t, ctx, r.Name) })
	case "cisco": // key is the kind of VPN, name the server and config the session token from the sign-in window, or empty to disconnect
		if r.Config != "" {
			return e.startCisco(r.Key, r.Name, r.Config)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.stopCisco(e.cfg.KeepCisco)
		e.report()
		return nil
	case "cisco-resume":
		return e.resumeCisco()
	case "cisco-logout": // also turns it off
		e.mu.Lock()
		defer e.mu.Unlock()
		e.stopCisco(false)
		e.report()
		return nil
	case "warp": // turning it on the first time registers this Mac, which accepts Cloudflare's terms: the app asks before it sends this
		return e.turnWARP(r.Value)
	case "warp-delete":
		return e.deleteWARP()
	case "openvpn-import":
		return e.importOpenVPN(r.Name, r.Config)
	case "openvpn-profile":
		return e.useOpenVPN(r.Name)
	case "openvpn-delete":
		return e.deleteOpenVPN(r.Name)
	case "openvpn": // name is the username, config the password and key the answer to the profile's challenge, each empty if not needed
		if r.Value {
			return e.startOpenVPN(r.Name, r.Config, r.Key)
		}
		e.mu.Lock()
		defer e.mu.Unlock()
		e.stopOpenVPN()
		e.report()
		return nil
	case "openvpn-answer": // config is the answer to OpenVPNQuestion
		return e.answerOpenVPN(r.Config)
	case "pause", "resume":
		return e.change(func(c *Config) error { c.Paused = r.Op == "pause"; return nil })
	case "reset":
		return e.change(func(c *Config) error {
			c.WireGuard, c.Tailscale, c.Privacy = false, false, false
			e.stopCisco(false)
			e.stopOpenVPN()
			return nil
		})
	case "set":
		return e.change(func(c *Config) error {
			switch r.Key {
			case "wireguard":
				if r.Value && c.Active == warpName && c.afterWARP() == "" {
					return errors.New("import a WireGuard profile first")
				}
				c.WireGuard = r.Value
				if r.Value {
					e.leaveWARP()
				}
			case "tailscale":
				c.Tailscale = r.Value
			case "privacy":
				c.Privacy = r.Value
			case "lan":
				c.LAN = r.Value
			case "reconnect":
				c.Reconnect = r.Value
			case "keepCisco":
				c.KeepCisco = r.Value
				if !r.Value && e.cisco == nil {
					e.stopCisco(false)
				}
			case "severalTailnets":
				c.SeveralTailnets = r.Value
				c.fixTailnets()
			default:
				return errors.New("unknown setting")
			}
			return nil
		})
	case "import":
		p, err := parseProfile(r.Config)
		if err != nil {
			return err
		}
		if !profileName.MatchString(r.Name) {
			return errors.New("the profile name has unsupported characters")
		}
		return e.change(func(c *Config) error {
			c.Profiles[r.Name] = p
			if c.Active == "" && r.Name != warpName || c.Active == r.Name {
				c.Active = r.Name
				e.disconnect() // apply reconnects with the new keys
			}
			return nil
		})
	case "profile":
		return e.change(func(c *Config) error {
			if c.Profiles[r.Name] == nil || r.Name == warpName {
				return errors.New("no such profile")
			}
			if c.Active == warpName {
				c.LastProfile = r.Name // for when WARP is turned off
				return nil
			}
			c.Active = r.Name
			e.disconnect()
			return nil
		})
	case "delete":
		if r.Name == warpName {
			return e.deleteWARP() // there is a registration to end too
		}
		return e.change(func(c *Config) error {
			if p := c.Profiles[r.Name]; p != nil {
				delete(c.Endpoints, p.Host)
			}
			delete(c.Profiles, r.Name)
			if c.Active == r.Name {
				c.Active = ""
				e.disconnect()
			}
			return nil
		})
	}
	return errors.New("unknown request")
}
