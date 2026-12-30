// Command tailguardd is Tailguard's root daemon. It is the only thing that changes routes, DNS or the firewall.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

const (
	home       = "/Library/Application Support/Tailguard"
	stateDir   = home + "/state"
	socketPath = "/var/run/tailguard/tailguardd.sock"
	tsSocket   = "/var/run/tailguard/tailscaled.sock"
	label      = "io.github.josthedude.tailguardd"
	plistPath  = "/Library/LaunchDaemons/" + label + ".plist"
	logPath    = "/Library/Logs/Tailguard.log"
)

// Variables for tests.
var (
	configPath = stateDir + "/config.json"
	tokenPath  = stateDir + "/pf-token"
)

var version = "dev" // set by scripts/build.sh

func main() {
	log.SetFlags(log.LstdFlags)
	if filepath.Base(os.Args[0]) == "route" { // called by tailscaled, through shimDir
		if err := routeShim(os.Args[1:]); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(1)
		}
		return
	}
	cmd := ""
	if len(os.Args) > 1 {
		cmd = os.Args[1]
	}
	fs := flag.NewFlagSet(cmd, flag.ExitOnError)
	uid := fs.Int("uid", -1, "user allowed to control the daemon")
	if len(os.Args) > 2 {
		fs.Parse(os.Args[2:])
	}
	if cmd == "version" {
		fmt.Println(version)
		return
	}
	if cmd == "cisco-event" {
		if err := ciscoEvent(os.NewFile(3, "daemon")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if cmd == "openvpn-event" {
		if err := openvpnEvent(os.NewFile(3, "daemon")); err != nil {
			log.Fatal(err)
		}
		return
	}
	if os.Geteuid() != 0 {
		log.Fatal("tailguardd must run as root")
	}
	var err error
	switch cmd {
	case "run":
		err = runDaemon(*uid)
	case "install":
		err = install(*uid)
	case "uninstall":
		err = uninstall()
	default:
		err = errors.New("usage: tailguardd run|install|uninstall|version")
	}
	if err != nil {
		log.Fatal(err)
	}
}

func runDaemon(uid int) error {
	// The firewall lets only this group past the tunnel. tailscaled inherits it.
	if err := syscall.Setgid(transportGID); err != nil {
		return err
	}
	l, err := listen(socketPath, uid)
	if err != nil {
		return err
	}
	srv := &Server{conns: map[net.Conn]bool{}}
	e := newEngine(srv.publish)
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, syscall.SIGINT)
	e.start()
	go srv.serve(l, e)
	<-stop
	l.Close()
	e.shutdown()
	return nil
}

func install(uid int) error {
	if uid <= 0 {
		return errors.New("install needs --uid of the user who will control Tailguard")
	}
	self, err := os.Executable()
	if err != nil {
		return err
	}
	run("/bin/launchctl", "bootout", "system/"+label) // fails when not installed yet
	if err := os.MkdirAll(home, 0755); err != nil {
		return err
	}
	if err := os.MkdirAll(stateDir, 0700); err != nil {
		return err
	}
	for _, name := range []string{"tailguardd", "tailscaled", "openconnect", "openvpn"} {
		if err := copyFile(filepath.Join(filepath.Dir(self), name), filepath.Join(home, name)); err != nil {
			return err
		}
	}
	if err := errors.Join(os.RemoveAll(shimDir), os.Mkdir(shimDir, 0755), os.Symlink(filepath.Join(home, "tailguardd"), filepath.Join(shimDir, "route"))); err != nil {
		return err
	}
	plist := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>Label</key><string>%s</string>
<key>ProgramArguments</key><array><string>%s/tailguardd</string><string>run</string><string>--uid</string><string>%d</string></array>
<key>RunAtLoad</key><true/>
<key>KeepAlive</key><true/>
<key>ExitTimeOut</key><integer>15</integer>
<key>StandardErrorPath</key><string>%s</string>
</dict></plist>
`, label, home, uid, logPath)
	if err := os.WriteFile(plistPath, []byte(plist), 0644); err != nil {
		return err
	}
	return bootstrap("system", plistPath)
}

// bootstrap retries because launchd refuses a service while the old copy is still shutting down (ExitTimeOut is 15 seconds).
func bootstrap(domain, plist string) error {
	for deadline := time.Now().Add(20 * time.Second); ; time.Sleep(250 * time.Millisecond) {
		_, err := run("/bin/launchctl", "bootstrap", domain, plist)
		if err == nil || time.Now().After(deadline) {
			return err
		}
	}
}

// bootout stops a service and waits for it, because launchctl can return while the service is still shutting down.
func bootout(service string) {
	run("/bin/launchctl", "bootout", service)
	for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(250 * time.Millisecond) {
		if _, err := run("/bin/launchctl", "print", service); err != nil {
			return
		}
	}
}

// uninstall puts the network back and removes every file Tailguard owns, saved keys included.
func uninstall() error {
	bootout("system/" + label)
	pfDisable()
	clearDNS()
	clearResolvers(resolverMark)
	clearResolvers(ovpnMark)
	writeResolvers(resolverDir, nil)
	run(filepath.Join(home, "tailscaled"), "--cleanup", "--tun="+tsTun)
	return errors.Join(os.RemoveAll(home), os.RemoveAll(filepath.Dir(socketPath)), remove(plistPath), remove(logPath))
}

func remove(path string) error {
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}

// copyFile replaces dst atomically, so a running binary is never written over.
func copyFile(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	tmp := dst + ".new"
	os.Remove(tmp)
	out, err := os.OpenFile(tmp, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0755)
	if err != nil {
		return err
	}
	_, err = io.Copy(out, in)
	if err := errors.Join(err, out.Close()); err != nil {
		return err
	}
	return os.Rename(tmp, dst)
}
