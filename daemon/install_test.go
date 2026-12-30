package main

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// An update stops the old daemon and loads the new one while launchd is still removing the first.
func TestBootstrapAfterBootout(t *testing.T) {
	const name = "io.github.josthedude.tailguard-test"
	domain := fmt.Sprintf("gui/%d", os.Getuid())
	plist := filepath.Join(t.TempDir(), name+".plist")
	os.WriteFile(plist, []byte(`<plist version="1.0"><dict><key>Label</key><string>`+name+`</string>
<key>ProgramArguments</key><array><string>/bin/sh</string><string>-c</string>
<string>trap 'sleep 1; exit 0' TERM; while :; do sleep 0.05; done</string></array>
<key>RunAtLoad</key><true/></dict></plist>`), 0644)
	if _, err := run("/bin/launchctl", "bootstrap", domain, plist); err != nil {
		t.Skipf("no login session: %v", err)
	}
	defer run("/bin/launchctl", "bootout", domain+"/"+name)
	time.Sleep(500 * time.Millisecond) // let the shell set its trap
	run("/bin/launchctl", "bootout", domain+"/"+name)
	if err := bootstrap(domain, plist); err != nil {
		t.Fatal(err)
	}
	time.Sleep(500 * time.Millisecond)
	bootout(domain + "/" + name)
	if _, err := run("/bin/launchctl", "print", domain+"/"+name); err == nil {
		t.Error("bootout returned before the service was gone")
	}
}
