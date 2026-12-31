package main

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
)

const warpKey = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="

func warpReply(peer, host, v4 string) string {
	return fmt.Sprintf(`{"id":"11-22","token":"secret","config":{"peers":[{"public_key":%q,"endpoint":{"host":%q,"v4":"192.0.2.9:0","ports":[500]}}],"interface":{"addresses":{"v4":%q,"v6":""}}}}`, peer, host, v4)
}

// fakeCloudflare answers every sign-up with the given reply and records the requests.
func fakeCloudflare(t *testing.T, status *int, reply *string) *[]string {
	calls := &[]string{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		*calls = append(*calls, r.Method+" "+r.URL.Path+" "+r.Header.Get("Authorization"))
		if r.Header.Get("User-Agent") != "Tailguard/"+version {
			t.Errorf("does not say who it is: %q", r.Header)
		}
		var sent map[string]string
		if r.Method == "POST" && (json.Unmarshal(b, &sent) != nil || len(sent["key"]) != 44 || sent["tos"] == "" || sent["model"] != "" || sent["name"] != "") {
			t.Errorf("sent %s", b)
		}
		w.WriteHeader(*status)
		io.WriteString(w, *reply)
	}))
	old := warpAPI
	warpAPI = srv.URL + "/reg"
	t.Cleanup(func() { srv.Close(); warpAPI = old })
	return calls
}

func TestWARP(t *testing.T) {
	e, _, _ := testEngine(t)
	status, reply := 429, ""
	calls := fakeCloudflare(t, &status, &reply)
	e.cfg.Reconnect = false
	home := &Profile{Host: "192.0.2.1", AllowedIPs: halves[:1]} // carries only some networks
	e.cfg.Profiles["home"], e.cfg.Profiles["away"], e.cfg.Active = home, &Profile{Host: "192.0.2.2", AllowedIPs: halves}, "home"

	if err := e.turnWARP(true); err == nil || !strings.Contains(err.Error(), "not letting this Mac sign up") || e.cfg.Active != "home" || e.cfg.WireGuard {
		t.Fatalf("refused sign-up: %v, %+v", err, e.cfg)
	}
	status, reply = 200, warpReply(warpKey, "192.0.2.8:2408", "172.16.0.2")
	for range 2 {
		if err := e.turnWARP(true); err != nil {
			t.Fatal(err)
		}
	}
	if len(*calls) != 2 { // the refused one, and one more
		t.Errorf("signed up again: %q", *calls)
	}
	if c := loadConfig(); c.WARP == nil || c.WARP.Token != "secret" || c.Profiles[warpName] == nil || !c.WireGuard {
		t.Errorf("not saved: %+v", c)
	}
	s := e.status()
	if !s.WARP || !s.WARPActive || !s.FullTunnel || s.Active != "home" || !slices.Equal(s.Profiles, []string{"away", "home"}) {
		t.Errorf("on: %+v", s)
	}
	if b, _ := json.Marshal(s); strings.Contains(string(b), "secret") {
		t.Error("told the app the token")
	}

	if err := e.do(Request{Op: "set", Key: "wireguard", Value: true}); err != nil || e.cfg.Active != "home" || !e.cfg.WireGuard {
		t.Errorf("WireGuard did not take over: %v, %q", err, e.cfg.Active)
	}
	e.turnWARP(true)
	e.do(Request{Op: "profile", Name: "away"})
	if s := e.status(); !s.WARPActive || s.Active != "away" || e.cfg.LastProfile != "away" {
		t.Errorf("chose another profile: %+v", s)
	}
	if e.do(Request{Op: "profile", Name: warpName}) == nil {
		t.Error("WARP is not a WireGuard profile")
	}
	e.do(Request{Op: "import", Name: "new", Config: good})
	if s := e.status(); !s.WARPActive || s.Active != "away" {
		t.Errorf("imported another profile: %+v", s)
	}
	e.do(Request{Op: "delete", Name: "new"})
	e.do(Request{Op: "delete", Name: "away"})
	if s := e.status(); !s.WARPActive || s.Active != "home" {
		t.Errorf("deleted the last one used: %+v", s)
	}
	e.cfg.WireGuard = false // as choosing an exit node does
	if s := e.status(); s.WARPActive || s.FullTunnel || s.Active != "home" {
		t.Errorf("turned off by an exit node: %+v", s)
	}
	e.turnWARP(true)
	if e.turnWARP(false); e.cfg.WireGuard || e.cfg.Active != "home" {
		t.Errorf("still on: %+v", e.cfg)
	}
	e.cfg.WireGuard = true
	if e.turnWARP(false); !e.cfg.WireGuard {
		t.Error("turned off a WireGuard profile")
	}

	status = 500 // the registration must go here even when it cannot go there
	if err := e.deleteWARP(); err != nil || e.cfg.WARP != nil || e.status().WARP || e.cfg.Active != "home" {
		t.Errorf("not deleted: %v, %+v", err, e.cfg)
	}
	if last := (*calls)[len(*calls)-1]; last != "DELETE /reg/11-22 Bearer secret" {
		t.Errorf("asked for %q", last)
	}
}

func TestWARPAlone(t *testing.T) {
	e, _, _ := testEngine(t)
	status, reply := 200, warpReply(warpKey, "", "172.16.0.2")
	fakeCloudflare(t, &status, &reply)
	if err := e.turnWARP(true); err != nil {
		t.Fatal(err)
	}
	if p := e.cfg.Profiles[warpName]; p.Host != "192.0.2.9" || p.Port != 500 {
		t.Errorf("endpoint without a name: %s:%d", p.Host, p.Port)
	}
	if err := e.do(Request{Op: "set", Key: "wireguard", Value: true}); err == nil || !e.status().WARPActive {
		t.Errorf("no WireGuard profile to change to: %v, %+v", err, e.status())
	}
	if e.turnWARP(false); e.cfg.Active != "" || len(e.status().Profiles) != 0 {
		t.Errorf("%+v", e.status())
	}
}

func TestWARPBadReply(t *testing.T) {
	var status int
	var reply string
	calls := fakeCloudflare(t, &status, &reply)
	for name, bad := range map[string]string{
		"not JSON": "<html>", "no peers": `{"id":"a","token":"b"}`, "path as ID": `{"id":"../x","token":"b"}`,
		"bad key": warpReply("x", "192.0.2.8:2408", "172.16.0.2"), "no address": warpReply(warpKey, "192.0.2.8:2408", ""),
		"extra lines": warpReply(warpKey, "192.0.2.8:2408", "172.16.0.2\nPostUp = x"), "odd host": warpReply(warpKey, "a b:2408", "172.16.0.2"),
	} {
		status, reply, *calls = 200, bad, nil
		if _, _, err := registerWARP(); err == nil {
			t.Errorf("%s: accepted", name)
		}
		if cleaned := len(*calls) == 2; cleaned != strings.Contains(bad, "secret") && name != "no peers" {
			t.Errorf("%s: %q", name, *calls)
		}
	}
}

func TestWARPName(t *testing.T) {
	e, _, _ := testEngine(t)
	status, reply := 200, warpReply(warpKey, "192.0.2.8:2408", "172.16.0.2")
	calls := fakeCloudflare(t, &status, &reply)
	e.cfg.WireGuard = true // with no profile yet
	if err := e.do(Request{Op: "import", Name: warpName, Config: good}); err != nil || e.status().WARPActive {
		t.Errorf("importing turned it on: %v", err)
	}
	e.do(Request{Op: "delete", Name: warpName})
	e.turnWARP(true)
	if err := e.do(Request{Op: "delete", Name: warpName}); err != nil || e.cfg.WARP != nil || e.cfg.WireGuard || !strings.HasPrefix((*calls)[len(*calls)-1], "DELETE") {
		t.Errorf("deleting it like a profile left the registration: %v, %q", err, *calls)
	}

	for host, warp := range map[string]bool{"vpn.example.org": false, "192.0.2.1": false, "notcloudflareclient.com": false,
		"engage.cloudflareclient.com": true, "162.159.193.5": true} {
		e.cfg.WARP, e.cfg.Active = nil, warpName
		e.cfg.Profiles = map[string]*Profile{warpName: {Host: host}, warpName + " 2": {}}
		e.save()
		c := newEngine(func(Status) {}).cfg
		if kept := c.Profiles[warpName] != nil; kept != warp || (c.Active == warpName) != warp || c.Profiles[c.Active].Host != host || !warp && len(c.Profiles) != 2 {
			t.Errorf("%s: %q %v", host, c.Active, c.Profiles)
		}
	}
}
