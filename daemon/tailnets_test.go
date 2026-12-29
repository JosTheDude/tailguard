package main

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/net/dns/dnsmessage"
)

func TestTailnetConfig(t *testing.T) {
	c := &Config{SeveralTailnets: true}
	if json.Unmarshal([]byte(`{"Tailscale":true}`), c); c.Main != "" {
		t.Fatal(c.Main)
	}
	c.fixTailnets()
	if c.Main != "tailscale" || !c.Tailnets[0].On {
		t.Fatalf("an older config must keep its login: %+v", c)
	}
	if id, _ := c.freeTailnet(); id != "tailscale" || len(c.Tailnets) != 1 {
		t.Fatalf("the first login goes in the first folder, got %s", id)
	}
	c.Tailnets[0].Login = "a"
	id, _ := c.freeTailnet()
	if again, _ := c.freeTailnet(); id != "tailscale-2" || again != id || c.Main != "tailscale" {
		t.Fatalf("got %s, then %s, main %s", id, again, c.Main)
	}
	c.Tailnets[1].Login = "b"
	if got := c.extras(); !reflect.DeepEqual(got, []string{"tailscale-2"}) {
		t.Error(got)
	}
	if err := c.turnTailnet("tailscale", false); err != nil || c.Main != "tailscale-2" || len(c.extras()) != 0 {
		t.Errorf("turning the main one off should promote the other: %v, %+v", err, c)
	}
	if c.turnTailnet("tailscale-2", false) == nil || c.turnTailnet("../x", true) == nil || c.useTailnet("../x") == nil {
		t.Error("turned off the last one, or accepted an unknown one")
	}
	if c.useTailnet("tailscale"); c.Main != "tailscale" || !reflect.DeepEqual(c.extras(), []string{"tailscale-2"}) {
		t.Errorf("%+v", c)
	}
	for range maxTailnets - 2 {
		id, err := c.freeTailnet()
		if err != nil || !ourTun(extraTun(id)) {
			t.Fatal(id, err)
		}
		c.tailnet(id).Login = id
	}
	if _, err := c.freeTailnet(); err == nil {
		t.Error("no limit")
	}
	if a, b := extraTun("tailscale"), extraTun("tailscale-2"); a != "utun8474" || b != "utun8475" {
		t.Error(a, b)
	}
}

func TestOneTailnetAtATime(t *testing.T) {
	c := &Config{Tailnets: []SavedTailnet{{ID: "tailscale", Login: "a"}}}
	c.fixTailnets()
	check := func(what, main string) {
		t.Helper()
		if c.Main != main || !c.tailnet(main).On || len(c.extras()) != 0 {
			t.Errorf("%s: %+v", what, c)
		}
	}
	check("start", "tailscale")
	c.freeTailnet()
	check("add", "tailscale-2")
	c.turnTailnet("tailscale", true)
	check("back out of the login", "tailscale")
	if id, _ := c.freeTailnet(); id != "tailscale-2" || len(c.Tailnets) != 2 {
		t.Errorf("did not reuse the unfinished login: %s", id)
	}
	c.tailnet("tailscale-2").Login = "b"
	c.SeveralTailnets = true
	c.turnTailnet("tailscale", true)
	if c.Main != "tailscale-2" || len(c.extras()) != 1 {
		t.Errorf("several: %+v", c)
	}
	c.SeveralTailnets = false
	c.fixTailnets()
	check("setting off again", "tailscale-2")
}

func TestSkipRoute(t *testing.T) {
	for args, want := range map[string]bool{
		"-q -n add -inet 100.64.0.0/10 -iface utun8472":         false,
		"-q -n add -inet 100.64.0.0/10 -iface utun8475":         true,
		"-q -n delete -inet 100.100.100.100/32 -iface utun8475": true,
		"-q -n add -inet6 fd7a:115c:a1e0::/48 -iface utun8475":  true,
		"-q -n add -inet 0.0.0.0/0 -iface utun8475":             true,
		"-q -n add -inet 0.0.0.0/0 -iface utun8472":             false,
		"-q -n add -inet 192.168.77.0/24 -iface utun8475":       false,
		"-n get -inet default":                                  false,
		"":                                                      false,
	} {
		if got := skipRoute(strings.Fields(args)); got != want {
			t.Errorf("%s: got %v", args, got)
		}
	}
}

func TestWriteResolvers(t *testing.T) {
	dir := t.TempDir()
	theirs := filepath.Join(dir, "theirs.com")
	os.WriteFile(theirs, []byte("nameserver 192.0.2.1\n"), 0644)
	a, b := filepath.Join(dir, "a.ts.net"), filepath.Join(dir, "b.ts.net")
	check := func(want map[string]string) {
		t.Helper()
		want[theirs] = "nameserver 192.0.2.1\n"
		files, _ := filepath.Glob(dir + "/*")
		got := map[string]string{}
		for _, f := range files {
			text, _ := os.ReadFile(f)
			got[f] = string(text)
		}
		if !reflect.DeepEqual(got, want) {
			t.Errorf("got %q", got)
		}
	}
	if err := writeResolvers(dir, map[string]string{a: "port 1\n", b: "port 2\n"}); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{a: tailnetMark + "port 1\n", b: tailnetMark + "port 2\n"})
	if writeResolvers(dir, map[string]string{a: "port 3\n", theirs: "port 4\n"}) == nil {
		t.Error("no error for a file that is not ours")
	}
	check(map[string]string{a: tailnetMark + "port 3\n"})
	if err := writeResolvers(dir, nil); err != nil {
		t.Fatal(err)
	}
	check(map[string]string{})
}

func TestAnswerName(t *testing.T) {
	ask := func(_ context.Context, name, kind string) ([]byte, error) {
		if name != "nas.a.ts.net." || kind != "A" {
			return nil, errors.New("refused")
		}
		m := dnsmessage.Message{Answers: []dnsmessage.Resource{{
			Header: dnsmessage.ResourceHeader{Name: dnsmessage.MustNewName(name), Class: dnsmessage.ClassINET},
			Body:   &dnsmessage.AResource{A: [4]byte{100, 64, 0, 1}}}}}
		return m.Pack()
	}
	for _, c := range []struct {
		name    string
		kind    dnsmessage.Type
		code    dnsmessage.RCode
		answers int
	}{
		{"nas.a.ts.net.", dnsmessage.TypeA, dnsmessage.RCodeSuccess, 1},
		{"nas.a.ts.net.", dnsmessage.Type(65), dnsmessage.RCodeSuccess, 0},
		{"other.a.ts.net.", dnsmessage.TypeA, dnsmessage.RCodeServerFailure, 0},
	} {
		q := dnsmessage.Message{Header: dnsmessage.Header{ID: 7, RecursionDesired: true},
			Questions: []dnsmessage.Question{{Name: dnsmessage.MustNewName(c.name), Type: c.kind, Class: dnsmessage.ClassINET}}}
		b, _ := q.Pack()
		var got dnsmessage.Message
		if err := got.Unpack(answerName(b, ask)); err != nil {
			t.Fatal(err)
		}
		if got.ID != 7 || !got.Response || got.RCode != c.code || len(got.Answers) != c.answers || !reflect.DeepEqual(got.Questions, q.Questions) {
			t.Errorf("%s %v: got %+v", c.name, c.kind, got)
		}
	}
	if answerName([]byte("junk"), ask) != nil {
		t.Error("answered junk")
	}
}
