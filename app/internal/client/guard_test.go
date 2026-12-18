package client

import (
	"encoding/json"
	"testing"
)

func TestProbeCannotUseDirectExceptions(t *testing.T) {
	link, _ := ParseLink(goodLink)
	data, err := Config(link, Options{SocksPort: 10880, HTTPPort: 10881, ProbePort: 18999, TUN: true, DirectDomains: []string{"full:www.gstatic.com"}, DirectIPs: []string{"1.1.1.1/32"}})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Inbounds []struct {
			Tag, Listen string
			Port        int
		}
		Routing struct {
			Rules []struct {
				InboundTag  []string
				OutboundTag string
			}
		}
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, b := range cfg.Inbounds {
		if b.Tag == "probe" && b.Listen == "127.0.0.1" && b.Port == 18999 {
			found = true
		}
	}
	if !found || len(cfg.Routing.Rules) < 3 {
		t.Fatal("missing loopback probe")
	}
	for i, tag := range []string{"proxy", "proxy", "block"} {
		r := cfg.Routing.Rules[i]
		if len(r.InboundTag) != 1 || r.InboundTag[0] != "probe" || r.OutboundTag != tag {
			t.Fatalf("rule %d bypasses probe policy", i)
		}
	}
}

func TestGuardPolicyNoDirectRules(t *testing.T) {
	l, err := ParseLink(goodLink)
	if err != nil {
		t.Fatal(err)
	}
	opts := Options{KillSwitch: true, DirectDomains: []string{"example.org"}, DirectIPs: []string{"192.0.2.1"}, DirectProcesses: []string{"app"}}
	if _, err = Config(l, opts); err == nil {
		t.Fatal("proxy guard accepted")
	}
	opts.TUN = true
	data, err := Config(l, opts)
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Routing struct {
			Rules []struct{ OutboundTag string }
		}
	}
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	rules := cfg.Routing.Rules
	if len(rules) != 2 || rules[0].OutboundTag != "proxy" || rules[1].OutboundTag != "dns" {
		t.Fatal("unexpected direct rules", rules)
	}
	for _, host := range []string{"example.org", "::1", "127.0.0.1", "0.0.0.0", "192.0.2.1; drop"} {
		l.Host = host
		if _, err := Config(l, opts); err == nil {
			t.Fatal(host)
		}
	}
}
