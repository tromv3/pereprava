package client

import (
	"encoding/json"
	"testing"
)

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
