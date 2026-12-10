package client

import (
	"encoding/json"
	"runtime"
	"testing"
)

func TestRunningProcesses(t *testing.T) {
	if runtime.GOOS != "windows" && runtime.GOOS != "linux" {
		t.Skip("unsupported OS")
	}
	names, err := RunningProcesses()
	if err != nil {
		t.Fatal(err)
	}
	if len(names) == 0 {
		t.Fatal("empty executable list")
	}
	for _, name := range names {
		if !processName.MatchString(name) {
			t.Fatalf("invalid executable name: %q", name)
		}
	}
}

func TestExclusions(t *testing.T) {
	d, i, p, err := ParseExclusions("Example.org, example.org\n192.168.1.2/24", "chrome.exe\nchrome.exe")
	if err != nil || len(d) != 1 || d[0] != "domain:example.org" || len(i) != 1 || i[0] != "192.168.1.0/24" || len(p) != 1 {
		t.Fatalf("bad parsing: %v %v %v %v", d, i, p, err)
	}
	for _, bad := range []string{"https://example.org", "regexp:.*", "0.0.0.0/0", "*.example.org", "a..org"} {
		if _, _, _, err := ParseExclusions(bad, ""); err == nil {
			t.Errorf("accepted %s", bad)
		}
	}
	if _, _, _, err := ParseExclusions("", "self/"); err == nil {
		t.Fatal("accepted special process matcher")
	}
	l, _ := ParseLink(goodLink)
	if _, err := Config(l, Options{DirectProcesses: p}); err == nil {
		t.Fatal("process exclusion accepted outside TUN")
	}
	data, err := Config(l, Options{TUN: true, DirectDomains: d, DirectIPs: i, DirectProcesses: p})
	if err != nil {
		t.Fatal(err)
	}
	var cfg struct {
		Routing struct {
			Rules []map[string]any `json:"rules"`
		} `json:"routing"`
	}
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	rules := cfg.Routing.Rules
	if rules[0]["outboundTag"] != "proxy" || rules[1]["outboundTag"] != "dns" || rules[len(rules)-1]["process"] == nil {
		t.Fatalf("unexpected rule order: %v", rules)
	}
}
