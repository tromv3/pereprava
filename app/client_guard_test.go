package main

import (
	"net"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"
	"vless-bridge/internal/store"
)

func TestWatchLossNetworkAndResume(t *testing.T) {
	var w linkWatch
	base := time.Unix(100000, 0)
	for _, tc := range []struct {
		sec            int
		network        string
		online, repair bool
	}{
		{0, "wifi", true, false}, {15, "wifi", false, false}, {30, "wifi", true, false},
		{45, "wifi", false, false}, {60, "wifi", false, true},
		{75, "wifi", false, false}, {90, "wifi", false, false}, {120, "wifi", false, true},
		{135, "", false, false}, {150, "wifi", true, true}, {165, "ethernet", true, true},
		{240, "ethernet", true, true}, {255, "ethernet", true, false},
	} {
		if got := w.observe(base.Add(time.Duration(tc.sec)*time.Second), tc.network, tc.online); got != tc.repair {
			t.Fatalf("t=%d got %t", tc.sec, got)
		}
	}
}

func TestHealthThroughProxyOnly(t *testing.T) {
	direct := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { t.Error("probe bypassed proxy") }))
	defer direct.Close()
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !r.URL.IsAbs() {
			t.Error("not a proxy request")
		}
		if r.URL.Path == "/ok" {
			w.WriteHeader(204)
		} else {
			w.WriteHeader(503)
		}
	}))
	port := proxy.Listener.Addr().(*net.TCPAddr).Port
	if tunnelOnline(port, direct.URL) || !tunnelOnline(port, direct.URL, direct.URL+"/ok") {
		t.Fatal("failed fallback probe")
	}
	proxy.Close()
	if tunnelOnline(port, direct.URL+"/ok") {
		t.Fatal("direct fallback")
	}
}

type fakeGuard struct{ closed int }

func (g *fakeGuard) Bind() error  { return nil }
func (g *fakeGuard) Close() error { g.closed++; return nil }

func TestGuardRetainedUntilManualDisconnect(t *testing.T) {
	d := t.TempDir()
	t.Setenv("PEREPRAVA_KEY_FILE", filepath.Join(d, "secret.key"))
	s, err := store.Open(d)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	a.store = s
	g := &fakeGuard{}
	req := ClientRequest{TUN: true, KillSwitch: true, Link: "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=example.org&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE"}
	if err = a.saveClient(req); err != nil {
		t.Fatal(err)
	}
	a.client.guard = g
	a.client.running = req
	if err = a.ClientConnect(req); err == nil {
		t.Fatal("silent unlock")
	}
	if err = a.clientConnectLocked(req, true); err == nil {
		t.Fatal("changed endpoint accepted")
	}
	a.guardFailure(err)
	info := a.ClientState()
	if !info.KillSwitch || !info.Saved.KillSwitch || info.Running || g.closed != 0 {
		t.Fatal("failed restart released guard")
	}
	a.ClientDisconnect()
	a.ClientDisconnect()
	if g.closed != 1 || a.ClientState().KillSwitch {
		t.Fatal("manual release")
	}
}
