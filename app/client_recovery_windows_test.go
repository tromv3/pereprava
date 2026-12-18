package main

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"

	"vless-bridge/internal/client"
	"vless-bridge/internal/store"
)

// Opt in with an existing Xray binary. Only terminate the temporary copy.
func TestLocalXrayRecovery(t *testing.T) {
	binary := os.Getenv("PP_TEST_XRAY")
	if binary == "" {
		t.Skip("set PP_TEST_XRAY to run the Windows integration test")
	}
	dir := t.TempDir()
	s, err := store.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	// Reserve distinct test ports even when the desktop VPN is already running.
	var listeners []net.Listener
	for _, port := range []*int{&a.client.socksPort, &a.client.httpPort} {
		l, e := net.Listen("tcp4", "127.0.0.1:0")
		if e != nil {
			t.Fatal(e)
		}
		t.Cleanup(func() { l.Close() })
		listeners = append(listeners, l)
		*port = l.Addr().(*net.TCPAddr).Port
	}
	for _, l := range listeners {
		l.Close()
	}
	clientSocksPort, clientHTTPPort := a.client.socksPort, a.client.httpPort
	a.store = s
	if err := os.MkdirAll(a.clientDir(), 0700); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(binary)
	if err != nil {
		t.Fatal(err)
	}
	exe := filepath.Join(a.clientDir(), client.ExeName)
	geo, err := os.ReadFile(filepath.Join(filepath.Dir(binary), "geoip.dat"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(a.clientDir(), "geoip.dat"), geo, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe, data, 0700); err != nil {
		t.Fatal(err)
	}
	req := ClientRequest{Link: "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=example.org&pbk=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAE", DirectSites: "example.net"}
	live := os.Getenv("PP_TEST_SAVED_PROXY") == "1" && os.Getenv("CI") == ""
	if live {
		source := NewApp()
		source.store, err = store.Open("")
		if err != nil {
			t.Fatal("cannot open profile store")
		}
		saved, e := source.loadClientSaved()
		if e != nil || saved.Link == "" {
			t.Fatal("saved profile unavailable")
		}
		// Copy only the VLESS link. Never alter the user's system proxy, TUN or subscription.
		req.Link = saved.Link
	}
	check := func(phase string) {
		t.Helper()
		if !live {
			return
		}
		if !tunnelOnline(clientHTTPPort, "https://www.gstatic.com/generate_204", "https://1.1.1.1/cdn-cgi/trace") {
			t.Fatalf("%s: HTTPS unavailable", phase)
		}
		t.Log(phase, "HTTPS OK")
	}
	cs := &a.client
	start := func() {
		cs.opMu.Lock()
		defer cs.opMu.Unlock()
		if err := a.clientConnectLocked(req, true); err != nil {
			if live {
				t.Fatal("saved proxy could not start")
			}
			t.Fatal(err)
		}
	}
	defer a.ClientDisconnect()
	start()
	check("start")
	var watch linkWatch
	now := time.Now()
	watch.observe(now, "wifi", true)
	if !watch.observe(now.Add(15*time.Second), "ethernet", true) {
		t.Fatal("network change missed")
	}
	cs.opMu.Lock()
	initial := cs.generation
	cs.opMu.Unlock()
	// Exercise the same repair path as a network change, without
	// interrupting the host's network or changing its proxy settings.
	a.refreshRunning(req, initial, true)
	cs.opMu.Lock()
	repaired := cs.generation
	cs.opMu.Unlock()
	if repaired == initial || !localReady(clientSocksPort) || !localReady(clientHTTPPort) {
		t.Fatal("repair did not restart both listeners")
	}
	a.refreshRunning(req, initial, true)
	cs.opMu.Lock()
	unchanged := cs.generation == repaired
	cs.opMu.Unlock()
	if !unchanged {
		t.Fatal("stale repair restarted client")
	}
	check("network event")
	if !watch.observe(now.Add(2*time.Minute), "ethernet", true) {
		t.Fatal("wake missed")
	}
	// Drive the real monitor callback without suspending the test machine.
	stop := make(chan struct{})
	done := make(chan struct{})
	go func() { defer close(done); a.watchClient(stop) }()
	powerEvent(0, resumeAutomatic, 0)
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		cs.opMu.Lock()
		changed := cs.generation != repaired
		cs.opMu.Unlock()
		if changed {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	close(stop)
	<-done
	cs.opMu.Lock()
	previous := repaired
	repaired = cs.generation
	cs.opMu.Unlock()
	if repaired == previous {
		t.Fatal("Windows wake notification was not handled")
	}
	check("resume event")
	// Force configuration failure after stopping the runner. The last
	// working profile must remain available until a retry or manual stop.
	bad := req
	bad.Country = "invalid-country"
	a.refreshRunning(bad, repaired, true)
	cs.opMu.Lock()
	retryID, pending := cs.generation, cs.health == "retry"
	cs.opMu.Unlock()
	if !pending || cs.runner.Running() {
		t.Fatal("missing delayed reconnect")
	}
	a.retryStopped(retryID)
	if !cs.runner.Running() || !localReady(clientHTTPPort) || !localReady(clientSocksPort) {
		t.Fatal("delayed reconnect did not restore the last working profile")
	}
	for i := 0; i < 2; i++ {
		cmd := exec.Command("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", `$p=@(Get-Process -Name xray | Where-Object { $_.Path -eq $env:PP_TEST_COPY }); if ($p.Count -ne 1) {exit 1}; $p[0].Kill()`)
		cmd.Env = append(os.Environ(), "PP_TEST_COPY="+exe)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, out)
		}
		deadline := time.Now().Add(12 * time.Second)
		for {
			cs.opMu.Lock()
			ready := !cs.lastCrash.IsZero() && cs.runner.Running() && cs.running.DirectSites == req.DirectSites && localReady(clientSocksPort) && localReady(clientHTTPPort)
			stopped := !cs.runner.Running() && cs.running.Link == "" && cs.err != ""
			cs.opMu.Unlock()
			if (i == 0 && ready) || (i == 1 && stopped) {
				if i == 0 {
					check("crash recovery")
				}
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("crash %d: unexpected recovery state", i+1)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	start()
	a.ClientDisconnect()
	a.retryStopped(retryID)
	time.Sleep(500 * time.Millisecond)
	if cs.runner.Running() {
		t.Fatal("manual stop triggered recovery")
	}
}
