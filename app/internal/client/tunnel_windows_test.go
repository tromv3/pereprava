package client

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// A second Wintun adapter captures only the documentation prefixes. Never
// change the runner's default gateway or capture its management traffic.
func testWire(t *testing.T, dir string) func() int {
	t.Helper()
	dll := windows.NewLazyDLL(filepath.Join(dir, "wintun.dll"))
	name, _ := windows.UTF16PtrFromString("PPTestWire")
	adapter, _, err := dll.NewProc("WintunCreateAdapter").Call(uintptr(unsafe.Pointer(name)), uintptr(unsafe.Pointer(name)), 0)
	if adapter == 0 {
		t.Fatal(err)
	}
	t.Cleanup(func() { dll.NewProc("WintunCloseAdapter").Call(adapter) })
	session, _, err := dll.NewProc("WintunStartSession").Call(adapter, 0x400000)
	if session == 0 {
		t.Fatal(err)
	}
	t.Cleanup(func() { dll.NewProc("WintunEndSession").Call(session) })
	for _, cmd := range []string{
		"New-NetIPAddress -InterfaceAlias PPTestWire -IPAddress 198.51.100.2 -PrefixLength 24 -PolicyStore ActiveStore",
		"New-NetIPAddress -InterfaceAlias PPTestWire -IPAddress 2001:db8:99::2 -PrefixLength 64 -PolicyStore ActiveStore",
	} {
		if b, err := exec.Command("powershell.exe", "-NoProfile", "-Command", "$ErrorActionPreference='Stop'; "+cmd).CombinedOutput(); err != nil {
			t.Fatalf("%v %s", err, b)
		}
	}
	time.Sleep(2 * time.Second)
	receive := dll.NewProc("WintunReceivePacket")
	release := dll.NewProc("WintunReleaseReceivePacket")
	return func() int {
		n := 0
		for {
			var size uint32
			ptr, _, e := receive.Call(session, uintptr(unsafe.Pointer(&size)))
			if ptr == 0 {
				if e != windows.ERROR_NO_MORE_ITEMS {
					t.Fatal(e)
				}
				return n
			}
			// Copy through the Windows API so no pointer into the driver ring survives release.
			b := make([]byte, size)
			e = windows.ReadProcessMemory(windows.CurrentProcess(), ptr, &b[0], uintptr(size), nil)
			release.Call(session, ptr)
			if e != nil {
				t.Fatal(e)
			}
			// A blocked DNS-over-TCP connection must not even put a SYN on the wire.
			tcp4 := len(b) >= 40 && b[0]>>4 == 4 && b[9] == 6 && b[19] == 90
			tcp6 := len(b) >= 60 && b[0]>>4 == 6 && b[6] == 6 && b[39] == 0x90
			if tcp4 || tcp6 || bytes.Contains(b, []byte("ppguard")) {
				n++
			}
		}
	}
}

func TestWindowsRealTunnel(t *testing.T) {
	dir := os.Getenv("PP_TUN_DIR")
	if dir == "" || os.Getenv("GITHUB_ACTIONS") != "true" {
		t.Skip("requires disposable Windows runner")
	}
	drain := testWire(t, dir)
	probe := func(want bool) {
		t.Helper()
		for _, addr := range []string{"198.51.100.90:18437", "[2001:db8:99::90]:18437", "198.51.100.90:53", "[2001:db8:99::90]:53"} {
			drain()
			c, err := net.DialTimeout("udp", addr, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			_, err = c.Write([]byte("\x00\x01\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07ppguard\x07example\x00\x00\x01\x00\x01"))
			c.Close()
			time.Sleep(150 * time.Millisecond)
			n := drain()
			t.Logf("wire %s packets=%d", addr, n)
			if (n > 0) != want {
				t.Fatalf("%s: expected delivery=%t, write=%v", addr, want, err)
			}
			drain()
			conn, _ := net.DialTimeout("tcp", addr, 250*time.Millisecond)
			if conn != nil {
				conn.Close()
			}
			n = drain()
			t.Logf("wire TCP %s packets=%d", addr, n)
			if (n > 0) != want {
				t.Fatalf("TCP %s: expected delivery=%t", addr, want)
			}
		}
	}
	probe(true)
	existing, err := net.Dial("udp6", "[2001:db8:99::90]:18437")
	if err != nil {
		t.Fatal(err)
	}
	defer existing.Close()
	existing.Write([]byte("ppguard-before"))
	time.Sleep(100 * time.Millisecond)
	if drain() == 0 {
		t.Fatal("old socket control failed")
	}
	exe := filepath.Join(dir, ExeName)
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	enc := base64.RawURLEncoding.EncodeToString
	link, _ := ParseLink(goodLink)
	link.PBK = enc(key.PublicKey().Bytes())
	link.Port = 19443
	target := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }))
	target.EnableHTTP2 = true
	target.StartTLS()
	defer target.Close()
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "pp-ok") }))
	defer origin.Close()
	server := fmt.Sprintf(`{"inbounds":[{"listen":"127.0.0.1","port":19443,"protocol":"vless","settings":{"clients":[{"id":%q,"flow":%q}],"decryption":"none"},"streamSettings":{"network":"tcp","security":"reality","realitySettings":{"target":%q,"serverNames":[%q],"privateKey":%q,"shortIds":[%q]}}}],"outbounds":[{"protocol":"freedom","settings":{"redirect":%q,"finalRules":[{"action":"allow","ip":["127.0.0.1/32"],"port":%d,"network":"tcp"}]}}]}`, link.UUID, link.Flow, target.Listener.Addr().String(), link.SNI, enc(key.Bytes()), link.SID, origin.Listener.Addr().String(), origin.Listener.Addr().(*net.TCPAddr).Port)
	srvPath := filepath.Join(t.TempDir(), "server.json")
	if err = os.WriteFile(srvPath, []byte(server), 0600); err != nil {
		t.Fatal(err)
	}
	var srv Runner
	defer srv.Stop()
	if err = srv.Start(exe, srvPath, dir, 19443); err != nil {
		t.Fatal(err)
	}
	data, err := Config(link, Options{SocksPort: 10880, HTTPPort: 10881, TUN: true, KillSwitch: true})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err = json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	tun := cfg["inbounds"].([]any)[2].(map[string]any)["settings"].(map[string]any)
	tun["autoSystemRoutingTable"] = []string{"198.51.100.77/32"}
	tun["dns"] = []string{}
	delete(tun, "autoSystemWfpBlockLeak")
	// The server lives inside this VM. Do not bind its loopback connection to Ethernet.
	delete(tun, "autoOutboundsInterface")
	cfg["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)["vnext"].([]any)[0].(map[string]any)["address"] = "127.0.0.1"
	data, _ = json.Marshal(cfg)
	path := filepath.Join(t.TempDir(), "client.json")
	if err = os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	rules := guardRules(netip.MustParseAddrPort("203.0.113.9:19443"))
	for _, r := range rules {
		if r.Action != wf.ActionBlock {
			continue
		}
		prefix := netip.MustParsePrefix("198.51.100.0/24")
		if r.Layer == wf.LayerOutboundTransportV6 {
			prefix = netip.MustParsePrefix("2001:db8:99::/64")
		}
		r.Conditions = []*wf.Match{eq(wf.FieldIPRemoteAddress, prefix)}
	}
	guard, err := openWindowsGuard(rules)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if guard != nil {
			guard.Close()
		}
	}()
	var core Runner
	defer core.Stop()
	for i := 0; i < 2; i++ {
		if err = core.Start(exe, path, dir, 10880); err != nil {
			t.Fatal(err)
		}
		if err = guard.Bind(); err != nil {
			t.Fatal(err, core.Log())
		}
		probe(false)
		hc := http.Client{Transport: &http.Transport{DisableKeepAlives: true}, Timeout: 4 * time.Second}
		var body []byte
		for j := 0; j < 4; j++ {
			time.Sleep(500 * time.Millisecond)
			res, e := hc.Get("http://198.51.100.77/")
			if e != nil {
				err = e
				continue
			}
			body, _ = io.ReadAll(res.Body)
			res.Body.Close()
			if string(body) == "pp-ok" {
				break
			}
		}
		if string(body) != "pp-ok" {
			t.Fatal("tunnel", err, core.Log(), srv.Log())
		}
		t.Log("HTTP via Wintun + VLESS REALITY OK")
		if i == 0 {
			// Change only the test uplink, leaving the CI runner's NIC intact.
			out, e := exec.Command("powershell.exe", "-NoProfile", "-Command", `$ErrorActionPreference='Stop';Remove-NetIPAddress -InterfaceAlias PPTestWire -IPAddress 198.51.100.2 -Confirm:$false; New-NetIPAddress -InterfaceAlias PPTestWire -IPAddress 198.51.100.3 -PrefixLength 24 -PolicyStore ActiveStore`).CombinedOutput()
			if e != nil {
				t.Fatalf("test uplink: %v %s", e, out)
			}
			time.Sleep(2 * time.Second)
			probe(false)
		}
		core.mu.Lock()
		proc, done := core.cmd.Process, core.done
		core.mu.Unlock()
		drain()
		existing.Write([]byte("ppguard-active"))
		if err = proc.Kill(); err != nil {
			t.Fatal(err)
		}
		for j := 0; j < 40; j++ {
			existing.Write([]byte("ppguard-crash"))
			time.Sleep(10 * time.Millisecond)
		}
		<-done
		if drain() != 0 {
			t.Fatal("existing socket bypassed the filter during crash")
		}
		probe(false)
	}
	if err = guard.Close(); err != nil {
		t.Fatal(err)
	}
	guard = nil
	probe(true)
}
