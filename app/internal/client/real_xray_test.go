package client

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Verify split routing against local fixture servers, without modifying host routes.
func TestRealXraySplitRouting(t *testing.T) {
	exe := os.Getenv("PEREPRAVA_TEST_XRAY")
	if exe == "" {
		t.Skip("PEREPRAVA_TEST_XRAY not set")
	}
	for _, processRule := range []bool{false, true} {
		name := "domain"
		if processRule {
			name = "process"
		}
		t.Run(name, func(t *testing.T) {
			fixture := func(body string) *httptest.Server {
				return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, body) }))
			}
			direct, proxy := fixture("direct"), fixture("proxy")
			defer direct.Close()
			defer proxy.Close()
			listener, err := net.Listen("tcp4", "127.0.0.1:0")
			if err != nil {
				t.Fatal(err)
			}
			port := listener.Addr().(*net.TCPAddr).Port
			listener.Close()
			l, _ := ParseLink(goodLink)
			opts := Options{TUN: true, DirectDomains: []string{"domain:example.org"}}
			if processRule {
				self, e := os.Executable()
				if e != nil {
					t.Fatal(e)
				}
				opts.DirectProcesses = []string{filepath.Base(self)}
				opts.DirectDomains = nil
			}
			data, e := Config(l, opts)
			if e != nil {
				t.Fatal(e)
			}
			var cfg map[string]any
			if e = json.Unmarshal(data, &cfg); e != nil {
				t.Fatal(e)
			}
			// Exercise the production matchers via a non-privileged substitute inbound.
			cfg["inbounds"] = []any{map[string]any{"tag": "tun", "listen": "127.0.0.1", "port": port, "protocol": "http"}}
			delete(cfg, "dns")
			rules := cfg["routing"].(map[string]any)["rules"].([]any)
			cfg["routing"] = map[string]any{"domainStrategy": "AsIs", "rules": []any{rules[len(rules)-1]}}
			cfg["outbounds"] = []any{map[string]any{"tag": "proxy", "protocol": "freedom", "settings": map[string]any{"redirect": strings.TrimPrefix(proxy.URL, "http://")}}, map[string]any{"tag": "direct", "protocol": "freedom", "settings": map[string]any{"redirect": strings.TrimPrefix(direct.URL, "http://")}}}
			data, _ = json.Marshal(cfg)
			path := filepath.Join(t.TempDir(), "config.json")
			if e = os.WriteFile(path, data, 0600); e != nil {
				t.Fatal(e)
			}
			var runner Runner
			defer runner.Stop()
			if e = runner.Start(exe, path, filepath.Dir(exe), port); e != nil {
				t.Fatal(e)
			}
			u, _ := url.Parse("http://127.0.0.1:" + fmt.Sprint(port))
			hc := &http.Client{Transport: &http.Transport{Proxy: http.ProxyURL(u)}, Timeout: 5 * time.Second}
			check := func(host, want string) {
				res, e := hc.Get("http://" + host + "/")
				if e != nil {
					t.Fatal(e)
				}
				defer res.Body.Close()
				b, e := io.ReadAll(res.Body)
				if e != nil || string(b) != want {
					if processRule && string(b) == "proxy" && strings.Contains(strings.Join(runner.Log(), "\n"), "syscall error: 5") {
						t.Skip("Windows process lookup denied by environment; unmatched process stayed on proxy")
					}
					t.Fatalf("%s: got %q, want %s (%v), log: %v", host, b, want, e, runner.Log())
				}
			}
			if processRule {
				check("other.example", "direct")
			} else {
				check("example.org", "direct")
				check("www.example.org", "direct")
				check("notexample.org", "proxy")
			}
		})
	}
}

// Test the actual DNS routing engine with a simulated TUN inbound and a local
// resolver. The proxy outbound is replaced by a loopback source binding, so no
// VPN server, physical adapter or external DNS is involved.
func TestRealXrayDNSRouting(t *testing.T) {
	exe := os.Getenv("PEREPRAVA_TEST_XRAY")
	if exe == "" {
		t.Skip("PEREPRAVA_TEST_XRAY not set")
	}
	resolver, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer resolver.Close()
	reserve, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := reserve.LocalAddr().(*net.UDPAddr).Port
	reserve.Close()
	l, _ := ParseLink(goodLink)
	data, err := Config(l, Options{TUN: true, SocksPort: 10880, HTTPPort: 10881})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg["inbounds"] = []any{map[string]any{"tag": "tun", "listen": "127.0.0.1", "port": port, "protocol": "dokodemo-door", "settings": map[string]any{"address": "127.0.0.1", "port": 53, "network": "udp"}}}
	outs := cfg["outbounds"].([]any)
	outs[0] = map[string]any{"tag": "proxy", "protocol": "freedom", "sendThrough": "127.0.0.2"}
	cfg["dns"].(map[string]any)["servers"] = []any{map[string]any{"address": "127.0.0.1", "port": resolver.LocalAddr().(*net.UDPAddr).Port}}
	data, err = json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "dns.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, "run", "-c", path)
	cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(exe))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { cancel(); _ = cmd.Wait() }()
	query := []byte{0x12, 0x34, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 4, 't', 'e', 's', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0, 0, 1, 0, 1}
	conn, err := net.DialUDP("udp4", nil, &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var buf [4096]byte
	var n int
	var peer *net.UDPAddr
	for i := 0; i < 20; i++ {
		_, _ = conn.Write(query)
		_ = resolver.SetReadDeadline(time.Now().Add(250 * time.Millisecond))
		n, peer, err = resolver.ReadFromUDP(buf[:])
		if err == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	if err != nil {
		t.Fatalf("no DNS query reached local resolver: %v", err)
	}
	if peer.IP.String() != "127.0.0.2" {
		t.Fatalf("DNS used wrong source: %v", peer)
	}
	if n < 12 {
		t.Fatal("short DNS query")
	}
	// Return NXDOMAIN with the same question; the source assertion above is the main property.
	answer := append([]byte(nil), buf[:n]...)
	binary.BigEndian.PutUint16(answer[2:4], 0x8183)
	if _, err := resolver.WriteToUDP(answer, peer); err != nil {
		t.Fatal(err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	n, err = conn.Read(buf[:])
	if err != nil || n < 12 || binary.BigEndian.Uint16(buf[:2]) != 0x1234 || buf[3]&15 != 3 {
		t.Fatalf("DNS response did not return to original client: length=%d err=%v", n, err)
	}
}

// Optional offline integration test. Never starts a TUN interface or sends traffic.
func TestRealXrayConfig(t *testing.T) {
	binary := os.Getenv("PEREPRAVA_TEST_XRAY")
	if binary == "" {
		t.Skip("PEREPRAVA_TEST_XRAY not set")
	}
	binary, err := filepath.Abs(binary)
	if err != nil {
		t.Fatal(err)
	}
	link, err := ParseLink(goodLink)
	if err != nil {
		t.Fatal(err)
	}
	// A syntactically valid dummy public key; no handshake is performed.
	key := make([]byte, 32)
	key[0] = 9
	link.PBK = base64.RawURLEncoding.EncodeToString(key)
	for _, tc := range []struct {
		name string
		opts Options
	}{
		{"proxy", Options{SocksPort: 10880, HTTPPort: 10881}},
		{"tun-default", Options{SocksPort: 10880, HTTPPort: 10881, TUN: true}},
		{"tun-custom-dns", Options{SocksPort: 10880, HTTPPort: 10881, TUN: true, DNSServers: "9.9.9.9,149.112.112.112"}},
		{"tun-exclusions", Options{SocksPort: 10880, HTTPPort: 10881, TUN: true, DirectDomains: []string{"domain:example.org"}, DirectIPs: []string{"192.0.2.0/24"}, DirectProcesses: []string{"chrome.exe"}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			data, err := Config(link, tc.opts)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err := os.WriteFile(path, data, 0600); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			cmd := exec.CommandContext(ctx, binary, "run", "-test", "-c", path)
			cmd.Env = append(os.Environ(), "XRAY_LOCATION_ASSET="+filepath.Dir(binary))
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("Xray rejected config: %v\n%s", err, out)
			}
		})
	}
}

func TestRealRunnerExit(t *testing.T) {
	exe := os.Getenv("PEREPRAVA_TEST_XRAY")
	if exe == "" {
		t.Skip("PEREPRAVA_TEST_XRAY not set")
	}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := listener.Addr().(*net.TCPAddr).Port
	listener.Close()
	data, _ := json.Marshal(map[string]any{"inbounds": []any{map[string]any{"listen": "127.0.0.1", "port": port, "protocol": "http"}}, "outbounds": []any{map[string]any{"protocol": "freedom"}}})
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	if err := os.WriteFile(path, data, 0600); err != nil {
		t.Fatal(err)
	}
	var r Runner
	defer r.Stop()
	exits := make(chan error, 2)
	r.SetOnExit(func(err error) { exits <- err })
	if err := r.Start(exe, path, dir, port); err != nil {
		t.Fatal(err)
	}
	r.mu.Lock()
	process := r.cmd.Process
	r.mu.Unlock()
	if err := process.Kill(); err != nil {
		t.Fatal(err)
	}
	select {
	case <-exits:
	case <-time.After(5 * time.Second):
		t.Fatal("unexpected exit callback missing")
	}
	if r.Running() {
		t.Fatal("runner still reports running")
	}
	if err := r.Start(exe, path, dir, port); err != nil {
		t.Fatal(err)
	}
	r.Stop()
	select {
	case <-exits:
		t.Fatal("manual stop reported as failure")
	case <-time.After(200 * time.Millisecond):
	}
}
