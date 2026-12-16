package client

import (
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

// Only the two loopback sockets owned by this test can match. Production
// exempts loopback, so we apply just the transport deny rule to this pair.
func TestWindowsGuardPackets(t *testing.T) {
	if os.Getenv("GITHUB_ACTIONS") != "true" || !IsAdmin() {
		t.Skip("isolated Windows runner required")
	}
	for _, host := range []string{"127.0.0.1", "::1"} {
		t.Run(host, func(t *testing.T) {
			dst, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.ParseIP(host)})
			if err != nil {
				t.Fatal(err)
			}
			defer dst.Close()
			src, err := net.DialUDP("udp", nil, dst.LocalAddr().(*net.UDPAddr))
			if err != nil {
				t.Fatal(err)
			}
			defer src.Close()
			probe := func(want bool) {
				t.Helper()
				dst.SetReadDeadline(time.Now().Add(400 * time.Millisecond))
				_, sendErr := src.Write([]byte("probe"))
				var b [32]byte
				n, err := dst.Read(b[:])
				if want && (sendErr != nil || err != nil || n != 5) {
					t.Fatalf("control: send=%v read=%v", sendErr, err)
				}
				if !want && !os.IsTimeout(err) {
					t.Fatalf("blocked socket received %d bytes, err=%v", n, err)
				}
			}
			probe(true)
			func() {
				s, err := wf.New(&wf.Options{Dynamic: true})
				if err != nil {
					t.Fatal(err)
				}
				defer s.Close()
				id, err := windows.GenerateGUID()
				if err != nil {
					t.Fatal(err)
				}
				g := windowsGuard{Session: s, sub: wf.SublayerID(id)}
				if err = s.AddSublayer(&wf.Sublayer{ID: g.sub, Name: "Pereprava loopback test", Weight: 0x7fff}); err != nil {
					t.Fatal(err)
				}
				rules := guardRules(netip.MustParseAddrPort("192.0.2.1:443"))
				r := rules[0]
				if host == "::1" {
					r = rules[2]
				}
				r.Conditions = []*wf.Match{eq(wf.FieldIPProtocol, uint8(17)),
					eq(wf.FieldIPRemoteAddress, netip.MustParseAddr(host)),
					eq(wf.FieldIPLocalPort, uint16(src.LocalAddr().(*net.UDPAddr).Port)),
					eq(wf.FieldIPRemotePort, uint16(dst.LocalAddr().(*net.UDPAddr).Port))}
				if err = g.add(r); err != nil {
					t.Fatal(err)
				}
				probe(false)
			}()
			probe(true)
		})
	}
}

func TestWindowsGuardPolicy(t *testing.T) {
	ep := netip.MustParseAddrPort("192.0.2.1:443")
	rules := guardRules(ep)
	if len(rules) != 6 {
		t.Fatal("unexpected permit")
	}
	for _, i := range []int{0, 2} {
		if rules[i].Action != wf.ActionBlock || len(rules[i].Conditions) != 0 || rules[i+1].Conditions[0].Field != wf.FieldFlags || rules[i+1].Weight <= rules[i].Weight {
			t.Fatal("missing default deny or loopback")
		}
	}
	if rules[0].Layer != wf.LayerOutboundTransportV4 || rules[2].Layer != wf.LayerOutboundTransportV6 || rules[4].Conditions[1].Value != ep.Addr() || rules[4].Conditions[2].Value != ep.Port() {
		t.Fatal("bad scope")
	}
}

// Read the OS schema without installing any filters on the developer's host.
func TestWindowsGuardFields(t *testing.T) {
	s, err := wf.New(&wf.Options{Dynamic: true})
	if err != nil {
		t.Skip(err)
	}
	defer s.Close()
	layers, err := s.Layers()
	if err != nil {
		t.Fatal(err)
	}
	fields := map[wf.LayerID]map[wf.FieldID]bool{}
	for _, l := range layers {
		fields[l.ID] = map[wf.FieldID]bool{}
		for _, f := range l.Fields {
			fields[l.ID][f.ID] = true
		}
	}
	for _, r := range guardRules(netip.MustParseAddrPort("192.0.2.1:443")) {
		for _, c := range r.Conditions {
			if !fields[r.Layer][c.Field] {
				t.Errorf("%v missing %v", r.Layer, c.Field)
			}
		}
	}
	if !fields[wf.LayerOutboundTransportV4][wf.FieldIPLocalInterface] {
		t.Error("missing local interface")
	}
	// Validate native filter types with the engine, but never commit
	// machine-wide blocking rules on a test runner.
	if !IsAdmin() {
		t.Skip("WFP write transaction requires an administrator")
	}
	tx, err := s.BeginTransaction()
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Abort()
	id, err := windows.GenerateGUID()
	if err != nil {
		t.Fatal(err)
	}
	g := windowsGuard{Session: s, sub: wf.SublayerID(id)}
	if err = s.AddSublayer(&wf.Sublayer{ID: g.sub, Name: "Pereprava test", Weight: 0x7fff}); err != nil {
		t.Fatal(err)
	}
	for _, r := range guardRules(netip.MustParseAddrPort("192.0.2.1:443")) {
		if err = g.add(r); err != nil {
			t.Fatalf("%v: %v", r, err)
		}
	}
	if err = g.add(&wf.Rule{Layer: wf.LayerOutboundTransportV4, Weight: 40, Action: wf.ActionPermit, Conditions: []*wf.Match{eq(wf.FieldIPLocalInterface, uint64(123))}}); err != nil {
		t.Fatal(err)
	}
	if err = tx.Abort(); err != nil {
		t.Fatal(err)
	}
}
