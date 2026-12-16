package client

import (
	"fmt"
	"net"
	"net/netip"
	"time"
	"unsafe"

	"github.com/tailscale/wf"
	"golang.org/x/sys/windows"
)

type windowsGuard struct {
	*wf.Session
	sub wf.SublayerID
	tun wf.RuleID
}

func eq(field wf.FieldID, val any) *wf.Match {
	return &wf.Match{Field: field, Op: wf.MatchTypeEqual, Value: val}
}

func guardRules(ep netip.AddrPort) []*wf.Rule {
	var rules []*wf.Rule
	for _, layer := range []wf.LayerID{wf.LayerOutboundTransportV4, wf.LayerOutboundTransportV6} {
		rules = append(rules, &wf.Rule{Layer: layer, Action: wf.ActionBlock, Weight: 1},
			&wf.Rule{Layer: layer, Action: wf.ActionPermit, Weight: 10, Conditions: []*wf.Match{
				{Field: wf.FieldFlags, Op: wf.MatchTypeFlagsAllSet, Value: uint32(wf.ConditionFlagIsLoopback)}}})
	}
	return append(rules, &wf.Rule{Layer: wf.LayerOutboundTransportV4, Action: wf.ActionPermit, Weight: 20, Conditions: []*wf.Match{
		eq(wf.FieldIPProtocol, uint8(6)), eq(wf.FieldIPRemoteAddress, ep.Addr()), eq(wf.FieldIPRemotePort, ep.Port())}},
		&wf.Rule{Layer: wf.LayerOutboundTransportV4, Action: wf.ActionPermit, Weight: 30, Conditions: []*wf.Match{
			eq(wf.FieldIPProtocol, uint8(17)), eq(wf.FieldIPLocalPort, uint16(68)), eq(wf.FieldIPRemotePort, uint16(67))}})
}

func (g *windowsGuard) add(r *wf.Rule) error {
	id, err := windows.GenerateGUID()
	if err != nil {
		return err
	}
	r.ID = wf.RuleID(id)
	r.Sublayer = g.sub
	r.Name = "Pereprava Kill Switch"
	return g.AddRule(r)
}

func OpenGuard(ep netip.AddrPort) (Guard, error) {
	return openWindowsGuard(guardRules(ep))
}

func openWindowsGuard(rules []*wf.Rule) (Guard, error) {
	id, err := windows.GenerateGUID()
	if err != nil {
		return nil, err
	}
	s, err := wf.New(&wf.Options{Dynamic: true, Name: "Pereprava Kill Switch"})
	if err != nil {
		return nil, err
	}
	g := &windowsGuard{Session: s, sub: wf.SublayerID(id)}
	ok := false
	defer func() {
		if !ok {
			s.Close()
		}
	}()
	tx, err := s.BeginTransaction()
	if err != nil {
		return nil, err
	}
	defer tx.Abort()
	if err = s.AddSublayer(&wf.Sublayer{ID: g.sub, Name: "Pereprava Kill Switch", Weight: 0x7fff}); err != nil {
		return nil, err
	}
	for _, r := range rules {
		if err = g.add(r); err != nil {
			return nil, err
		}
	}
	if err = tx.Commit(); err != nil {
		return nil, err
	}
	ok = true
	return g, nil
}

func (g *windowsGuard) Bind() error {
	// Use the interface LUID instead of a reusable index or a private IP range.
	var luid uint64
	convert := windows.NewLazySystemDLL("iphlpapi.dll").NewProc("ConvertInterfaceIndexToLuid")
	for i := 0; i < 50; i++ {
		if iface, err := net.InterfaceByName(TunName); err == nil && iface.Flags&net.FlagUp != 0 {
			if rc, _, _ := convert.Call(uintptr(iface.Index), uintptr(unsafe.Pointer(&luid))); rc == 0 && luid != 0 {
				break
			}
		}
		luid = 0
		time.Sleep(100 * time.Millisecond)
	}
	if luid == 0 {
		return fmt.Errorf("не найден интерфейс %s", TunName)
	}
	tx, err := g.BeginTransaction()
	if err != nil {
		return err
	}
	defer tx.Abort()
	if !g.tun.IsZero() {
		if err = g.DeleteRule(g.tun); err != nil {
			return err
		}
	}
	r := &wf.Rule{Layer: wf.LayerOutboundTransportV4, Weight: 40, Action: wf.ActionPermit, Conditions: []*wf.Match{eq(wf.FieldIPLocalInterface, luid)}}
	if err = g.add(r); err != nil {
		return err
	}
	if err = tx.Commit(); err != nil {
		return err
	}
	g.tun = r.ID
	return nil
}
