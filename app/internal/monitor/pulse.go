// Package monitor schedules VPS checks independently of browser timer throttling.
package monitor

import (
	"net"
	"sort"
	"strings"
	"time"
)

// Interfaces returns local addresses only. Do not send these to the UI or
// generate external traffic to decide if checking SSH is appropriate.
func Interfaces() string {
	items, err := net.Interfaces()
	if err != nil {
		return "unknown"
	}
	var addresses []string
	for _, iface := range items {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		if strings.EqualFold(iface.Name, "Pereprava") || iface.Name == "pereprava0" {
			continue
		}
		list, err := iface.Addrs()
		if err != nil {
			return "unknown"
		}
		for _, a := range list {
			ip, _, err := net.ParseCIDR(a.String())
			if err == nil && ip.IsGlobalUnicast() {
				addresses = append(addresses, iface.Name+"="+ip.String())
			}
		}
	}
	sort.Strings(addresses)
	return strings.Join(addresses, ",")
}

type Pulse struct {
	last    time.Time
	due     int64
	network string
	waiting bool
}

// Step runs on the native 15 s heartbeat, including when VPN is off.
// Use wall time since monotonic clocks can pause while the computer sleeps.
func (p *Pulse) Step(now time.Time, network string, resumed bool) string {
	t := now.Unix()
	first := p.last.IsZero()
	// Linux CLOCK_MONOTONIC pauses during suspend. Compare the elapsed wall
	// time too, so a short suspend does not have to exceed the 60 s fallback.
	wall := t - p.last.Unix()
	slept := !first && wall-int64(now.Sub(p.last)/time.Second) > 2
	reset := resumed || (!first && (wall > 60 || wall < 0 || slept || network != p.network))
	p.last, p.network = now, network
	if first || reset {
		p.due = t + 300
		p.waiting = reset
		if network == "" {
			return "offline"
		}
		if reset {
			return "reset"
		}
		return ""
	}
	if network == "" {
		return ""
	}
	if p.waiting || t >= p.due {
		p.waiting = false
		p.due = t + 300
		return "check"
	}
	return ""
}
