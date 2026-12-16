package client

import (
	"errors"
	"net/netip"
)

// A Guard outlives the core. Bind is repeated when Xray recreates its TUN.
type Guard interface {
	Bind() error
	Close() error
}

func GuardEndpoint(l Link) (netip.AddrPort, error) {
	ip, err := netip.ParseAddr(l.Host)
	if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || l.Port < 1 || l.Port > 65535 {
		return netip.AddrPort{}, errors.New("для Kill Switch нужен IPv4 сервера вместо доменного имени")
	}
	return netip.AddrPortFrom(ip, uint16(l.Port)), nil
}
