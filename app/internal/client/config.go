package client

import (
	"encoding/json"
	"errors"
	"net/netip"
	"runtime"
	"strings"
)

// Options — как работает клиент.
type Options struct {
	ProbePort  int // Optional loopback-only inbound, isolated from split routing.
	KillSwitch bool
	SocksPort  int  // локальный SOCKS5 на 127.0.0.1
	HTTPPort   int  // локальный HTTP-прокси на 127.0.0.1, его ставит системный прокси
	TUN        bool // весь трафик компьютера через виртуальный адаптер (нужны права администратора)
	// Сайты и адреса, которые идут напрямую, мимо сервера (например, сайты своей страны).
	DirectDomains   []string
	DirectIPs       []string
	DirectProcesses []string
	DNSServers      string // IPv4 addresses separated by commas or whitespace; TUN only.
}

// ParseDNSServers validates resolver addresses without resolving hostnames locally.
func ParseDNSServers(input string) ([]string, error) {
	if strings.TrimSpace(input) == "" {
		return []string{"1.1.1.1", "8.8.8.8"}, nil
	}
	var result []string
	seen := map[string]bool{}
	for _, raw := range strings.FieldsFunc(input, func(r rune) bool { return r == ',' || r == ' ' || r == '\n' || r == '\t' || r == '\r' }) {
		ip, err := netip.ParseAddr(raw)
		if err != nil || !ip.Is4() || !ip.IsGlobalUnicast() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
			return nil, errors.New("DNS: укажите IPv4-адреса резолверов через запятую")
		}
		if !seen[ip.String()] {
			result = append(result, ip.String())
			seen[ip.String()] = true
		}
	}
	if len(result) == 0 || len(result) > 4 {
		return nil, errors.New("DNS: требуется от 1 до 4 адресов")
	}
	return result, nil
}

// TunName — имя адаптера Wintun.
const TunName = "Pereprava"

// Config собирает конфиг локального Xray.
func Config(l Link, o Options) ([]byte, error) {
	if o.KillSwitch {
		if !o.TUN {
			return nil, errors.New("Kill Switch работает только с TUN")
		}
		if _, err := GuardEndpoint(l); err != nil {
			return nil, err
		}
		o.DirectDomains, o.DirectIPs, o.DirectProcesses = nil, nil, nil
	}
	if len(o.DirectProcesses) > 0 && !o.TUN {
		return nil, errors.New("Исключения приложений доступны только в режиме TUN")
	}
	if l.UUID == "" {
		return nil, errors.New("нет ссылки на сервер")
	}
	user := map[string]any{"id": l.UUID, "encryption": "none"}
	if l.Flow != "" {
		user["flow"] = l.Flow
	}
	proxy := map[string]any{
		"tag":      "proxy",
		"protocol": "vless",
		"settings": map[string]any{"vnext": []any{map[string]any{
			"address": l.Host, "port": l.Port, "users": []any{user},
		}}},
		"streamSettings": map[string]any{
			"network":  "tcp",
			"security": "reality",
			"realitySettings": map[string]any{
				"serverName": l.SNI, "publicKey": l.PBK, "shortId": l.SID, "fingerprint": l.FP,
			},
		},
	}
	inbounds := []any{
		map[string]any{"tag": "socks", "listen": "127.0.0.1", "port": o.SocksPort, "protocol": "socks",
			"settings": map[string]any{"udp": true},
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true}},
		map[string]any{"tag": "http", "listen": "127.0.0.1", "port": o.HTTPPort, "protocol": "http",
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls"}, "routeOnly": true}},
	}
	var rules []any
	if o.ProbePort != 0 {
		inbounds = append(inbounds, map[string]any{"tag": "probe", "listen": "127.0.0.1", "port": o.ProbePort, "protocol": "http"})
		rules = append(rules,
			map[string]any{"inboundTag": []string{"probe"}, "port": "443", "domain": []string{"full:www.gstatic.com"}, "outboundTag": "proxy"},
			map[string]any{"inboundTag": []string{"probe"}, "port": "443", "ip": []string{"1.1.1.1/32"}, "outboundTag": "proxy"},
			map[string]any{"inboundTag": []string{"probe"}, "outboundTag": "block"})
	}
	var dnsServers []string
	if o.TUN {
		var err error
		dnsServers, err = ParseDNSServers(o.DNSServers)
		if err != nil {
			return nil, err
		}
		// Internal resolver traffic must take priority over split-routing rules.
		rules = append(rules, map[string]any{"inboundTag": []string{"dns-upstream"}, "outboundTag": "proxy"})
		tun := map[string]any{
			"name": TunName, "mtu": 1500,
			"gateway": []string{"172.19.0.1/30"},
			"dns":     dnsServers,
			// Весь IPv4 в адаптер; исходящие Xray привязаны к физическому адаптеру, поэтому петли нет.
			"autoSystemRoutingTable": []string{"0.0.0.0/0"},
			"autoOutboundsInterface": "auto",
		}
		if runtime.GOOS == "windows" {
			tun["autoSystemWfpBlockLeak"] = []string{"dns", "misconfigtun"}
		} else {
			tun["name"] = "pereprava0"
			tun["autoSystemDnsToGateway"] = true
		}
		inbounds = append(inbounds, map[string]any{
			"tag": "tun", "protocol": "tun",
			"settings": tun,
			"sniffing": map[string]any{"enabled": true, "destOverride": []string{"http", "tls", "quic"}, "routeOnly": true},
		})
		// DNS из адаптера отвечает Xray: запросы уходят через сервер.
		rules = append(rules, map[string]any{"inboundTag": []string{"tun"}, "port": "53", "outboundTag": "dns"})
	}
	if !o.KillSwitch {
		rules = append(rules,
			map[string]any{"protocol": []string{"bittorrent"}, "outboundTag": "direct"},
			map[string]any{"ip": []string{"geoip:private"}, "outboundTag": "direct"},
		)
	}
	if len(o.DirectDomains) > 0 {
		rules = append(rules, map[string]any{"domain": o.DirectDomains, "outboundTag": "direct"})
	}
	if len(o.DirectIPs) > 0 {
		rules = append(rules, map[string]any{"ip": o.DirectIPs, "outboundTag": "direct"})
	}
	if len(o.DirectProcesses) > 0 {
		rules = append(rules, map[string]any{"inboundTag": []string{"tun"}, "process": o.DirectProcesses, "outboundTag": "direct"})
	}
	outbounds := []any{proxy,
		map[string]any{"tag": "direct", "protocol": "freedom"},
		map[string]any{"tag": "block", "protocol": "blackhole"},
	}
	cfg := map[string]any{
		"log":       map[string]any{"loglevel": "warning", "access": "none"},
		"inbounds":  inbounds,
		"outbounds": outbounds,
		"routing":   map[string]any{"domainStrategy": "IPIfNonMatch", "rules": rules},
	}
	if o.TUN {
		cfg["outbounds"] = append(outbounds, map[string]any{"tag": "dns", "protocol": "dns"})
		cfg["dns"] = map[string]any{"tag": "dns-upstream", "servers": dnsServers, "queryStrategy": "UseIPv4"}
	}
	return json.MarshalIndent(cfg, "", "  ")
}
