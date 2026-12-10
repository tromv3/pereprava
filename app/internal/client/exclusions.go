package client

import (
	"fmt"
	"net/netip"
	"regexp"
	"strings"
)

var domainLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var processName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_. -]{0,127}$`)

// ParseExclusions accepts literal host suffixes, IP/CIDR and executable names,
// never raw Xray rule expressions. A domain matches itself and subdomains.
func ParseExclusions(sites, apps string) (domains, ips, processes []string, err error) {
	fields := func(s string) []string {
		return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' || r == '\t' || r == ' ' })
	}
	seen := map[string]bool{}
	add := func(dst *[]string, v string) {
		if !seen[v] {
			*dst = append(*dst, v)
			seen[v] = true
		}
	}
	if len(sites)+len(apps) > 32768 {
		return nil, nil, nil, fmt.Errorf("Слишком длинный список исключений")
	}
	for _, raw := range fields(sites) {
		if ip, e := netip.ParseAddr(raw); e == nil && ip.Zone() == "" {
			add(&ips, ip.String())
			continue
		}
		if p, e := netip.ParsePrefix(raw); e == nil {
			if p.Bits() == 0 {
				return nil, nil, nil, fmt.Errorf("Нельзя исключить всю сеть: %s", raw)
			}
			add(&ips, p.Masked().String())
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(raw, "."))
		if len(host) > 253 || !strings.Contains(host, ".") {
			return nil, nil, nil, fmt.Errorf("Исключение: укажите домен или IP/CIDR: %s", raw)
		}
		for _, label := range strings.Split(host, ".") {
			if !domainLabel.MatchString(label) {
				return nil, nil, nil, fmt.Errorf("Некорректный домен: %s", raw)
			}
		}
		add(&domains, "domain:"+host)
	}
	clear(seen)
	for _, raw := range strings.FieldsFunc(apps, func(r rune) bool { return r == ',' || r == ';' || r == '\n' || r == '\r' }) {
		name := strings.TrimSpace(raw)
		if name == "" {
			continue
		}
		if !processName.MatchString(name) {
			return nil, nil, nil, fmt.Errorf("Укажите имя исполняемого файла, например chrome.exe: %s", name)
		}
		add(&processes, name)
	}
	return
}
