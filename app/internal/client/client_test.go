package client

import (
	"encoding/json"
	"strings"
	"testing"
)

const goodLink = "vless://aaaaaaaa-0000-0000-0000-000000000000@203.0.113.9:443?type=tcp&security=reality&sni=site.example&pbk=PUBKEY1234567890abcdefXYZ&sid=ab12&fp=chrome&flow=xtls-rprx-vision#live-one"

func TestParseLink(t *testing.T) {
	l, err := ParseLink(goodLink)
	if err != nil || l.Host != "203.0.113.9" || l.Port != 443 || l.SNI != "site.example" || l.SID != "ab12" || l.Name != "live-one" {
		t.Fatalf("%+v %v", l, err)
	}
	bad := map[string]string{
		"не vless":    "vmess://abc",
		"без reality": strings.Replace(goodLink, "security=reality", "security=tls", 1),
		"ws":          strings.Replace(goodLink, "type=tcp", "type=ws", 1),
		"без порта":   strings.Replace(goodLink, ":443", "", 1),
		"без pbk":     strings.Replace(goodLink, "pbk=PUBKEY1234567890abcdefXYZ", "pbk=", 1),
		"плохой uuid": strings.Replace(goodLink, "aaaaaaaa-0000", "zz", 1),
		"плохой sid":  strings.Replace(goodLink, "sid=ab12", "sid=xyz", 1),
		"чужой flow":  strings.Replace(goodLink, "xtls-rprx-vision", "other", 1),
	}
	for name, link := range bad {
		if _, err := ParseLink(link); err == nil {
			t.Errorf("%s: ожидалась ошибка", name)
		}
	}
}

func TestConfig(t *testing.T) {
	l, _ := ParseLink(goodLink)
	data, err := Config(l, Options{SocksPort: 10880, HTTPPort: 10881, DirectDomains: []string{"domain:ru"}, DirectIPs: []string{"geoip:ru"}})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	json.Unmarshal(data, &cfg)
	settings := cfg["outbounds"].([]any)[0].(map[string]any)["settings"].(map[string]any)
	if settings["vnext"] != nil || settings["address"] != l.Host || settings["port"] != float64(l.Port) ||
		settings["id"] != l.UUID || settings["encryption"] != "none" || settings["flow"] != l.Flow {
		t.Fatal("expected flat VLESS settings for Xray 26.12.22")
	}
	s := string(data)
	for _, want := range []string{`"publicKey": "PUBKEY1234567890abcdefXYZ"`, `"serverName": "site.example"`, `"flow": "xtls-rprx-vision"`,
		`"port": 10880`, `"port": 10881`, `"listen": "127.0.0.1"`, `"domain:ru"`, `"geoip:ru"`} {
		if !strings.Contains(s, want) {
			t.Errorf("нет %s", want)
		}
	}
	if strings.Contains(s, `"tun"`) {
		t.Error("без TUN не должно быть адаптера")
	}
	if len(cfg["inbounds"].([]any)) != 2 {
		t.Error("ожидались socks и http")
	}
	data, _ = Config(l, Options{SocksPort: 1, HTTPPort: 2, TUN: true})
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	dns := cfg["dns"].(map[string]any)
	rules := cfg["routing"].(map[string]any)["rules"].([]any)
	first := rules[0].(map[string]any)
	if dns["tag"] != "dns-upstream" || first["outboundTag"] != "proxy" || first["inboundTag"].([]any)[0] != dns["tag"] {
		t.Fatal("DNS upstream traffic must be routed through proxy before direct rules")
	}
	s = string(data)
	for _, want := range []string{`"protocol": "tun"`, `"autoOutboundsInterface": "auto"`, `"autoSystemRoutingTable"`, `"protocol": "dns"`} {
		if !strings.Contains(s, want) {
			t.Errorf("TUN: нет %s", want)
		}
	}
	if _, err := Config(Link{}, Options{}); err == nil {
		t.Error("без ссылки — ошибка")
	}
}

func TestCustomDNS(t *testing.T) {
	l, _ := ParseLink(goodLink)
	data, err := Config(l, Options{TUN: true, DNSServers: "9.9.9.9, 149.112.112.112 9.9.9.9"})
	if err != nil {
		t.Fatal(err)
	}
	var cfg map[string]any
	if err := json.Unmarshal(data, &cfg); err != nil {
		t.Fatal(err)
	}
	dns := cfg["dns"].(map[string]any)["servers"].([]any)
	if len(dns) != 2 || dns[0] != "9.9.9.9" || dns[1] != "149.112.112.112" {
		t.Fatalf("unexpected DNS: %v", dns)
	}
	tun := cfg["inbounds"].([]any)[2].(map[string]any)["settings"].(map[string]any)["dns"].([]any)
	if len(tun) != 2 || tun[0] != dns[0] || tun[1] != dns[1] {
		t.Fatalf("TUN and resolver DNS differ: %v %v", tun, dns)
	}
	for _, input := range []string{"localhost", "https://dns.example", "::1", "0.0.0.0", "127.0.0.1", ",,", "1.1.1.1,broken", "1.1.1.1,2.2.2.2,3.3.3.3,4.4.4.4,5.5.5.5"} {
		if _, err := Config(l, Options{TUN: true, DNSServers: input}); err == nil {
			t.Errorf("accepted %q", input)
		}
	}
}

// geoFile собирает protobuf-список с записями names.
func geoFile(names ...string) []byte {
	var out []byte
	for _, n := range names {
		entry := append([]byte{0x0a, byte(len(n))}, n...)
		entry = append(entry, 0x12, 0x02, 0x08, 0x01) // лишнее поле записи
		out = append(out, 0x0a, byte(len(entry)))
		out = append(out, entry...)
	}
	return out
}

func TestCountryRules(t *testing.T) {
	geoip := geoFile("RU", "PRIVATE", "KZ")
	geosite := geoFile("CATEGORY-RU", "GOOGLE")
	d, ips, err := CountryRules("ru", geoip, geosite)
	if err != nil || strings.Join(d, ",") != "domain:ru,geosite:category-ru" || strings.Join(ips, ",") != "geoip:ru" {
		t.Fatalf("ru: %v %v %v", d, ips, err)
	}
	d, _, err = CountryRules("kz", geoip, geosite)
	if err != nil || strings.Join(d, ",") != "domain:kz" {
		t.Fatalf("kz без категории: %v %v", d, err)
	}
	if _, _, err := CountryRules("de", geoip, geosite); err == nil {
		t.Fatal("страны нет в списках — ошибка")
	}
	if _, _, err := CountryRules("RUS", geoip, geosite); err == nil {
		t.Fatal("неверный код — ошибка")
	}
	if _, err := GeoCodes([]byte{0x0a, 0x50}); err == nil {
		t.Fatal("обрезанный файл — ошибка")
	}
}
