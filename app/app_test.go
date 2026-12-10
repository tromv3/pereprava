package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"vless-bridge/internal/store"
)

func TestClientSavedDNS(t *testing.T) {
	t.Setenv("PEREPRAVA_KEY_FILE", filepath.Join(t.TempDir(), "secret.key"))
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	a.store = s
	req := ClientRequest{Link: "vless://test", TUN: true, DNSServers: "9.9.9.9, 149.112.112.112"}
	if err := a.saveClient(req); err != nil {
		t.Fatal(err)
	}
	got, err := a.loadClientSaved()
	if err != nil || got != req {
		t.Fatalf("saved settings mismatch: %v", err)
	}
}

func TestSeparateClientHost(t *testing.T) {
	for _, value := range []string{"192.0.2.10", "vpn.example", "xn--e1afmkfd.xn--p1ai"} {
		if !validClientHost(value) {
			t.Errorf("rejected %q", value)
		}
	}
	for _, value := range []string{"https://vpn.example", "vpn.example:443", "999.999.1.1", "0.0.0.0", "::1", "a..example", "-a.example"} {
		if validClientHost(value) {
			t.Errorf("accepted %q", value)
		}
	}
	s, err := store.Open(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	a := NewApp()
	a.store = s
	in := ServerInput{Host: "192.0.2.1", ClientHost: "vpn.example", User: "root", AuthType: "key", KeyPath: "test-key"}
	v, err := a.SaveServer(in)
	if err != nil || v.ClientHost != "vpn.example" || v.Host != in.Host {
		t.Fatalf("save: %+v %v", v, err)
	}
	got, err := s.Get(v.ID)
	if err != nil || clientHost(got) != "vpn.example" || got.Host != in.Host {
		t.Fatalf("stored host: %v", err)
	}
	in.ID, in.ClientHost = v.ID, ""
	if _, err := a.SaveServer(in); err != nil {
		t.Fatal(err)
	}
	got, err = s.Get(v.ID)
	if err != nil || clientHost(got) != in.Host {
		t.Fatal("legacy fallback broken")
	}
}

func TestInterfaceValidation(t *testing.T) {
	if err := validateInterfaceAddresses("192.0.2.10", "198.51.100.10"); err != nil {
		t.Fatal(err)
	}
	for _, input := range [][2]string{{"192.0.2.10", "192.0.2.10"}, {"::1", "192.0.2.1"}, {"1.2.3.4;id", "192.0.2.1"}} {
		if validateInterfaceAddresses(input[0], input[1]) == nil {
			t.Fatalf("accepted %v", input)
		}
	}
	if NewApp().InterfaceConfirm("unused", "invalid") == nil {
		t.Fatal("accepted invalid token")
	}
}

func TestSetupCommand(t *testing.T) {
	cmd, err := setupCommand("/tmp/d", "bridge", "site.ru", "", "", 2222, 443)
	if err != nil || !strings.Contains(cmd, "COUNTRY=ru DEBIAN_FRONTEND=noninteractive SSH_PORT=2222 PORT=443 bash '/tmp/d/bridge-setup.sh' 'site.ru'") {
		t.Fatalf("%q %v", cmd, err)
	}
	cmd, err = setupCommand("/tmp/d", "simple", "site.ru", "", "", 22, 443)
	if err != nil || !strings.Contains(cmd, "simple-setup.sh") {
		t.Fatalf("%q %v", cmd, err)
	}
	cmd, err = setupCommand("/tmp/d", "exit", "site.org", " 1.2.3.4 ", "", 22, 443)
	if err != nil || !strings.HasSuffix(cmd, "'/tmp/d/exit-setup.sh' '1.2.3.4' 'site.org'") {
		t.Fatalf("%q %v", cmd, err)
	}
	for _, ip := range []string{"", "abc", "::1", "1.2.3.4; rm -rf /"} {
		if _, err := setupCommand("/tmp/d", "exit", "s.org", ip, "", 22, 443); err == nil {
			t.Errorf("адрес моста %q должен дать ошибку", ip)
		}
	}
	if _, err := setupCommand("/tmp/d", "x", "s.org", "", "", 22, 443); err == nil {
		t.Error("неизвестный режим должен дать ошибку")
	}
	cmd, err = setupCommand("/tmp/d", "bridge", "site.kz", "", " KZ ", 22, 443)
	if err != nil || !strings.HasPrefix(cmd, "COUNTRY=kz ") {
		t.Fatalf("%q %v", cmd, err)
	}
	for _, cc := range []string{"rus", "k1", "ru;id"} {
		if _, err := setupCommand("/tmp/d", "bridge", "s.org", "", cc, 22, 443); err == nil {
			t.Errorf("код страны %q должен дать ошибку", cc)
		}
	}
}

func TestModeAllowed(t *testing.T) {
	st := map[string]any{"capabilities": map[string]any{"bridge": true, "simple": false, "exit": false}}
	if err := modeAllowed(st, "bridge"); err != nil {
		t.Fatal(err)
	}
	for _, m := range []string{"simple", "exit"} {
		if err := modeAllowed(st, m); err == nil {
			t.Errorf("%s должен быть запрещён", m)
		}
	}
	if err := modeAllowed(nil, "bridge"); err == nil {
		t.Error("без данных о сервере режим должен быть запрещён")
	}
}

func TestParsePoll(t *testing.T) {
	st := parsePoll("run\n\n" + pollMark + "\nпервая\nнедопис")
	if !st.running || st.done || len(st.lines) != 1 || st.lines[0] != "первая" {
		t.Fatalf("идёт: %+v", st)
	}
	st = parsePoll("stop\n3\n\n" + pollMark + "\nпервая\r\nпоследняя")
	if st.running || !st.done || st.code != 3 || len(st.lines) != 2 || st.lines[1] != "последняя" {
		t.Fatalf("закончилось: %+v", st)
	}
	st = parsePoll("stop\n\n" + pollMark + "\n")
	if st.done || st.running || len(st.lines) != 0 {
		t.Fatalf("прервалось: %+v", st)
	}
	st = parsePoll("run\n0\n\n" + pollMark + "\n")
	if !st.done || st.code != 0 {
		t.Fatalf("код записан, юнит ещё не ушёл: %+v", st)
	}
}

func TestVerifySNIStatus(t *testing.T) {
	data := map[string]any{"sni": "new.example", "xray": map[string]any{"active": true}, "server_names": []any{"old.example", "new.example"}}
	if !verifySNIStatus(data, "new.example", true) || verifySNIStatus(data, "new.example", false) || verifySNIStatus(data, "old.example", true) {
		t.Fatal("wrong SNI verification")
	}
	data["server_names"] = []any{"new.example"}
	if !verifySNIStatus(data, "new.example", false) {
		t.Fatal("single name verification failed")
	}
	data["xray"] = map[string]any{"active": false}
	if verifySNIStatus(data, "new.example", false) {
		t.Fatal("inactive Xray incorrectly verified")
	}
}

func TestVerifyExitSNI(t *testing.T) {
	data := map[string]any{"exits": []any{map[string]any{"name": "nl1", "sni": "new.example"}, map[string]any{"name": "nl2", "sni": "old.example"}}}
	if !verifyExitSNI(data, "nl1", "new.example") || verifyExitSNI(data, "nl2", "new.example") || verifyExitSNI(data, "nl3", "new.example") {
		t.Fatal("wrong exit SNI verification")
	}
}

func TestJobScript(t *testing.T) {
	s := jobScript("bash '/tmp/d/update-xray.sh' '/tmp/d/x'", "/tmp/d/job")
	want := "#!/bin/bash\nbash '/tmp/d/update-xray.sh' '/tmp/d/x' >'/tmp/d/job.log' 2>&1\n" +
		"echo $? >'/tmp/d/job.rc.tmp'\nmv '/tmp/d/job.rc.tmp' '/tmp/d/job.rc'\n"
	if s != want {
		t.Fatalf("%q", s)
	}
}

func TestSetupCommandPort(t *testing.T) {
	cmd, err := setupCommand("/tmp/d", "simple", "site.ru", "", "", 22, 8443)
	if err != nil || !strings.Contains(cmd, "SSH_PORT=22 PORT=8443 bash") {
		t.Fatalf("%q %v", cmd, err)
	}
	for _, p := range []int{0, 70000, 22, 10085} {
		if _, err := setupCommand("/tmp/d", "simple", "site.ru", "", "", 22, p); err == nil {
			t.Errorf("порт %d должен быть отклонён", p)
		}
	}
}

func TestPortBusy(t *testing.T) {
	var st any
	json.Unmarshal([]byte(`{"listening":[{"port":443,"proto":"tcp","process":"nginx"},{"port":8443,"proto":"udp","process":"x"}]}`), &st)
	if name, busy := portBusy(st, 443); !busy || name != "nginx" {
		t.Fatalf("443: %q %v", name, busy)
	}
	if _, busy := portBusy(st, 8443); busy {
		t.Fatal("UDP-порт не мешает Reality")
	}
	if _, busy := portBusy(map[string]any{}, 443); busy {
		t.Fatal("без данных — свободен")
	}
}
