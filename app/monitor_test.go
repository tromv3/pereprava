package main

import (
	"context"
	"os"
	"strings"
	"testing"
	"vless-bridge/internal/remote"
	"vless-bridge/internal/store"
)

func TestMonitorReport(t *testing.T) {
	r := monitorReport(remote.Result{Code: 1, Stdout: `{"installed":true,"problems":["Xray"],"warnings":[]}`}, nil, 12)
	if r["installed"] != true || r["ms"] != int64(12) {
		t.Fatal(r)
	}
	r = monitorReport(remote.Result{Code: 1, Stdout: "private"}, nil, 0)
	if r["unreadable"] != true || r["ms"] != int64(0) {
		t.Fatal(r)
	}
}

func TestMonitorLive(t *testing.T) {
	hosts := os.Getenv("PP_TEST_MONITOR_HOSTS")
	if hosts == "" || os.Getenv("CI") != "" {
		t.Skip("opt in")
	}
	a := NewApp()
	a.ctx = context.Background()
	var err error
	a.store, err = store.Open("")
	if err != nil {
		t.Fatal(err)
	}
	rows, err := a.store.List()
	if err != nil {
		t.Fatal(err)
	}
	for _, host := range strings.Split(hosts, ",") {
		found := false
		for _, s := range rows {
			if s.Host != host || s.Fingerprint == "" {
				continue
			}
			v, err := a.Health(s.ID)
			if err != nil {
				t.Fatalf("SSH failed (%T)", err)
			}
			r := v.(map[string]any)
			if r["installed"] != true || r["metrics"] == nil {
				t.Fatalf("missing report installed=%v unreadable=%v", r["installed"], r["unreadable"])
			}
			for _, key := range []string{"cpu", "ram", "disk"} {
				if r["metrics"].(map[string]any)[key] == nil {
					t.Fatal(key)
				}
			}
			t.Logf("role=%v ms=%v metrics=%v xray=%v reserve=%t issues=%d warnings=%d", r["mode"], r["ms"], r["metrics"], r["xray"], r["reserve"] != nil, len(r["problems"].([]any)), len(r["warnings"].([]any)))
			if exits, ok := r["exits"].([]any); ok {
				for _, issue := range r["problems"].([]any) {
					for _, reason := range []string{"хостер ограничил", "сайт для SNI", "домен не резолвится", "не отвечает по TLS", "сертификат не проходит", "не отдаёт TLS"} {
						if strings.Contains(issue.(string), reason) {
							t.Log(reason)
						}
					}
				}
				for _, item := range exits {
					row := item.(map[string]any)
					t.Logf("exit ok=%v ms=%v", row["ok"], row["ms"])
				}
			}
			found = true
			break
		}
		if !found {
			t.Fatal("trusted server missing")
		}
	}
}
