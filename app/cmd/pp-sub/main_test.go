package main

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"vless-bridge/internal/subscription"
)

func TestBridgeFetch(t *testing.T) {
	payload := make(chan []byte, 1)
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Fragment != "" || r.URL.RawQuery != "" {
			t.Error("unexpected URL data")
		}
		w.Write(<-payload)
	}))
	defer server.Close()
	old := http.DefaultTransport
	http.DefaultTransport = server.Client().Transport
	defer func() { http.DefaultTransport = old }()
	source, err := subscription.New(server.URL)
	if err != nil {
		t.Fatal(err)
	}
	p := subscription.Profile{Source: source, Revision: 1, Link: "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=first.example&pbk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#exit"}
	first, err := p.Seal()
	if err != nil {
		t.Fatal(err)
	}
	in, _ := json.Marshal(p)
	p.Link = strings.Replace(p.Link, "first", "second", 1)
	p.Revision++
	next, err := p.Seal()
	if err != nil {
		t.Fatal(err)
	}
	payload <- next
	var out bytes.Buffer
	var got subscription.Profile
	if fetchProfile(bytes.NewReader(in), &out) != nil || json.Unmarshal(out.Bytes(), &got) != nil || got != p {
		t.Fatal("bridge did not receive new SNI")
	}
	next[0] ^= 1
	for _, bad := range [][]byte{first, next} {
		payload <- bad
		var rejected bytes.Buffer
		if fetchProfile(bytes.NewReader(out.Bytes()), &rejected) == nil || rejected.Len() != 0 {
			t.Fatal("accepted replay or tampering")
		}
	}
}

func TestPublishRotateRevoke(t *testing.T) {
	root := t.TempDir()
	web := filepath.Join(root, "web")
	if err := os.Mkdir(web, 0700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(root, "private")
	old := os.Stdin
	defer func() { os.Stdin = old }()
	run := func(link string, rotate bool) error {
		f, err := os.CreateTemp(root, "input")
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		json.NewEncoder(f).Encode([]map[string]any{{"name": "test", "link": link}})
		f.Seek(0, 0)
		os.Stdin = f
		return publish(file, web, "https://test.example", "test", rotate, false, false)
	}
	const raw = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=old.example&pbk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#Test"
	if err := run(raw, false); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(file)
	var st state
	if json.Unmarshal(data, &st) != nil {
		t.Fatal("state")
	}
	path := filepath.Join(web, filepath.Base(strings.Split(st.Source, "#")[0]))
	next := strings.NewReplacer("0001@", "0002@", "old.example", "new.example").Replace(raw)
	if run(next, false) == nil {
		t.Fatal("implicit UUID replacement")
	}
	if err := run(next, true); err != nil {
		t.Fatal(err)
	}
	blob, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	p, err := (subscription.Profile{Source: st.Source, Revision: st.Revision, Link: raw}).Open(blob)
	if err != nil || p.Link != next || p.Revision <= st.Revision {
		t.Fatal("rotation failed")
	}
	if err = publish(file, web, "", "test", false, false, true); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{file, path} {
		if _, err = os.Stat(name); !os.IsNotExist(err) {
			t.Fatal("not revoked")
		}
	}
	if _, err = selectLink([]byte(`[{"name":"test","disabled":"limit","link":"x"}]`), "test"); err == nil {
		t.Fatal("disabled user")
	}
}
