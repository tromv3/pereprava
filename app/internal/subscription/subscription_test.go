package subscription

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

const example = "vless://00000000-0000-4000-8000-000000000001@192.0.2.1:443?security=reality&sni=old.example&pbk=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa#Test"

func TestAuthenticatedUpdate(t *testing.T) {
	source, err := New("https://example.org/feeds")
	if err != nil {
		t.Fatal(err)
	}
	old := Profile{source, example, 1}
	next := Profile{source, strings.NewReplacer("192.0.2.1:443", "192.0.2.9:8443", "old.example", "new.example", "0001@", "0002@", strings.Repeat("a", 43), strings.Repeat("b", 43), "#Test", "&fp=firefox&sid=1234&flow=xtls-rprx-vision#Changed").Replace(example), 2}
	b, err := next.Seal()
	if err != nil || bytes.Contains(b, []byte("vless://")) {
		t.Fatal("seal")
	}
	if p, err := old.Open(b); err != nil || p != next {
		t.Fatal("full update failed")
	}
	if p, err := next.Open(b); err != nil || p != next {
		t.Fatal("idempotence")
	}
	stale, _ := old.Seal()
	old.Revision = 2
	conflict, _ := old.Seal()
	other, _ := New("https://example.org/feeds")
	wrong, _ := (Profile{other, example, 3}).Seal()
	b[17] ^= 1
	for _, data := range [][]byte{b, nil, stale, conflict, wrong, make([]byte, maxSize+1)} {
		if p, err := next.Open(data); err == nil || p != next {
			t.Fatal("accepted invalid update")
		}
	}
	for _, url := range []string{"http://test.org", "https://u@test.org", "https://test.org/#x", "file:///tmp"} {
		if _, err := New(url); err == nil {
			t.Fatal("unsafe base")
		}
	}
}

func TestHTTPS(t *testing.T) {
	for _, status := range []int{200, 302, 404, 500} {
		var blob []byte
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.Contains(r.RequestURI, "pp1") || r.URL.RawQuery != "" || r.URL.Path == "/redirect" {
				t.Error("secret leak or redirect")
			}
			w.Header().Set("Location", "/redirect")
			w.WriteHeader(status)
			w.Write(blob)
		}))
		src, _ := New(server.URL)
		blob, _ = (Profile{src, example, 1}).Seal()
		p, err := (Profile{Source: src}).fetch(server.Client().Transport)
		server.Close()
		if (status == 200) != (err == nil) || (status == 200 && p.Link != example) {
			t.Fatalf("HTTP %d: %v", status, err)
		}
	}
}
