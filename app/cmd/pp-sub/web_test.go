package main

import (
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWebOnlyServesEncryptedObjects(t *testing.T) {
	dir := t.TempDir()
	name := strings.Repeat("a", 32) + ".pp"
	for _, file := range []string{name, "secret.state", "index.html", ".pp-backup"} {
		if err := os.WriteFile(filepath.Join(dir, file), []byte("fixture"), 0600); err != nil {
			t.Fatal(err)
		}
	}
	handler := publicHandler(dir)
	for _, path := range []string{"/" + name, "/", "/secret.state", "/../" + name, "/" + name + "?key=x", "/.pp-backup", "/index.html"} {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, httptest.NewRequest("GET", path, nil))
		if path == "/"+name {
			if w.Code != 200 || w.Body.String() != "fixture" || !strings.Contains(w.Header().Get("Cache-Control"), "no-store") {
				t.Fatal("object not served correctly")
			}
		} else if w.Code != 404 {
			t.Fatal("unexpected public path", path)
		}
	}
}
