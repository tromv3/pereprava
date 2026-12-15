package main

import (
	"crypto/tls"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// Serve only randomly named encrypted objects. No listings, redirects or state files.
var publicPath = regexp.MustCompile("^/[a-zA-Z0-9_-]{32}[.]pp$")

func publicHandler(dir string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "private, no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if r.Method != "GET" || r.URL.RawQuery != "" || !publicPath.MatchString(r.URL.Path) {
			http.NotFound(w, r)
			return
		}
		filename := filepath.Join(dir, r.URL.Path[1:])
		info, err := os.Lstat(filename)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 8228 {
			http.NotFound(w, r)
			return
		}
		b, err := os.ReadFile(filename)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Write(b)
	})
}

func serve(dir, port string) error {
	credentials := os.Getenv("CREDENTIALS_DIRECTORY")
	if credentials == "" {
		return invalid
	}
	server := http.Server{Addr: ":" + port, Handler: publicHandler(dir), ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 8192,
		TLSConfig: &tls.Config{MinVersion: tls.VersionTLS12}}
	return server.ListenAndServeTLS(filepath.Join(credentials, "chain"), filepath.Join(credentials, "key"))
}
