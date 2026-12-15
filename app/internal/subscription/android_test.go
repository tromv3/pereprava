package subscription

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"sync/atomic"
	"testing"
)

// Set PP_JAVA to a JDK java executable, or PP_ADB to adb with a test device.
// PP_CLASSES is the host classes directory or the dex jar already on the device.
func TestMobileHTTPS(t *testing.T) {
	adb, java, classes := os.Getenv("PP_ADB"), os.Getenv("PP_JAVA"), os.Getenv("PP_CLASSES")
	if adb == "" && java == "" {
		t.Skip("optional Java/Android integration")
	}
	var count atomic.Int32
	var objects [3][]byte
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		i := int(count.Add(1) - 1)
		if i >= len(objects) || strings.Contains(r.RequestURI, "pp1") {
			http.Error(w, "bad request", 400)
			return
		}
		w.Write(objects[i])
	}))
	defer srv.Close()
	source, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	next := strings.NewReplacer("192.0.2.1:443", "192.0.2.9:8443", "old.example", "new.example", "0001@", "0002@", strings.Repeat("a", 43), strings.Repeat("b", 43), "#Test", "&fp=firefox&sid=1234&flow=xtls-rprx-vision#Changed").Replace(example)
	for i, link := range []string{example, next, next} {
		objects[i], err = (Profile{source, link, int64(i + 1)}).Seal()
		if err != nil {
			t.Fatal(err)
		}
	}
	objects[2][15] ^= 1
	cert := base64.StdEncoding.EncodeToString(srv.Certificate().Raw)
	main := "org.pereprava.mobile.SubscriptionSmoke"
	var cmd *exec.Cmd
	if adb != "" {
		port := "tcp:" + strings.Split(srv.Listener.Addr().String(), ":")[1]
		if out, err := exec.Command(adb, "reverse", "--no-rebind", port, port).CombinedOutput(); err != nil {
			t.Fatalf("reverse: %s", out)
		}
		defer exec.Command(adb, "reverse", "--remove", port).Run()
		cmd = exec.Command(adb, "shell", "CLASSPATH="+classes, "app_process", "/system/bin", main, cert, source)
	} else {
		cmd = exec.Command(java, "-cp", classes, main, cert, source)
	}
	out, err := cmd.CombinedOutput()
	if err != nil || !strings.Contains(string(out), "PASS: PP1") {
		t.Fatalf("%v: %s", err, out)
	}
}
