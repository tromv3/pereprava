package client

import (
	"strings"
	"testing"
)

func TestLogAfterOversizedLine(t *testing.T) {
	var r Runner
	r.readLog(strings.NewReader("start\r\n" + strings.Repeat("x", 2<<20) + "\nfinal error"))
	got := r.Log()
	if len(got) != 3 || got[0] != "start" || len(got[1]) > 200 || got[2] != "final error" {
		t.Fatal("lost log boundaries or final error")
	}
}
