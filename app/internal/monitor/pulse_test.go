package monitor

import (
	"testing"
	"time"
)

func TestPulse(t *testing.T) {
	var p Pulse
	step := func(sec int64, n string, wake bool, want string) {
		t.Helper()
		if got := p.Step(time.Unix(1000+sec, 0), n, wake); got != want {
			t.Fatalf("%d: %s, expected %s", sec, got, want)
		}
	}
	for i := int64(0); i < 300; i += 15 {
		step(i, "a", false, "")
	}
	step(300, "a", false, "check")
	step(301, "a", true, "reset")
	step(315, "a", false, "check")
	step(500, "a", false, "reset")
	step(515, "", false, "offline")
	step(530, "", false, "")
	step(545, "b", false, "reset")
	step(560, "b", false, "check")
	step(575, "c", false, "reset")
	step(590, "c", false, "check")
}
