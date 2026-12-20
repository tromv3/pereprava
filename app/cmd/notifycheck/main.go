//go:build notifycheck

// Standalone integration check. Run from app/ with an isolated WebView profile.
// No application store, VPN, SSH credentials or main window instance are used.
package main

import (
	"context"
	"fmt"
	"os"
	"testing/fstest"
	"time"
	"vless-bridge/internal/monitor"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/options/windows"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type Probe struct {
	ctx   context.Context
	done  chan bool
	pulse monitor.Pulse
}

func (p *Probe) Wait() { time.Sleep(500 * time.Millisecond) }

func (p *Probe) Tick(seconds int, phase string) (string, error) {
	time.Sleep(time.Second)
	network := "online"
	if os.Getenv("PP_NETNS_TEST") == "1" {
		if phase == "gap" {
			start := time.Now()
			fmt.Println("pause probe")
			time.Sleep(2 * time.Second)
			elapsed := int(time.Since(start).Seconds())
			fmt.Println("paused seconds", elapsed)
			if elapsed <= 60 {
				return "", fmt.Errorf("process pause too short")
			}
			seconds = elapsed
		}
		if phase == "down" || phase == "up" {
			fmt.Println("link", phase)
			for i := 0; i < 100; i++ {
				if (monitor.Interfaces() == "") == (phase == "down") {
					break
				}
				time.Sleep(100 * time.Millisecond)
			}
		}
		network = monitor.Interfaces()
		if (network == "") != (phase == "down") {
			return "", fmt.Errorf("unexpected interface state at %s", phase)
		}
	} else if phase == "down" {
		network = ""
	}
	signal := p.pulse.Step(time.Unix(1000+int64(seconds), 0), network, phase == "wake")
	fmt.Println("tick", seconds, phase, signal)
	if signal != "" {
		runtime.EventsEmit(p.ctx, "monitor", signal)
	}
	return signal, nil
}

func (p *Probe) Result(message string, ok bool) {
	fmt.Println(message)
	p.done <- ok
}

func read(path string) []byte {
	data, err := os.ReadFile(path)
	if err != nil {
		panic(err)
	}
	return data
}

func main() {
	dir, err := os.MkdirTemp("", "pp-webview-")
	if err != nil {
		panic(err)
	}
	defer os.RemoveAll(dir)
	probe := &Probe{done: make(chan bool, 1)}
	files := fstest.MapFS{
		"index.html":                 {Data: []byte(`<!doctype html><meta charset="utf-8"><script type="module" src="/check.js"></script>`)},
		"check.js":                   {Data: read("cmd/notifycheck/check.js")},
		"src/alerts.js":              {Data: read("frontend/src/alerts.js")},
		"wailsjs/runtime/runtime.js": {Data: read("frontend/wailsjs/runtime/runtime.js")},
	}
	ok := false
	err = wails.Run(&options.App{
		Title: "Pereprava delivery check", Width: 420, Height: 260,
		WindowStartState: options.Minimised, Windows: &windows.Options{WebviewUserDataPath: dir},
		AssetServer: &assetserver.Options{Assets: files}, Bind: []interface{}{probe},
		OnDomReady: func(ctx context.Context) {
			probe.ctx = ctx
			runtime.WindowMinimise(ctx)
			go func() {
				select {
				case ok = <-probe.done:
				case <-time.After(140 * time.Second):
					fmt.Println("timeout")
				}
				time.Sleep(2 * time.Second)
				runtime.Quit(ctx)
			}()
		},
	})
	if err != nil {
		panic(err)
	}
	if !ok {
		os.Exit(1)
	}
}
