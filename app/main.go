package main

import (
	"context"
	"embed"
	"sync/atomic"

	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
	"github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewApp()
	var window atomic.Value
	err := wails.Run(&options.App{
		Title:     "Переправа",
		Width:     1100,
		Height:    760,
		MinWidth:  820,
		MinHeight: 560,
		AssetServer: &assetserver.Options{
			Assets: assets,
		},
		OnStartup: app.startup,
		OnDomReady: func(ctx context.Context) {
			if window.CompareAndSwap(nil, ctx) {
				startTray(ctx, app)
			}
		},
		SingleInstanceLock: &options.SingleInstanceLock{
			UniqueId: "4f351661-2031-46cf-a684-b2d55e4d14cd",
			OnSecondInstanceLaunch: func(options.SecondInstanceData) {
				if ctx, ok := window.Load().(context.Context); ok {
					runtime.WindowShow(ctx)
					runtime.WindowUnminimise(ctx)
				}
			},
		},
		OnShutdown: func(ctx context.Context) {
			stopTray()
			app.shutdown(ctx)
		},
		Bind: []interface{}{app},
	})
	if err != nil {
		println("Ошибка:", err.Error())
	}
}
