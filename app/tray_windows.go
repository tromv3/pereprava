package main

import (
	"context"
	_ "embed"
	"runtime"

	"github.com/energye/systray"
	wails "github.com/wailsapp/wails/v2/pkg/runtime"
)

//go:embed build/windows/icon.ico
var trayIcon []byte

func startTray(ctx context.Context, app *App) {
	go func() {
		runtime.LockOSThread()
		defer runtime.UnlockOSThread()
		systray.Run(func() {
			show := func() {
				wails.WindowShow(ctx)
				wails.WindowUnminimise(ctx)
			}
			systray.SetIcon(trayIcon)
			systray.SetTooltip("Переправа")
			systray.SetOnClick(func(systray.IMenu) { show() })
			systray.SetOnRClick(func(menu systray.IMenu) { _ = menu.ShowMenu() })
			systray.AddMenuItem("Открыть Переправу", "").Click(show)
			systray.AddMenuItem("Скрыть окно", "").Click(func() { wails.WindowHide(ctx) })
			systray.AddSeparator()
			systray.AddMenuItem("Отключить VPN", "").Click(func() { go app.ClientDisconnect() })
			systray.AddMenuItem("Выйти", "").Click(func() { go wails.Quit(ctx) })
			systray.CreateMenu()
		}, func() {})
	}()
}

func stopTray() { systray.Quit() }
