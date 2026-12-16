//go:build !windows

package main

import "context"

func startTray(context.Context, *App) {}
func stopTray()                       {}
