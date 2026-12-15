package main

import (
	"net"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"vless-bridge/internal/client"
)

const exitAccount = "@exit"

func managedLink(rows any, user string) string {
	list, _ := rows.([]any)
	for _, item := range list {
		row, ok := item.(map[string]any)
		if !ok || row["name"] != user || row["disabled"] == true {
			continue
		}
		link, _ := row["link"].(string)
		return link
	}
	return ""
}

// Never replace a deleted account with a new one having the same display name.
func sameAccount(old, next string) bool {
	a, err := client.ParseLink(old)
	b, err2 := client.ParseLink(next)
	return err == nil && err2 == nil && a.UUID == b.UUID
}

func (a *App) latestLink(req ClientRequest) string {
	if req.ServerID == "" {
		return ""
	}
	if req.User == exitAccount {
		link, _ := a.ExitLink(req.ServerID)
		return link
	}
	rows, err := a.ListUsers(req.ServerID)
	if err != nil {
		return ""
	}
	return managedLink(rows, req.User)
}

func localReady(port int) bool {
	c, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), time.Second)
	if err != nil {
		return false
	}
	c.Close()
	return true
}

func localNetworks() string {
	var ips []string
	interfaces, _ := net.Interfaces()
	for _, i := range interfaces {
		if i.Flags&net.FlagUp == 0 || len(i.HardwareAddr) == 0 {
			continue
		}
		addrs, _ := i.Addrs()
		for _, addr := range addrs {
			ip, _, err := net.ParseCIDR(addr.String())
			if err == nil && ip.To4() != nil && ip.IsGlobalUnicast() {
				ips = append(ips, i.Name+"="+ip.String())
			}
		}
	}
	sort.Strings(ips)
	return strings.Join(ips, ",")
}

func (a *App) watchClient(stop <-chan struct{}) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	var last, syncAt, repaired time.Time
	var generation uint64
	misses := 0
	networks := ""
	for {
		select {
		case <-stop:
			return
		case <-tick.C:
		}
		cs := &a.client
		cs.opMu.Lock()
		req, id := cs.running, cs.generation
		running := cs.runner.Running()
		cs.opMu.Unlock()
		if !running {
			continue
		}
		now := time.Now()
		current := localNetworks()
		if generation != id {
			networks = current
			generation, last, syncAt, misses = id, now, now.Add(time.Minute), 0
		}
		// Wall clock includes sleep on platforms whose monotonic clock pauses.
		woke := now.Unix()-last.Unix() > 60
		last = now
		if localReady(clientSocksPort) && localReady(clientHTTPPort) {
			misses = 0
		} else {
			misses++
		}
		moved := networks != "" && current != "" && networks != current
		if current != "" {
			networks = current
		}
		repair := (woke || moved || misses >= 2) && now.Sub(repaired) > 2*time.Minute
		check := (req.ServerID != "" || req.feed.Source != "") && (woke || !now.Before(syncAt))
		if repair {
			repaired = now
		}
		if repair || check {
			syncAt = now.Add(time.Minute)
			a.refreshRunning(req, id, repair)
		}
	}
}

func (a *App) refreshRunning(req ClientRequest, id uint64, repair bool) {
	// Do remote I/O outside opMu so manual disconnect remains available.
	old := req
	var next string
	var valid bool
	if req.feed.Source != "" {
		fresh, err := req.feed.Fetch()
		valid = err == nil
		req.feed, next = fresh, fresh.Link
	} else {
		next = a.latestLink(req)
		valid = sameAccount(req.Link, next)
	}
	changed := valid && next != req.Link
	cs := &a.client
	cs.opMu.Lock()
	defer cs.opMu.Unlock()
	if cs.generation != id || !cs.runner.Running() {
		return
	}
	if !repair && !changed {
		if req.feed.Revision > old.feed.Revision {
			if a.saveClient(req) == nil {
				cs.mu.Lock()
				cs.running = req
				cs.mu.Unlock()
			}
		}
		notice := ""
		if !valid {
			notice = "Не удалось обновить профиль. Оставлена текущая ссылка."
		}
		cs.mu.Lock()
		notify := cs.notice != notice
		cs.notice = notice
		cs.mu.Unlock()
		if notify {
			runtime.EventsEmit(a.ctx, "client")
		}
		return
	}
	if changed {
		req.Link = next
	}
	err := a.clientConnectLocked(req, true)
	if err != nil && changed && !cs.runner.Running() {
		err = a.clientConnectLocked(old, true)
		changed = false
	}
	if err != nil && !cs.runner.Running() {
		a.clientDisconnectLocked()
	}
	cs.mu.Lock()
	if err != nil {
		cs.err = "Не удалось восстановить клиент. Проверьте подключение и повторите попытку."
	} else if changed {
		cs.notice = "Ссылка обновлена. Клиент переподключён."
	} else {
		cs.notice = "Клиент перезапущен с прежними настройками."
	}
	cs.mu.Unlock()
	runtime.EventsEmit(a.ctx, "client")
}
