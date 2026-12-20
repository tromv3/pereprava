package main

import (
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
	"vless-bridge/internal/client"
	"vless-bridge/internal/monitor"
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
		if i.Flags&net.FlagUp == 0 || len(i.HardwareAddr) == 0 || i.Name == client.TunName || i.Name == "pereprava0" {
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

// Never use environment proxy settings or fall back to a direct request.
func tunnelOnline(port int, targets ...string) bool {
	proxy := &url.URL{Scheme: "http", Host: net.JoinHostPort("127.0.0.1", strconv.Itoa(port))}
	tr := &http.Transport{Proxy: http.ProxyURL(proxy), DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := http.Client{Transport: tr, Timeout: 4 * time.Second, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	for _, target := range targets {
		resp, err := c.Get(target)
		if err != nil {
			continue
		}
		resp.Body.Close()
		if resp.StatusCode == 200 || resp.StatusCode == 204 {
			return true
		}
	}
	return false
}

type linkWatch struct {
	last, repaired time.Time
	networks       string
	misses         int
}

func checkRoute(port int) bool {
	return tunnelOnline(port, "https://www.gstatic.com/generate_204", "https://1.1.1.1/cdn-cgi/trace")
}

func (w *linkWatch) observe(now time.Time, current string, ok bool) bool {
	woke := !w.last.IsZero() && now.Unix()-w.last.Unix() > 60
	moved := !w.last.IsZero() && current != "" && current != w.networks
	w.networks, w.last = current, now
	if ok {
		w.misses = 0
	} else {
		w.misses++
	}
	if woke || moved || (w.misses >= 2 && now.Sub(w.repaired) >= time.Minute) {
		w.repaired = now
		w.misses = 0
		return true
	}
	return false
}

func (a *App) watchClient(stop <-chan struct{}) {
	resume, unregister := resumeEvents()
	defer unregister()
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	var syncAt, retryAt time.Time
	var watch linkWatch
	var pulse monitor.Pulse
	pulse.Step(time.Now(), monitor.Interfaces(), false)
	var generation uint64
	for {
		resumed := false
		select {
		case <-stop:
			return
		case <-resume:
			resumed = true
		case <-tick.C:
		}
		if signal := pulse.Step(time.Now(), monitor.Interfaces(), resumed); signal != "" && a.ctx != nil {
			runtime.EventsEmit(a.ctx, "monitor", signal)
		}
		cs := &a.client
		cs.opMu.Lock()
		req, id, port := cs.running, cs.generation, cs.probePort
		running := cs.runner.Running()
		waiting := cs.guard != nil || cs.health == "retry"
		cs.opMu.Unlock()
		now := time.Now()
		if !running {
			if waiting && (resumed || !now.Before(retryAt)) {
				retryAt = now.Add(time.Minute)
				a.retryStopped(id)
			}
			continue
		}
		if resumed {
			a.refreshRunning(req, id, true)
			continue
		}
		current := localNetworks()
		if generation != id {
			watch.last = time.Time{}
			watch.misses = 0
			generation = id
			if syncAt.IsZero() {
				syncAt = now.Add(time.Minute)
			}
		}
		online := localReady(cs.socksPort) && localReady(cs.httpPort) && checkRoute(port)
		cs.opMu.Lock()
		if cs.generation != id || !cs.runner.Running() {
			cs.opMu.Unlock()
			continue
		}
		health := "offline"
		if online {
			health = "online"
		}
		cs.mu.Lock()
		notify := cs.health != health
		cs.health = health
		cs.mu.Unlock()
		if online {
			a.recordSession("recovered", "")
		} else {
			a.recordSession("offline", "")
		}
		cs.opMu.Unlock()
		if notify {
			a.emitClientState()
		}
		repair := watch.observe(now, current, online)
		check := (req.ServerID != "" || req.feed.Source != "") && !now.Before(syncAt)
		if repair || check {
			if !repair {
				syncAt = now.Add(time.Minute)
			}
			a.refreshRunning(req, id, repair)
		}
	}
}

func (a *App) retryStopped(id uint64) {
	cs := &a.client
	cs.opMu.Lock()
	defer cs.opMu.Unlock()
	if cs.generation != id || cs.runner.Running() || cs.running.Link == "" || (cs.guard == nil && cs.health != "retry") {
		return
	}
	if err := a.clientConnectLocked(cs.running, true); err != nil {
		a.repairFailure(err)
	} else {
		a.recordSession("restarted", "")
	}
}

func (a *App) repairFailure(err error) {
	a.recordSession("retry", "")
	cs := &a.client
	if cs.guard != nil {
		a.guardFailure(err)
		return
	}
	cs.mu.Lock()
	cs.health = "retry"
	cs.err = "Не удалось запустить Xray. Повторим автоматически. Трафик может идти напрямую."
	cs.mu.Unlock()
	a.emitClientState()
}

func (a *App) refreshRunning(req ClientRequest, id uint64, repair bool) {
	// Do remote I/O outside opMu so manual disconnect remains available.
	old := req
	var next string
	var valid bool
	if repair {
		next, valid = req.Link, true
	} else if req.feed.Source != "" {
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
			a.emitClientState()
		}
		return
	}
	var err error
	if changed {
		req.Link = next
		err = a.switchClientLocked(req)
		if err != nil && cs.generation != id {
			return
		}
	} else {
		err = a.clientConnectLocked(req, true)
	}
	if err != nil && !cs.runner.Running() {
		a.repairFailure(err)
		return
	}
	cs.mu.Lock()
	if err != nil {
		cs.err = "Не удалось восстановить клиент. Проверьте подключение и повторите попытку."
		if cs.guard != nil && changed {
			cs.err = "Профиль не применён. Для смены IP или порта с Kill Switch отключитесь и подключитесь заново."
		}
	} else if changed {
		cs.notice = "Ссылка обновлена. Клиент переподключён."
	} else {
		cs.notice = "Клиент перезапущен с прежними настройками."
	}
	cs.mu.Unlock()
	a.emitClientState()
}
