package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	goruntime "runtime"
	"strings"
	"sync"
	"time"
	"vless-bridge/internal/subscription"

	"github.com/wailsapp/wails/v2/pkg/runtime"

	"vless-bridge/internal/client"
	"vless-bridge/internal/store"
	"vless-bridge/internal/xraydist"
)

// Порты встроенного клиента на 127.0.0.1. Не 10808/10809, как у v2rayN, чтобы не мешать ему.
const (
	clientSocksPort = 10880
	clientHTTPPort  = 10881
)

// ClientRequest — с чем подключаться.
type ClientRequest struct {
	KillSwitch  bool `json:"killSwitch"`
	feed        subscription.Profile
	DirectSites string `json:"directSites"`
	DirectApps  string `json:"directApps"`
	Link        string `json:"link"`
	ServerID    string `json:"serverId"` // откуда ссылка: сервер и пользователь из списка, для подсказки в интерфейсе
	User        string `json:"user"`
	SystemProxy bool   `json:"systemProxy"`
	TUN         bool   `json:"tun"`
	Country     string `json:"country"` // сайты этой страны — напрямую; пусто — всё через сервер
	DNSServers  string `json:"dnsServers"`
}

// clientSaved — последние настройки клиента в client.json; ссылка зашифрована (store.Encrypt).
type clientSaved struct {
	KillSwitch  bool   `json:"killSwitch"`
	DirectSites string `json:"directSites"`
	DirectApps  string `json:"directApps"`
	LinkEnc     string `json:"link"`
	ServerID    string `json:"serverId"`
	User        string `json:"user"`
	SystemProxy bool   `json:"systemProxy"`
	TUN         bool   `json:"tun"`
	Country     string `json:"country"`
	DNSServers  string `json:"dnsServers"`
}

// ClientInfo — состояние клиента для интерфейса.
type ClientInfo struct {
	Health      string        `json:"health"`
	KillSwitch  bool          `json:"killSwitch"`
	Notice      string        `json:"notice"`
	Running     bool          `json:"running"`
	Name        string        `json:"name"`
	Host        string        `json:"host"`
	SocksPort   int           `json:"socksPort"`
	HTTPPort    int           `json:"httpPort"`
	SystemProxy bool          `json:"systemProxy"`
	TUN         bool          `json:"tun"`
	Country     string        `json:"country"`
	DNSServers  string        `json:"dnsServers"`
	TunReady    bool          `json:"tunReady"`
	TunHint     string        `json:"tunHint"`
	OS          string        `json:"os"`
	Error       string        `json:"error"`
	Log         []string      `json:"log"`
	Saved       ClientRequest `json:"saved"`
}

type clientState struct {
	socksPort, httpPort, probePort int
	health                         string
	guard                          client.Guard // writes under opMu and mu, reads under either lock
	endpoint                       netip.AddrPort
	stop                           chan struct{}
	notice                         string
	opMu                           sync.Mutex
	generation                     uint64
	lastCrash                      time.Time
	mu                             sync.Mutex
	runner                         client.Runner
	running                        ClientRequest
	name                           string
	host                           string
	err                            string
}

func (a *App) clientDir() string { return filepath.Join(a.store.Dir(), "client") }

// ClientProcesses returns locally running executable names for the exclusion picker.
func (a *App) ClientProcesses() ([]string, error) { return client.RunningProcesses() }

// clientExe — путь к Xray клиента; пусто, если он ещё не скачан.
func (a *App) clientExe() string {
	p := filepath.Join(a.clientDir(), client.ExeName)
	if _, err := os.Stat(p); err != nil {
		return ""
	}
	return p
}
func (a *App) proxyBackup() string {
	return filepath.Join(a.clientDir(), "proxy-backup.json")
}

// restoreProxyAfterCrash возвращает системный прокси, если приложение в прошлый раз закрылось,
// не успев его вернуть.
func (a *App) restoreProxyAfterCrash() {
	if err := client.RestoreSystemProxy(a.proxyBackup()); err != nil {
		runtime.LogErrorf(a.ctx, "системный прокси: %v", err)
	}
}

// ClientState возвращает состояние встроенного клиента.
func (a *App) ClientState() ClientInfo {
	cs := &a.client
	cs.mu.Lock()
	defer cs.mu.Unlock()
	info := ClientInfo{
		Health:     cs.health,
		KillSwitch: cs.guard != nil,
		Running:    cs.runner.Running(), Name: cs.name, Host: cs.host,
		SocksPort: cs.socksPort, HTTPPort: cs.httpPort,
		SystemProxy: cs.running.SystemProxy, TUN: cs.running.TUN, Country: cs.running.Country,
		DNSServers: cs.running.DNSServers,
		Notice:     cs.notice, Error: cs.err, Log: cs.runner.Log(), OS: goruntime.GOOS,
	}
	info.TunReady, info.TunHint = client.TunReady(a.clientExe())
	if saved, err := a.loadClientSaved(); err == nil {
		if saved.feed.Source != "" {
			saved.Link = saved.feed.Source
		}
		info.Saved = saved
	}
	return info
}

func (a *App) loadClientSaved() (ClientRequest, error) {
	data, err := os.ReadFile(filepath.Join(a.store.Dir(), "client.json"))
	if err != nil {
		return ClientRequest{}, err
	}
	return decodeClient(data)
}

func decodeClient(data []byte) (ClientRequest, error) {
	var req ClientRequest
	var s clientSaved
	if err := json.Unmarshal(data, &s); err != nil {
		return req, err
	}
	link, err := store.Decrypt(s.LinkEnc)
	if err != nil {
		return req, err
	}
	if strings.HasPrefix(link, "{") {
		if json.Unmarshal([]byte(link), &req.feed) != nil || req.feed.Source == "" {
			return ClientRequest{}, subscription.ErrInvalid
		}
		link = req.feed.Link
	}
	return ClientRequest{KillSwitch: s.KillSwitch, feed: req.feed, Link: link, ServerID: s.ServerID, User: s.User, SystemProxy: s.SystemProxy, TUN: s.TUN, Country: s.Country, DNSServers: s.DNSServers, DirectSites: s.DirectSites, DirectApps: s.DirectApps}, nil
}

func (a *App) saveClient(req ClientRequest) error {
	secret := req.Link
	if req.feed.Source != "" {
		data, err := json.Marshal(req.feed)
		if err != nil {
			return err
		}
		secret = string(data)
	}
	enc, err := store.Encrypt(secret)
	if err != nil {
		return err
	}
	data, _ := json.MarshalIndent(clientSaved{KillSwitch: req.KillSwitch, LinkEnc: enc, ServerID: req.ServerID, User: req.User,
		SystemProxy: req.SystemProxy, TUN: req.TUN, Country: req.Country, DNSServers: req.DNSServers, DirectSites: req.DirectSites, DirectApps: req.DirectApps}, "", "  ")
	if err = a.writeClientFile("client.json", data); err != nil {
		return err
	}
	if req.feed.Source != "" || req.ServerID != "" {
		return a.syncBookmarks(req, enc)
	}
	return nil
}

func (a *App) writeClientFile(name string, data []byte) error {
	f, err := os.CreateTemp(a.store.Dir(), ".client-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Rename(f.Name(), filepath.Join(a.store.Dir(), name))
}

// ClientConnect запускает встроенный клиент: локальный Xray с SOCKS5 и HTTP-прокси на 127.0.0.1,
// по желанию — системный прокси или режим TUN для всего трафика.
func (a *App) ClientConnect(req ClientRequest) error {
	cs := &a.client
	cs.opMu.Lock()
	defer cs.opMu.Unlock()
	return a.connectProfile(req, "")
}

func (a *App) connectProfile(req ClientRequest, label string) (result error) {
	cs := &a.client
	defer func() {
		if result != nil {
			a.recordSession("failed", label)
			return
		}
		if label == "" {
			label = cs.name
		}
		a.recordSession("start", label)
	}()
	if cs.guard != nil {
		return errors.New("сначала отключите действующий Kill Switch")
	}
	fallback := false
	if strings.HasPrefix(req.Link, "https://") {
		if req.ServerID != "" {
			return subscription.ErrInvalid
		}
		old := subscription.Profile{Source: req.Link}
		if req.feed.Source == req.Link {
			old = req.feed
		}
		if saved, err := a.loadClientSaved(); err == nil && saved.feed.Source == req.Link && saved.feed.Revision >= old.Revision {
			old = saved.feed
		}
		if list, err := a.bookmarks(); err == nil {
			for _, b := range list {
				if p, e := decodeClient(b.Data); e == nil && p.feed.Source == req.Link && p.feed.Revision > old.Revision {
					old = p.feed
				}
			}
		}
		fresh, err := old.Fetch()
		if err != nil && old.Link == "" {
			return subscription.ErrInvalid
		}
		fallback = err != nil
		req.feed, req.Link = fresh, fresh.Link
	}
	var err error
	if cs.runner.Running() {
		if req.KillSwitch {
			return errors.New("Перед включением Kill Switch отключите текущее соединение.")
		}
		err = a.switchClientLocked(req)
	} else {
		err = a.clientConnectLocked(req, false)
	}
	if err == nil {
		cs.lastCrash = time.Time{}
	}
	if err == nil && fallback {
		cs.mu.Lock()
		cs.notice = "Подписка недоступна. Использован сохранённый профиль."
		cs.mu.Unlock()
		runtime.EventsEmit(a.ctx, "client")
	}
	return err
}

func (a *App) clientConnectLocked(req ClientRequest, refreshing bool) error {
	return a.startClientLocked(req, refreshing, false)
}

// opMu is held throughout. Do not commit the new profile until HTTPS succeeds.
func (a *App) switchClientLocked(next ClientRequest) error {
	cs := &a.client
	old, gen := cs.running, cs.generation
	cause := a.startClientLocked(next, true, true)
	if cause == nil {
		return nil
	}
	if cs.generation == gen {
		return cause
	}
	if err := a.clientConnectLocked(old, true); err != nil {
		a.repairFailure(err)
		return errors.New("Не удалось запустить ни новый, ни прежний профиль. Повторим запуск прежнего автоматически.")
	}
	restored := checkRoute(cs.probePort)
	a.recordSession("retry", "")
	if restored {
		a.recordSession("recovered", "")
	}
	cs.mu.Lock()
	if restored {
		cs.health = "online"
		cs.notice = "Переключение отменено. Прежнее подключение восстановлено, HTTPS доступен."
	} else {
		cs.health = "offline"
		cs.notice = "Возвращён прежний профиль. HTTPS пока недоступен, автовосстановление включено."
	}
	message := cs.notice
	cs.mu.Unlock()
	a.emitClientState()
	return errors.New(message)
}

func (a *App) startClientLocked(req ClientRequest, refreshing, verify bool) error {
	cs := &a.client
	link, err := client.ParseLink(req.Link)
	if err != nil {
		return err
	}
	var ep netip.AddrPort
	if req.KillSwitch {
		if !req.TUN || req.SystemProxy {
			return errors.New("Kill Switch требует режим TUN")
		}
		ep, err = client.GuardEndpoint(link)
		if err != nil {
			return err
		}
		if cs.guard != nil && cs.endpoint != ep {
			return errors.New("для смены адреса Kill Switch переподключитесь вручную")
		}
	} else if cs.guard != nil {
		return errors.New("Kill Switch включён")
	}
	sites, apps := req.DirectSites, req.DirectApps
	if req.KillSwitch {
		sites, apps = "", ""
	}
	domains, ips, processes, err := client.ParseExclusions(sites, apps)
	if err != nil {
		return err
	}
	// Preserve saved app exclusions in other modes, but only apply them in TUN.
	if req.TUN {
		if _, err := client.ParseDNSServers(req.DNSServers); err != nil {
			return err
		}
		if ok, hint := client.TunReady(a.clientExe()); !ok && a.clientExe() != "" {
			return errors.New(hint + " Нажмите «Дать права для TUN».")
		}
	}
	if refreshing {
		// Keep the proxy pointing to localhost during an automatic restart.
		// The original proxy backup remains valid until actual disconnect.
		cs.generation++
		cs.runner.Stop()
	} else if cs.runner.Running() {
		a.clientDisconnectLocked()
	} else {
		// An exit callback may still be waiting for opMu. Restore before reuse.
		cs.generation++
		if err := client.RestoreSystemProxy(a.proxyBackup()); err != nil {
			return fmt.Errorf("не удалось восстановить предыдущий прокси: %w", err)
		}
	}
	for _, p := range []int{cs.socksPort, cs.httpPort} {
		if !client.PortFree(p) {
			return fmt.Errorf("порт 127.0.0.1:%d занят другой программой: закройте её или другой клиент", p)
		}
	}
	dir := a.clientDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !refreshing {
		if err := a.installClientXray(dir); err != nil {
			return err
		}
	}
	probe, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		return err
	}
	port := probe.Addr().(*net.TCPAddr).Port
	probe.Close()
	opts := client.Options{ProbePort: port, SocksPort: cs.socksPort, HTTPPort: cs.httpPort, TUN: req.TUN, DNSServers: req.DNSServers}
	opts.KillSwitch = req.KillSwitch
	if req.Country != "" && !req.KillSwitch {
		geoip, _ := os.ReadFile(filepath.Join(dir, "geoip.dat"))
		geosite, _ := os.ReadFile(filepath.Join(dir, "geosite.dat"))
		opts.DirectDomains, opts.DirectIPs, err = client.CountryRules(req.Country, geoip, geosite)
		if err != nil {
			return fmt.Errorf("%v: обновите списки сайтов (кнопка «Обновить списки сайтов» у любого сервера скачает полные списки и на этот компьютер)", err)
		}
	}
	opts.DirectDomains = append(opts.DirectDomains, domains...)
	opts.DirectIPs = append(opts.DirectIPs, ips...)
	if req.TUN {
		opts.DirectProcesses = processes
	}
	cfg, err := client.Config(link, opts)
	if err != nil {
		return err
	}
	cfgPath := filepath.Join(dir, "config.json")
	if err := os.WriteFile(cfgPath, cfg, 0o600); err != nil {
		return err
	}
	cs.generation++
	generation := cs.generation
	started := false // protected by opMu, including the exit callback
	cs.mu.Lock()
	cs.notice, cs.err = "", ""
	cs.health = ""
	cs.mu.Unlock()
	cs.runner.SetOnExit(func(err error) {
		cs.opMu.Lock()
		defer cs.opMu.Unlock()
		if cs.generation != generation || !started {
			return
		}
		now := time.Now()
		a.recordSession("crash", "")
		if cs.lastCrash.IsZero() || now.Sub(cs.lastCrash) >= time.Minute {
			cs.lastCrash = now
			if restartErr := a.clientConnectLocked(req, true); restartErr == nil {
				a.recordSession("restarted", "")
				cs.mu.Lock()
				cs.notice = "Xray перезапущен после сбоя. Проверьте доступ к интернету."
				cs.mu.Unlock()
				a.emitClientState()
				return
			}
		}
		cs.generation++
		_ = client.RestoreSystemProxy(a.proxyBackup())
		cs.mu.Lock()
		if cs.guard == nil {
			cs.running = ClientRequest{}
			a.recordSession("end", "")
		}
		cs.notice = ""
		cs.err = "Xray завершился сам; VPN не защищает трафик: " + fmt.Sprint(err)
		if cs.guard != nil {
			cs.err = "Ядро остановлено. Kill Switch сохраняет блокировку."
		}
		cs.mu.Unlock()
		a.emitClientState()
	})
	exe := filepath.Join(dir, client.ExeName)
	if req.TUN {
		// Xray мог только что скачаться или обновиться: права на сеть у нового файла нужно выдать заново.
		if ok, hint := client.TunReady(exe); !ok {
			return errors.New(hint + " Нажмите «Дать права для TUN».")
		}
	}
	if req.KillSwitch && cs.guard == nil {
		g, err := client.OpenGuard(ep)
		if err != nil {
			return fmt.Errorf("Kill Switch не включён, запуск отменён: %w", err)
		}
		cs.mu.Lock()
		cs.guard, cs.endpoint, cs.running = g, ep, req
		cs.mu.Unlock()
	}
	if err := cs.runner.Start(exe, cfgPath, dir, cs.socksPort); err != nil {
		if cs.guard != nil {
			a.guardFailure(err)
		}
		return err
	}
	if cs.guard != nil {
		if err := cs.guard.Bind(); err != nil {
			cs.runner.Stop()
			a.guardFailure(err)
			return err
		}
	}
	if verify && (!checkRoute(port) || !cs.runner.Running()) {
		cs.runner.Stop()
		return errors.New("Новый сервер не прошёл проверку HTTPS")
	}
	if req.SystemProxy && !req.TUN {
		if err := client.SetSystemProxy(cs.httpPort, a.proxyBackup()); err != nil {
			cs.runner.Stop()
			return fmt.Errorf("не удалось включить системный прокси: %w", err)
		}
	} else if verify && cs.running.SystemProxy && !cs.running.TUN {
		if err := client.RestoreSystemProxy(a.proxyBackup()); err != nil {
			cs.runner.Stop()
			return err
		}
	}
	cs.mu.Lock()
	started = true
	cs.probePort = port
	if verify {
		cs.health = "online"
	}
	cs.running, cs.name, cs.host = req, link.Name, link.Host
	cs.mu.Unlock()
	if err := a.saveClient(req); err != nil && a.ctx != nil {
		runtime.LogErrorf(a.ctx, "настройки клиента: %v", err)
	}
	a.emitClientState()
	return nil
}

func (a *App) emitClientState() {
	if a.ctx != nil {
		runtime.EventsEmit(a.ctx, "client")
	}
}

// ClientDisconnect останавливает клиент и возвращает прежний системный прокси.
func (a *App) ClientDisconnect() {
	a.client.opMu.Lock()
	defer a.client.opMu.Unlock()
	a.clientDisconnectLocked()
}

func (a *App) clientDisconnectLocked() {
	a.recordSession("end", "")
	a.client.generation++
	a.client.runner.Stop()
	a.releaseGuard()
	_ = client.RestoreSystemProxy(a.proxyBackup())
	a.client.mu.Lock()
	a.client.running = ClientRequest{}
	if a.client.health == "retry" {
		a.client.err = ""
	}
	a.client.health = ""
	a.client.mu.Unlock()
	a.emitClientState()
}

func (a *App) guardFailure(err error) {
	cs := &a.client
	cs.mu.Lock()
	cs.err = "Kill Switch сохраняет блокировку. " + err.Error()
	cs.mu.Unlock()
	a.emitClientState()
}

func (a *App) releaseGuard() {
	cs := &a.client
	if cs.guard == nil {
		return
	}
	err := cs.guard.Close()
	cs.mu.Lock()
	cs.guard = nil
	cs.err, cs.notice = "", ""
	if err != nil {
		cs.err = "Не удалось подтвердить снятие Kill Switch: " + err.Error()
	}
	cs.mu.Unlock()
}

// ClientEnableTUN даёт права для режима TUN: в Windows перезапускает приложение от администратора,
// в Linux выдаёт файлу Xray право настраивать сеть (pkexec setcap). Xray сначала скачивается.
func (a *App) ClientEnableTUN() error {
	dir := a.clientDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if !a.client.runner.Running() {
		if err := a.installClientXray(dir); err != nil {
			return err
		}
	}
	restart, err := client.EnableTUN(filepath.Join(dir, client.ExeName))
	if err != nil {
		return err
	}
	if restart {
		a.ClientDisconnect()
		runtime.Quit(a.ctx)
	}
	return nil
}

// installClientXray кладёт в dir Xray для этой системы (в Windows ещё wintun.dll для TUN) и списки сайтов.
// Xray берётся так же, как для серверов: сохранённый на компьютере или с GitHub.
// Списки — полные из кэша, если их уже скачивали для серверов, иначе из архива Xray.
func (a *App) installClientXray(dir string) error {
	machine := goruntime.GOARCH
	if goruntime.GOOS == "windows" {
		machine = "windows-" + machine
	}
	archive, err := a.getXray(machine)
	if err != nil {
		return err
	}
	files, err := xraydist.ExtractNames(archive, []string{client.ExeName, "geoip.dat", "geosite.dat"}, []string{"wintun.dll"})
	if err != nil {
		return err
	}
	if geo, _, err := a.cache.LoadGeo(); err == nil {
		files["geoip.dat"], files["geosite.dat"] = geo["geoip.dat"], geo["geosite.dat"]
	}
	for name, data := range files {
		path := filepath.Join(dir, name)
		if old, err := os.ReadFile(path); err == nil && bytes.Equal(old, data) {
			continue
		}
		if err := os.WriteFile(path, data, 0o700); err != nil {
			return fmt.Errorf("не удалось записать %s (возможно, Xray ещё работает): %w", name, err)
		}
	}
	return nil
}
