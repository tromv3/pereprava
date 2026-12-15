package main

import (
	"bytes"
	"compress/gzip"
	"crypto/tls"
	"embed"
	"encoding/json"
	"errors"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"vless-bridge/internal/remote"
)

// Wails builds both Linux architectures before compiling the desktop executable.
//
//go:embed ppassets
var ppAssets embed.FS

const ppRoot = "/opt/pereprava-pp"

func subscriptionBinary(machine string) ([]byte, error) {
	arch := map[string]string{"x86_64": "amd64", "aarch64": "arm64", "arm64": "arm64"}[machine]
	if arch == "" {
		return nil, errors.New("для PP1 требуется Linux x64 или ARM64")
	}
	data, err := ppAssets.ReadFile("ppassets/pp-sub-" + arch + ".gz")
	if err != nil {
		return nil, errors.New("в сборке нет издателя PP1. Установите полную сборку приложения")
	}
	r, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, err
	}
	defer r.Close()
	return io.ReadAll(r)
}

func subscriptionArgs(action, user string) error {
	switch action {
	case "status", "sync", "restart", "host", "uninstall":
		if user == "" {
			return nil
		}
	case "issue", "show", "reissue", "revoke":
		if user == "@exit" || (len(user) <= 256 && reUser.MatchString(user)) {
			return nil
		}
	}
	return errors.New("неизвестное действие или имя пользователя PP1")
}

func panelCmd(dir string, args ...string) string {
	cmd := "flock -w 45 " + ppRoot + "/private/lock /usr/bin/python3 " + remote.Quote(dir+"/panel.py")
	for _, s := range args {
		cmd += " " + remote.Quote(s)
	}
	return cmd
}

func (a *App) runPanel(c *conn, cmd string) (map[string]any, error) {
	r, err := c.client.RunResult(a.ctx, cmd, true, nil)
	if err != nil {
		return nil, err
	}
	var response map[string]any
	if json.Unmarshal([]byte(r.Stdout), &response) != nil || response == nil {
		return nil, errors.New("PP1 не ответил. Проверьте права sudo, Python 3 и занятость службы")
	}
	if message, ok := response["error"].(string); ok {
		return nil, errors.New(message)
	}
	if r.Code != 0 {
		return nil, errors.New("операция PP1 завершилась с ошибкой")
	}
	return response, nil
}

func (a *App) InstallSubscriptions(id, domain string, port int, firewall bool) (map[string]any, error) {
	domain = strings.ToLower(strings.TrimSpace(domain))
	srv, err := a.store.Get(id)
	if err != nil {
		return nil, err
	}
	host := clientHost(srv)
	if !validClientHost(host) || !validClientHost(domain) || net.ParseIP(domain) != nil {
		return nil, errors.New("укажите домен HTTPS и корректный адрес входа в настройках сервера")
	}
	if port < 1024 || port > 65535 || port == srv.Port || srv.Port == 80 {
		return nil, errors.New("выберите порт от 1024 до 65535. Порты HTTPS и 80 не должны совпадать с SSH")
	}
	c, machine, err := a.connectMachine(id)
	if err != nil {
		return nil, err
	}
	binary, err := subscriptionBinary(machine)
	if err != nil {
		return nil, err
	}
	script, err := ppAssets.ReadFile("ppassets/panel.py")
	if err != nil {
		return nil, err
	}
	if err = c.client.Upload(a.ctx, c.dir+"/pp-sub", binary, "700"); err != nil {
		return nil, err
	}
	if err = c.client.Upload(a.ctx, c.dir+"/panel.py", script, "700"); err != nil {
		return nil, err
	}
	fw := "no"
	if firewall {
		fw = "yes"
	}
	return a.runPanel(c, "install -d -m 755 "+ppRoot+" && install -d -m 700 "+ppRoot+"/private && "+
		panelCmd(c.dir, "install", domain, strconv.Itoa(port), host, fw))
}

// SubscriptionPanel is the only path returning a secret URL, and only on explicit request.
func (a *App) SubscriptionPanel(id, action, user string) (map[string]any, error) {
	if err := subscriptionArgs(action, user); err != nil {
		return nil, err
	}
	c, err := a.connect(id)
	if err != nil {
		return nil, err
	}
	args := []string{action}
	if action == "host" {
		srv, err := a.store.Get(id)
		if err != nil {
			return nil, err
		}
		host := clientHost(srv)
		if !validClientHost(host) {
			return nil, errors.New("проверьте адрес для клиентских ссылок")
		}
		args = append(args, host)
	} else if action == "sync" {
		args = append(args, "ui")
	} else if user != "" {
		args = append(args, user)
	}
	cmd := "if test -f " + ppRoot + "/private/config.json; then " + panelCmd(ppRoot, args...) + "; else echo '{\"installed\":false}'; fi"
	result, err := a.runPanel(c, cmd)
	if err != nil {
		return nil, err
	}
	if result["installed"] == false && action != "status" && action != "host" && action != "sync" {
		return nil, errors.New("сначала установите сервис в разделе «Подписки»")
	}
	if action == "status" || action == "restart" || action == "sync" || action == "host" {
		if base, ok := result["base"].(string); ok && result["expires"] != "" {
			result["reachable"] = verifySubscriptionEndpoint(base)
		}
	}
	return result, nil
}

func verifySubscriptionEndpoint(base string) bool {
	address := strings.TrimPrefix(base, "https://")
	host, port, err := net.SplitHostPort(address)
	if err != nil || !validClientHost(host) || net.ParseIP(host) != nil {
		return false
	}
	n, err := strconv.Atoi(port)
	if err != nil || n < 1024 || n > 65535 {
		return false
	}
	conn, err := tls.DialWithDialer(&net.Dialer{Timeout: 4 * time.Second}, "tcp", address, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
	if err != nil {
		return false
	}
	conn.Close()
	return true
}
