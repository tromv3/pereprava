package main

import (
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"vless-bridge/internal/client"
	"vless-bridge/internal/remote"
)

var reserveName = regexp.MustCompile("^[a-z0-9_-]{1,32}$")

func reserveArgs(action string, args []string) error {
	switch action {
	case "check", "status", "disable", "tick":
		if len(args) == 0 {
			return nil
		}
	case "enable":
		if len(args) == 3 {
			seen := map[string]bool{}
			for _, name := range args {
				if !reDomain.MatchString(name) || strings.ContainsAny(name, ":/") || !strings.Contains(name, ".") || seen[strings.ToLower(name)] {
					return errors.New("укажите три разных домена")
				}
				seen[strings.ToLower(name)] = true
			}
			return nil
		}
	case "unfollow":
		if len(args) == 1 && reserveName.MatchString(args[0]) {
			return nil
		}
	case "follow":
		if len(args) == 2 && reserveName.MatchString(args[0]) && args[1] != "" {
			return nil
		}
	}
	return errors.New("проверьте параметры резерва SNI")
}

func (a *App) Reserve(id, action string, args []string) (any, error) {
	if err := reserveArgs(action, args); err != nil {
		return nil, err
	}
	if action == "status" {
		return a.tool(id, false, "sni", "reserve", "status")
	}
	if action == "enable" || action == "follow" {
		if err := a.UpdateTool(id); err != nil {
			return nil, err
		}
	}
	if action != "follow" {
		return a.tool(id, false, append(append([]string{"sni", "reserve", action}, args...), "--json")...)
	}
	name, sourceID := args[0], args[1]
	if sourceID == id {
		return nil, errors.New("выберите отдельный сервер выхода")
	}
	// Check the selected endpoint before issuing or transferring a secret.
	raw, err := a.ExitLink(sourceID)
	if err != nil {
		return nil, err
	}
	link, err := client.ParseLink(raw)
	if err != nil {
		return nil, err
	}
	list, err := a.ListExits(id)
	if err != nil {
		return nil, err
	}
	if !matchesReserveExit(list, name, link.Host, link.Port) {
		return nil, errors.New("у выбранного выхода другой адрес или порт. Проверьте конфигурацию моста")
	}
	c, machine, err := a.connectMachine(id)
	if err != nil {
		return nil, err
	}
	info, err := a.SubscriptionPanel(sourceID, "status", "")
	if err != nil {
		return nil, err
	}
	if info["installed"] != true {
		return nil, errors.New("на выходном сервере сначала установите сервис в разделе «Подписки»")
	}
	users, _ := info["users"].(map[string]any)
	op := "show"
	if _, ok := users["@exit"]; !ok {
		op = "issue"
	}
	result, err := a.SubscriptionPanel(sourceID, op, "@exit")
	if err != nil {
		return nil, err
	}
	source, _ := result["source"].(string)
	if !strings.HasPrefix(source, "https://") || !strings.Contains(source, "#pp1=") || strings.ContainsAny(source, "\r\n") {
		return nil, errors.New("выпустите подписку выходной ноды")
	}
	if err = a.installReserveFetcher(c, machine); err != nil {
		return nil, err
	}
	// A passwordless sudo rule can leave the sudo password on stdin. Only pass the last line.
	cmd := "tail -n 1 | /usr/bin/python3 /usr/local/bin/exitctl sni reserve follow " + remote.Quote(name) + " --json"
	r, err := c.client.RunPrivate(a.ctx, cmd, source+"\n")
	if err != nil {
		return nil, err
	}
	var status map[string]any
	if r.Code != 0 || json.Unmarshal([]byte(r.Stdout), &status) != nil || status == nil {
		return nil, errors.New("не удалось привязать выход. Проверьте доступность PP1 с моста и совпадение адреса, порта, UUID и ключей")
	}
	return status, nil
}

func (a *App) installReserveFetcher(c *conn, machine string) error {
	binary, err := subscriptionBinary(machine)
	if err != nil {
		return err
	}
	if err = c.client.Upload(a.ctx, c.dir+"/reserve-fetch", binary, "700"); err != nil {
		return err
	}
	cmd := "install -d -m 700 /opt/pereprava-sni && install -m 700 " + remote.Quote(c.dir+"/reserve-fetch") + " /opt/pereprava-sni/pp-sub.new && mv -f /opt/pereprava-sni/pp-sub.new /opt/pereprava-sni/pp-sub"
	r, err := c.client.Run(a.ctx, cmd, true, nil)
	if err != nil {
		return err
	}
	if r.Code != 0 {
		return commandError(r)
	}
	return nil
}

func matchesReserveExit(data any, name, host string, port int) bool {
	m, _ := data.(map[string]any)
	rows, _ := m["exits"].([]any)
	for _, item := range rows {
		r, _ := item.(map[string]any)
		address, _ := r["address"].(string)
		if r["name"] == name && strings.EqualFold(address, host) && r["port"] == float64(port) {
			return true
		}
	}
	return false
}
