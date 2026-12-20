package main

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
	"vless-bridge/internal/store"
)

const bookmarkFile = "client-profiles.json"

type bookmark struct {
	Name     string
	Favorite bool
	Data     json.RawMessage
}
type ProfileSummary struct {
	Name     string `json:"name"`
	Favorite bool   `json:"favorite"`
	Mode     string `json:"mode"`
}

// Serialized with client.opMu. The webview only receives names, mode and stars.
func (a *App) bookmarks() ([]bookmark, error) {
	data, err := os.ReadFile(filepath.Join(a.store.Dir(), bookmarkFile))
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	plain, err := store.Decrypt(string(data))
	if err != nil {
		return nil, err
	}
	var rows []bookmark
	err = json.Unmarshal([]byte(plain), &rows)
	return rows, err
}

func (a *App) writeBookmarks(rows []bookmark) error {
	data, err := json.Marshal(rows)
	if err != nil {
		return err
	}
	sealed, err := store.Encrypt(string(data))
	if err != nil {
		return err
	}
	return a.writeClientFile(bookmarkFile, []byte(sealed))
}

func (a *App) ClientProfiles() ([]ProfileSummary, error) {
	a.client.opMu.Lock()
	defer a.client.opMu.Unlock()
	rows, err := a.bookmarks()
	if err != nil {
		return nil, err
	}
	result := []ProfileSummary{}
	for _, b := range rows {
		var s clientSaved
		if err = json.Unmarshal(b.Data, &s); err != nil {
			return nil, err
		}
		mode := "Локальный прокси"
		if s.KillSwitch {
			mode = "TUN + Kill Switch"
		} else if s.TUN {
			mode = "TUN"
		} else if s.SystemProxy {
			mode = "Системный прокси"
		}
		result = append(result, ProfileSummary{b.Name, b.Favorite, mode})
	}
	sort.SliceStable(result, func(i, j int) bool { return result[i].Favorite && !result[j].Favorite })
	return result, nil
}

func (a *App) ClientProfile(action, name, value string) error {
	cs := &a.client
	cs.opMu.Lock()
	defer cs.opMu.Unlock()
	rows, err := a.bookmarks()
	if err != nil {
		return err
	}
	idx := -1
	value = strings.TrimSpace(value)
	for i, b := range rows {
		if b.Name == name {
			idx = i
		}
		if (action == "save" || action == "rename") && b.Name != name && strings.EqualFold(b.Name, value) {
			return errors.New("Такое имя уже занято")
		}
	}
	if action == "rename" || action == "save" {
		if value == "" || utf8.RuneCountInString(value) > 48 || strings.IndexFunc(value, unicode.IsControl) >= 0 || strings.Contains(value, "://") {
			return errors.New("Укажите имя до 48 символов без ссылок")
		}
	}
	if action == "save" {
		if name != "" {
			return errors.New("Нельзя перезаписать профиль")
		}
		data, e := os.ReadFile(filepath.Join(a.store.Dir(), "client.json"))
		if e != nil {
			return e
		}
		if _, e = decodeClient(data); e != nil {
			return e
		}
		rows = append(rows, bookmark{Name: value, Data: data})
	} else {
		if idx < 0 {
			return errors.New("Профиль не найден")
		}
		switch action {
		case "rename":
			rows[idx].Name = value
		case "favorite":
			rows[idx].Favorite = !rows[idx].Favorite
		case "delete":
			rows = append(rows[:idx], rows[idx+1:]...)
		case "connect":
			req, e := decodeClient(rows[idx].Data)
			if e != nil {
				return e
			}
			if req.feed.Source != "" {
				req.Link = req.feed.Source
			}
			return a.connectProfile(req, name)
		default:
			return errors.New("Неизвестное действие")
		}
	}
	return a.writeBookmarks(rows)
}

// Refresh credentials only. Each named profile keeps its own routing settings.
func (a *App) syncBookmarks(req ClientRequest, enc string) error {
	rows, err := a.bookmarks()
	if err != nil {
		return err
	}
	changed := false
	for i, b := range rows {
		prev, e := decodeClient(b.Data)
		if e != nil {
			return e
		}
		if req.feed.Source != "" {
			if prev.feed.Source != req.feed.Source || prev.feed.Revision >= req.feed.Revision {
				continue
			}
		} else if prev.ServerID != req.ServerID || prev.User != req.User || prev.Link == req.Link || !sameAccount(prev.Link, req.Link) {
			continue
		}
		var saved clientSaved
		if err = json.Unmarshal(b.Data, &saved); err != nil {
			return err
		}
		saved.LinkEnc = enc
		rows[i].Data, err = json.Marshal(saved)
		if err != nil {
			return err
		}
		changed = true
	}
	if changed {
		return a.writeBookmarks(rows)
	}
	return nil
}
