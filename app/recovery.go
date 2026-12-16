package main

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"vless-bridge/internal/remote"
	"vless-bridge/internal/store"
)

// Only this summary crosses the Wails boundary. The encrypted document never
// contains the SSH password, private SSH key or sudo password.
type PointInfo struct {
	Key    string `json:"key"`
	Time   int64  `json:"time"`
	Reason string `json:"reason"`
	Role   string `json:"role"`
	Port   int    `json:"port"`
	HasPP  bool   `json:"hasPP"`
	Opened bool   `json:"opened"`
}
type recoveryDoc struct {
	Target string
	Info   PointInfo
	Data   json.RawMessage
}
type recoveryPlan struct {
	Version, Port int
	Role, SNI     string
	Opened        bool
	Bridges       []string
	Base, Exit    json.RawMessage
	Reserve       struct{ Links map[string]json.RawMessage }
	PP            *struct {
		Host, Domain string
		Port         int
		Firewall     bool
	}
}

var pointName = regexp.MustCompile("^[0-9]{10,20}-[0-9]+[.]point$")
var badPoint = errors.New("копия повреждена, недоступна этой учётной записи или относится к другому VPS")

func targetKey(s store.Server) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("%s\x00%s\x00%d\x00%s", s.ID, s.Host, s.Port, s.Fingerprint))))
}
func readPoint(dir, target, key string) (recoveryDoc, error) {
	var d recoveryDoc
	if !pointName.MatchString(key) {
		return d, badPoint
	}
	raw, err := os.ReadFile(filepath.Join(dir, key))
	if err != nil {
		return d, badPoint
	}
	plain, err := store.Decrypt(string(raw))
	if err != nil || json.Unmarshal([]byte(plain), &d) != nil || d.Target != target || d.Info.Key != key || len(d.Data) == 0 {
		return recoveryDoc{}, badPoint
	}
	return d, nil
}

func writePoint(dir string, d recoveryDoc) error {
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	f, err := os.CreateTemp(dir, ".point-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	d.Info.Key = fmt.Sprintf("%d-%s.point", time.Now().UnixNano(), strings.TrimPrefix(filepath.Base(f.Name()), ".point-"))
	plain, err := json.Marshal(d)
	if err != nil {
		return err
	}
	sealed, err := store.Encrypt(string(plain))
	if err != nil {
		return err
	}
	if _, err = f.WriteString(sealed); err != nil {
		return err
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = os.Rename(f.Name(), filepath.Join(dir, d.Info.Key)); err != nil {
		return err
	}
	verified, err := readPoint(dir, d.Target, d.Info.Key)
	if err != nil {
		return err
	}
	roundtrip, err := json.Marshal(verified)
	if err != nil || string(roundtrip) != string(plain) {
		return badPoint
	}
	return nil
}

func (a *App) RecoveryPoints(id string) ([]PointInfo, error) {
	srv, err := a.store.Get(id)
	if err != nil {
		return nil, err
	}
	target := targetKey(srv)
	dir := filepath.Join(a.store.Dir(), "recovery", target)
	files, err := os.ReadDir(dir)
	if errors.Is(err, os.ErrNotExist) {
		return []PointInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	out := []PointInfo{}
	for _, f := range files {
		if !pointName.MatchString(f.Name()) {
			continue
		}
		d, err := readPoint(dir, target, f.Name())
		if err != nil {
			out = append(out, PointInfo{Reason: "invalid"})
			continue
		}
		out = append(out, d.Info)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Time > out[j].Time })
	return out, nil
}

func decodePlan(data []byte, s store.Server) (recoveryPlan, error) {
	var p recoveryPlan
	if json.Unmarshal(data, &p) != nil || p.Version != 1 || !reDomain.MatchString(p.SNI) || strings.ContainsAny(p.SNI, ":/") {
		return p, badPoint
	}
	if p.Role == "exit" && (len(p.Bridges) == 0 || !validInbound(p.Exit, p.Port)) {
		return p, badPoint
	}
	if (p.Role != "exit" || p.Opened) && !validInbound(p.Base, p.Port) {
		return p, badPoint
	}
	if p.PP != nil && (p.PP.Host != clientHost(s) || !subscriptionAddress(p.PP.Domain) || p.PP.Port < 1024 || p.PP.Port > 65535) {
		return p, errors.New("проверьте адрес входа в настройках PP1 и карточке VPS")
	}
	if _, err := setupCommand("", p.Role, p.SNI, firstBridge(p), "ru", s.Port, p.Port); err != nil {
		return p, err
	}
	return p, nil
}

func validInbound(raw json.RawMessage, port int) bool {
	var config struct {
		Inbounds []struct {
			Protocol       string
			Port           int
			StreamSettings struct {
				RealitySettings struct {
					PrivateKey  string
					ServerNames []string
				}
			}
		}
	}
	if json.Unmarshal(raw, &config) != nil {
		return false
	}
	for _, ib := range config.Inbounds {
		rs := ib.StreamSettings.RealitySettings
		if ib.Port == port && ib.Protocol == "vless" && rs.PrivateKey != "" && len(rs.ServerNames) > 0 {
			return true
		}
	}
	return false
}
func firstBridge(p recoveryPlan) string {
	if len(p.Bridges) > 0 {
		return p.Bridges[0]
	}
	return ""
}

func (a *App) makePoint(id, reason string) error {
	c, err := a.connect(id)
	if err != nil {
		return err
	}
	srv, err := a.store.Get(id)
	if err != nil {
		return err
	}
	result, err := c.client.RunResult(a.ctx, "PYTHONUTF8=1 python3 "+remote.Quote(c.dir+"/exitctl")+" recovery export", true, nil)
	if err != nil {
		return err
	}
	if result.Code != 0 {
		return errors.New("не удалось экспортировать конфигурацию. Проверьте состояние установки и сохранённый IP моста для выхода")
	}
	data := []byte(result.Stdout)
	p, err := decodePlan(data, srv)
	if err != nil {
		return err
	}
	target := targetKey(srv)
	d := recoveryDoc{Target: target, Info: PointInfo{Time: time.Now().UnixMilli(), Reason: reason, Role: p.Role, Opened: p.Opened, Port: p.Port, HasPP: p.PP != nil}, Data: data}
	return writePoint(filepath.Join(a.store.Dir(), "recovery", target), d)
}

func (a *App) CreatePoint(id string) error {
	if !a.lifecycle.TryLock() {
		return errors.New("дождитесь завершения операции с VPS")
	}
	defer a.lifecycle.Unlock()
	return a.makePoint(id, "manual")
}

func (a *App) restoreData(id, part string, data []byte) error {
	c, err := a.connect(id)
	if err != nil {
		return err
	}
	cmd := "tail -n 1 | PYTHONUTF8=1 python3 " + remote.Quote(c.dir+"/exitctl") + " recovery " + part
	r, err := c.client.RunPrivate(a.ctx, cmd, string(data)+"\n")
	if err != nil {
		return err
	}
	var result struct{ OK bool }
	if r.Code != 0 || json.Unmarshal([]byte(r.Stdout), &result) != nil || !result.OK {
		return errors.New("VPS не применил данные копии. Проверьте состояние сервера, копия сохранена")
	}
	return nil
}

func (a *App) RestorePoint(id, key string) error {
	if !a.lifecycle.TryLock() {
		return errors.New("дождитесь завершения операции с VPS")
	}
	defer a.lifecycle.Unlock()
	srv, err := a.store.Get(id)
	if err != nil {
		return err
	}
	target := targetKey(srv)
	d, err := readPoint(filepath.Join(a.store.Dir(), "recovery", target), target, key)
	if err != nil {
		return err
	}
	p, err := decodePlan(d.Data, srv)
	if err != nil {
		return err
	}
	status, err := a.Status(id)
	if err != nil {
		return err
	}
	st, ok := status.(map[string]any)
	if !ok || st["foreign_xray"] == true {
		return errors.New("не удалось подтвердить состояние VPS")
	}
	if err = modeAllowed(st, p.Role); err != nil {
		return err
	}
	if old, _ := st["port"].(float64); int(old) != p.Port {
		if _, busy := portBusy(st, p.Port); busy {
			return errors.New("порт из копии занят")
		}
	}
	if st["installed"] == true {
		if err = a.protectedRemove(id, "restore"); err != nil {
			return err
		}
	}
	if err = a.Install(id, p.Role, p.SNI, firstBridge(p), "ru", p.Port); err != nil {
		return err
	}
	if err = a.UpdateTool(id); err != nil {
		return err
	}
	if p.Opened {
		if err = a.OpenExit(id); err != nil {
			return err
		}
	}
	if len(p.Reserve.Links) > 0 {
		c, machine, e := a.connectMachine(id)
		if e != nil {
			return e
		}
		if e = a.installReserveFetcher(c, machine); e != nil {
			return e
		}
	}
	if err = a.restoreData(id, "apply", d.Data); err != nil {
		return err
	}
	if p.PP != nil {
		if _, err = a.InstallSubscriptions(id, p.PP.Domain, p.PP.Port, p.PP.Firewall); err != nil {
			return fmt.Errorf("конфигурация восстановлена, но установка PP1 не удалась: %w", err)
		}
		if err = a.restoreData(id, "feeds", d.Data); err != nil {
			return err
		}
		info, e := a.SubscriptionPanel(id, "sync", "")
		if e != nil {
			return e
		}
		if failed, _ := info["failed"].([]any); len(failed) > 0 {
			return errors.New("проверьте подписки PP1, часть профилей не опубликована")
		}
	}
	return nil
}
