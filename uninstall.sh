#!/usr/bin/env bash
# Снимает установку, сделанную этими скриптами: Xray, его конфиги и списки, exitctl,
# файлы со ссылками и ключами, свои правила ufw.
# Убирается только своё: по файлу состояния /usr/local/etc/xray/pereprava.state удаляются лишь
# правила ufw, которые добавили установщики; ufw выключается, только если его включали они;
# Xray, стоявший на сервере до установки, остаётся (без наших настроек).
# Без сведений о владельце не удаляем файлы и правила. Изменённые пользователем настройки сохраняем.
# Запуск:  bash uninstall.sh
set -euo pipefail

STATE=/usr/local/etc/xray/pereprava.state
[ "$(id -u)" = 0 ] || { echo "Запустите от root"; exit 1; }

HAVE_STATE=0
PREEXISTING=0
UFW_OURS=0
RULES=()
if [ -f "$STATE" ]; then
  HAVE_STATE=1
  PREEXISTING=$(sed -n 's/^xray_preexisting=//p' "$STATE" | awk 'NR==1')
  UFW_OURS=$(sed -n 's/^ufw_enabled_by_us=//p' "$STATE" | awk 'NR==1')
  mapfile -t RULES < <(sed -n 's/^ufw=//p' "$STATE")
fi

if [ "$HAVE_STATE" != 1 ] || ! [[ "$PREEXISTING" =~ ^[01]$ ]] || ! grep -Eq '^role=(bridge|exit|simple)$' "$STATE"; then
  echo "Нет достоверного состояния установки Переправы. Очистка отменена."
  exit 1
fi
systemctl disable --now pereprava-sni.timer >/dev/null 2>&1 || true
systemctl stop pereprava-sni.service >/dev/null 2>&1 || true
if [ -f /opt/pereprava-pp/private/config.json ]; then
  systemctl stop pereprava-pp-sync.timer pereprava-pp-renew.timer
  flock -w 90 /opt/pereprava-pp/private/lock /usr/bin/python3 /opt/pereprava-pp/panel.py uninstall
  # Only the panel's private Certbot environment, not the host's /etc/letsencrypt.
  rm -rf /opt/pereprava-pp/private/{certbot-env,acme,work,log}
  rm -f /opt/pereprava-pp/private/lock
  rmdir /opt/pereprava-pp/{private,public} /opt/pereprava-pp 2>/dev/null || true
fi
rm -f /opt/pereprava-sni/pp-sub /opt/pereprava-sni/pp-sub.new
rmdir /opt/pereprava-sni 2>/dev/null || true
settings=/etc/sysctl.d/99-pereprava.conf
if [ -f "$settings" ] && grep -qxF "sysctl_hash=$(sha256sum "$settings" | cut -d' ' -f1)" "$STATE"; then
  restore_setting() {
    local old
    old=$(sed -n "s/^$1=//p" "$STATE" | head -n 1)
    if [[ "$old" =~ ^[a-zA-Z0-9_-]+$ ]] && [ "$(sysctl -n "$2" 2>/dev/null || true)" = "$3" ]; then
      sysctl -w "$2=$old" >/dev/null
    fi
  }
  restore_setting old_qdisc net.core.default_qdisc fq
  restore_setting old_cc net.ipv4.tcp_congestion_control bbr
  rm -f "$settings"
fi
for f in /etc/apt/sources.list /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
  if [ -f "$f.pereprava-sha256" ] && [ -f "$f.vless-bak" ] && [ -f "$f" ] && sha256sum "$f" "$f.vless-bak" | cmp -s - "$f.pereprava-sha256"; then
    mv -f "$f.vless-bak" "$f"
    rm -f "$f.pereprava-sha256"
  fi
done
rm -f /etc/systemd/system/pereprava-sni.{timer,service} /usr/local/etc/xray/pereprava-reserve.json{,.lock}
systemctl disable --now xray >/dev/null
# Наши дополнения к службе убираем всегда; саму службу и программу — только если ставили их мы.
rm -f /etc/systemd/system/xray.service.d/99-confdir.conf
for dir in /usr/local/etc/xray/conf.d /usr/local/etc/xray/conf.d.closed; do
  rm -f "$dir"/{00_base,20_exits}.json{,.bak}
  rm -f "$dir/00_base.json.dual-interface"
  rmdir "$dir" 2>/dev/null || true
done
rm -f /usr/local/etc/xray/exitctl-users.json{,.lock} /usr/local/etc/xray/config.json.bak
if [ "$PREEXISTING" = 1 ]; then
  # Xray до установки был без настроек: возвращаем пустой конфиг.
  echo '{}' > /usr/local/etc/xray/config.json
else
  rm -f /etc/systemd/system/xray.service /etc/systemd/system/xray@.service
  rm -f /usr/local/etc/xray/config.json /usr/local/share/xray/{geoip,geosite}.dat /usr/local/bin/xray
  rmdir /usr/local/share/xray /var/log/xray 2>/dev/null || true
fi
systemctl daemon-reload

rm -f /usr/local/bin/exitctl /etc/cron.d/xray-geodata /etc/cron.d/exitctl-users \
      /root/bridge-info.txt /root/exit-info.txt /root/simple-info.txt

if command -v ufw >/dev/null; then
  if [ "$HAVE_STATE" = 1 ]; then
    for r in "${RULES[@]}"; do
      # shellcheck disable=SC2086  # правило — несколько слов: from X to any port N proto tcp
      ufw --force delete allow $r >/dev/null 2>&1 || true
    done
    if [ "$UFW_OURS" = 1 ]; then
      ufw --force disable >/dev/null
      UFW_MSG="Файрвол ufw выключен, как было до установки."
    else
      UFW_MSG="Убраны только правила ufw, добавленные установкой; остальные на месте."
    fi
  fi
else
  UFW_MSG=""
fi

rm -f "$STATE"
rmdir /usr/local/etc/xray 2>/dev/null || true
if [ "$PREEXISTING" = 1 ]; then
  echo "Готово: наши настройки Xray удалены, сам Xray, стоявший до установки, оставлен (служба остановлена). $UFW_MSG"
else
  echo "Готово: Xray и его настройки удалены. $UFW_MSG"
fi
