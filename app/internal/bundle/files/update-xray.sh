#!/usr/bin/env bash
# Обновляет Xray из ПАПКИ (файл xray): для сервера без доступа к GitHub или чтобы обновить из приложения.
# Новая версия сначала проверяет текущий конфиг; если она не запустилась, возвращается старая.
# Запуск:  bash update-xray.sh ПАПКА
set -euo pipefail

SRC="${1:-}"
BIN=/usr/local/bin/xray

[ "$(id -u)" = 0 ] || { echo "Запустите от root"; exit 1; }
[ -s "$SRC/xray" ] || { echo "В $SRC нет файла xray"; exit 1; }
[ -x "$BIN" ] || { echo "Xray не установлен: сначала настройте сервер"; exit 1; }

if [ -d /usr/local/etc/xray/conf.d ]; then
  TEST=(-confdir /usr/local/etc/xray/conf.d)
else
  TEST=(-config /usr/local/etc/xray/config.json)
fi

OLD=$("$BIN" version | awk 'NR==1{print $2}')
install -m 755 "$SRC/xray" "$BIN.new"
NEW=$("$BIN.new" version | awk 'NR==1{print $2}')

# Счётчики трафика живут до перезапуска Xray: сохраняем их в учёт exitctl (на выходе его нет).
[ -x /usr/local/bin/exitctl ] && [ -f /usr/local/etc/xray/conf.d/00_base.json ] && /usr/local/bin/exitctl user enforce >/dev/null 2>&1 || true
CONF=/usr/local/etc/xray/conf.d
EXITS="$CONF/20_exits.json"
TOOL=/usr/local/bin/exitctl
HELPER="$(dirname "$0")/exitctl"
WORK=$(mktemp -d /usr/local/etc/xray/.upgrade.XXXXXXXX)
changed=0
switched=0
rollback() {
  local rc=$?
  trap - EXIT
  if (( rc != 0 )); then
    if (( changed )); then
      cp -p "$WORK/original" "$EXITS"
      if [ -f "$WORK/tool" ]; then cp -p "$WORK/tool" "$TOOL"; fi
    fi
    if (( switched )); then
      mv "$WORK/binary" "$BIN"
      systemctl restart xray || { echo "Не удалось восстановить службу. Копии: $WORK"; exit 1; }
    fi
    echo "Обновление Xray $NEW отменено, оставлен $OLD."
  fi
  rm -f "$BIN.new"
  rm -rf -- "$WORK"
  exit "$rc"
}
trap rollback EXIT
if [ -d "$CONF" ]; then
  exec 9>/usr/local/etc/xray/exitctl-users.json.lock
  flock -w 30 9
fi
if ! "$BIN.new" run -test "${TEST[@]}" >/dev/null 2>&1; then
  [ -f "$EXITS" ] && [ -f "$HELPER" ] || exit 1
  [ ! -L "$EXITS" ] || exit 1
  cp -p "$EXITS" "$WORK/original"
  cp -R "$CONF" "$WORK/staged"
  XRAY_CONF_DIR="$WORK/staged" python3 "$HELPER" upgrade-vless
  "$BIN.new" run -test -confdir "$WORK/staged" >/dev/null
  if [ -x "$TOOL" ]; then cp -p "$TOOL" "$WORK/tool"; fi
  changed=1
  mv "$WORK/staged/20_exits.json" "$EXITS"
  if [ -f "$WORK/tool" ]; then install -m 755 "$HELPER" "$TOOL"; fi
  "$BIN.new" run -test "${TEST[@]}" >/dev/null
fi
cp -p "$BIN" "$WORK/binary"
mv "$BIN.new" "$BIN"
switched=1
systemctl restart xray
sleep 2
systemctl is-active --quiet xray

if [ "$OLD" = "$NEW" ]; then
  echo "Xray $NEW уже последней версии, переустановлен и перезапущен."
else
  echo "Xray обновлён: $OLD → $NEW."
fi
