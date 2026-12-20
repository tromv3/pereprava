#!/usr/bin/env bash
# Run only on a disposable Linux runner. Dunst and the window manager use a
# private D-Bus and display. Only the dummy link in our namespace is changed.
set -euo pipefail
cd "$(dirname "$0")/../app"
tmp=$(mktemp -d)
ns=pp-notify-$$
go build -tags notifycheck,desktop,production,webkit2_41 -o "$tmp/probe" ./cmd/notifycheck
sudo ip netns add "$ns"
trap 'sudo ip netns del "$ns"' EXIT
sudo ip -n "$ns" link set lo up
sudo ip -n "$ns" link add pp-test type dummy
sudo ip -n "$ns" addr add 192.0.2.10/24 dev pp-test
sudo ip -n "$ns" link set pp-test up
sudo ip -n "$ns" route add default dev pp-test
cat > "$tmp/session" <<'SH'
set -eu
openbox >/dev/null 2>&1 &
printf '[global]\nstack_duplicates = false\n' > "$HOME/dunstrc"
dunst -config "$HOME/dunstrc" >"$HOME/dunst.log" 2>&1 &
sleep 1
dunstctl is-paused
"$HOME/probe" &
app=$!
while kill -0 "$app" 2>/dev/null && ! grep -q '^pause probe' "$HOME/log"; do sleep .1; done
if kill -0 "$app" 2>/dev/null; then
  kill -STOP "$app"
  sleep 63
  kill -CONT "$app"
fi
wait "$app"
dunstctl close-all
sleep 1
dunstctl history > "$HOME/history"
python3 - "$HOME/history" <<'PY'
import json,sys
entries=json.load(open(sys.argv[1]))["data"][0]
bodies=[e["body"]["data"] for e in entries if "TEST " in e["summary"]["data"]]
print("Dunst received:",bodies)
assert len(bodies)==4 and sum("Xray" in b for b in bodies)==2 and sum("восстановлена" in b for b in bodies)==2
PY
SH
: >"$tmp/log"
sudo ip netns exec "$ns" sudo -u "$(id -un)" env HOME="$tmp" PP_NETNS_TEST=1 WEBKIT_DISABLE_COMPOSITING_MODE=1 \
  timeout 160 dbus-run-session -- xvfb-run -a bash "$tmp/session" >"$tmp/log" 2>&1 &
pid=$!
for state in down up; do
  while kill -0 "$pid" 2>/dev/null && ! grep -q "^link $state" "$tmp/log"; do sleep .2; done
  sudo ip -n "$ns" link set pp-test "$state"
  if [[ "$state" == up ]]; then sudo ip -n "$ns" route replace default dev pp-test; fi
done
rc=0
wait "$pid" || rc=$?
cat "$tmp/log"
exit "$rc"
