"""Exercise uninstall against an isolated tree with stubbed system services."""
from pathlib import Path
import hashlib
import os
import re
import subprocess
import tempfile

root = Path(__file__).resolve().parents[1]
script = (root / "uninstall.sh").read_text(encoding="utf8")
# Only use relative paths inside TemporaryDirectory. Never invoke a system service.
script = re.sub(r"(?<![\w/])/(etc|opt|usr|root|var)/", r"./fixture/\1/", script)
assert not re.search(r"(?<![\w/])/(etc|opt|usr|root|var)/", script)
stubs = """
id() { echo 0; }
systemctl() { echo "systemctl $*" >> calls; }
ufw() { echo "ufw $*" >> calls; }
flock() { echo "flock $*" >> calls; }
sysctl() { echo "sysctl $*" >> calls; }
rm() { for x in "$@"; do case "$x" in -*|./fixture/*) ;; *) exit 88;; esac; done; command rm "$@"; }
"""

def run():
    return subprocess.run([os.environ.get("TEST_BASH", "bash"), "cleanup.sh"], cwd=work,
                          capture_output=True, encoding="utf-8", errors="replace")

for previous in (0, 1):
    with tempfile.TemporaryDirectory() as d:
        work = Path(d)
        (work / "cleanup.sh").write_bytes((stubs + script).encode())
        def put(name, data=""):
            path = work / "fixture" / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data.encode())
            return path

        own = put("usr/local/etc/xray/conf.d/00_base.json", "{}")
        other = put("usr/local/etc/xray/conf.d/notes.txt", "keep")
        binary = put("usr/local/bin/xray")
        put("opt/pereprava-pp/private/config.json")
        reserve = put("usr/local/etc/xray/pereprava-reserve.json")
        assert run().returncode != 0 and own.exists() and not (work / "calls").exists()
        config = put("etc/sysctl.d/99-pereprava.conf", "changed" if previous else "original")
        digest = hashlib.sha256(b"original").hexdigest()
        state = put("usr/local/etc/xray/pereprava.state",
                    f"xray_preexisting={previous}\nrole=bridge\nufw=8443/tcp\nsysctl_hash={digest}\n")
        result = run()
        assert result.returncode == 0, (result.stderr, result.stdout)
        calls = (work / "calls").read_text()
        assert "panel.py uninstall" in calls and "pereprava-sni.timer" in calls
        assert "ufw --force delete allow 8443/tcp" in calls and "allow 443/tcp" not in calls
        assert not own.exists() and not reserve.exists() and not state.exists()
        assert binary.exists() == bool(previous) and config.exists() == bool(previous)
        assert other.read_text() == "keep"
print("OK: cleanup ownership, pre-existing Xray, modified sysctl and unrelated files")
