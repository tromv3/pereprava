"""Exercise update-xray.sh on disposable files with no service or network access."""
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

root = Path(__file__).resolve().parents[1]
for case in ("success", "restart", "validation", "multiple"):
    with tempfile.TemporaryDirectory() as work:
        base = Path(work)
        conf = base / "etc/xray/conf.d"
        conf.mkdir(parents=True)
        tools = base / "bin"
        tools.mkdir()

        def fake(name, body):
            path = tools / name
            path.write_text("#!/bin/bash\n" + body + "\n", encoding="utf-8")
            path.chmod(0o755)

        fake("id", "echo 0")
        fake("sleep", "exit 0")
        fake("systemctl", '[[ "$CASE" != restart ]] || grep -q OLD bin/xray')
        fake("xray", "echo Xray OLD")
        fake("exitctl", "echo ORIGINAL")
        if os.name == "nt":
            fake("flock", "exit 0")
        fake("python3", 'exec "$PYTHON_EXE" "$@"')
        (base / "xray").write_text("""#!/bin/bash
if [[ $1 == version ]]; then echo Xray NEW; exit 0; fi
[[ "$CASE" != validation ]] && grep -q '"id"' "$4/20_exits.json" && ! grep -q vnext "$4/20_exits.json"
""")
        shutil.copy(root / "exitctl", base)
        script = (root / "update-xray.sh").read_text(encoding="utf-8").replace("/usr/local/", "./")
        (base / "update.sh").write_text(script, encoding="utf-8")
        users = [{"id": "test"}] * (2 if case == "multiple" else 1)
        exits = conf / "20_exits.json"
        original = json.dumps({"outbounds": [{"protocol": "vless", "settings": {
            "vnext": [{"address": "example.org", "port": 443, "users": users}]}}]})
        exits.write_text(original)
        env = dict(os.environ, CASE=case, PYTHON_EXE=sys.executable.replace(chr(92), "/"),
                   PATH=str(tools) + os.pathsep + os.environ["PATH"])
        result = subprocess.run([shutil.which("bash"), "update.sh", "."], cwd=work, env=env)
        success = case == "success"
        assert (result.returncode == 0) == success, case
        assert ("OLD" in (tools / "xray").read_text()) != success
        assert ("ORIGINAL" in (tools / "exitctl").read_text(encoding="utf-8")) != success
        assert (exits.read_text() == original) != success
        print("PASS", case)
