"""Validate actual installer templates and an upgraded bridge without starting Xray."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
from string import Template

binary = Path(sys.argv[1]).resolve()
root = Path(__file__).resolve().parents[1]
fields = dict(API_PORT=10085, PORT=443, UUID="aaaaaaaa-0000-0000-0000-000000000000",
              SNI="site.example", PRIV="CQAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA", SID="ab12")
with tempfile.TemporaryDirectory() as work:
    directory = Path(work)
    env = dict(os.environ, XRAY_CONF_DIR=work, XRAY_LOCATION_ASSET=str(binary.parent))
    for role in ("exit", "simple", "bridge"):
        script = (root / (role + "-setup.sh")).read_text(encoding="utf-8")
        marker = '"$CONF"' if role == "exit" else '"$DIR/00_base.json"'
        config = script.split("cat > " + marker + " <<EOF\n")[1].split("\nEOF")[0]
        (directory / "00_base.json").write_text(Template(config).substitute(fields), encoding="utf-8")
        if role == "bridge":
            path = directory / "20_exits.json"
            user = dict(id=fields["UUID"], encryption="none", flow="xtls-rprx-vision")
            endpoint = dict(address="192.0.2.1", port=443, users=[user])
            out = dict(tag="exit-test", protocol="vless", settings=dict(vnext=[endpoint]),
                       streamSettings=dict(network="tcp", security="reality",
                                           realitySettings=dict(serverName=fields["SNI"], publicKey=fields["PRIV"],
                                                                shortId="ab12", fingerprint="chrome")))
            path.write_text(json.dumps(dict(outbounds=[out])), encoding="utf-8")
            subprocess.run([sys.executable, root / "exitctl", "upgrade-vless"], env=env, check=True)
            assert json.loads(path.read_text())["outbounds"][0]["settings"] == dict(address="192.0.2.1", port=443, **user)
        subprocess.run([binary, "run", "-test", "-confdir", work], check=True, env=env)
        print("PASS", role)
