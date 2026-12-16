"""Offline configuration validation using an explicitly supplied Xray executable.

No service restart, no connection, no actual network interface changes.
Run: python tests/test_real_xray.py /path/to/xray
"""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile


def main():
    binary = str(Path(sys.argv[1]).resolve(strict=True))
    version = subprocess.check_output([binary, "version"], text=True).splitlines()[0]
    key_output = subprocess.check_output([binary, "x25519"], text=True)
    key = re.search(r"^PrivateKey:\s*(\S+)", key_output, re.MULTILINE).group(1)
    with tempfile.TemporaryDirectory() as temp:
        os.environ.update(XRAY_CONF_DIR=temp, XRAY_BIN=binary, XRAY_NO_RESTART="1",
                          XRAY_USERS_META=str(Path(temp) / "users-meta.json"),
                          XRAY_EXIT_CONF=str(Path(temp) / "no-exit.json"))
        loader = importlib.machinery.SourceFileLoader("exitctl", str(Path(__file__).resolve().parents[1] / "exitctl"))
        spec = importlib.util.spec_from_loader("exitctl", loader)
        ex = importlib.util.module_from_spec(spec)
        loader.exec_module(ex)
        base = {"inbounds": [{"tag": "in", "port": 18443, "protocol": "vless",
                "settings": {"clients": [{"id": "aaaaaaaa-0000-0000-0000-000000000000", "flow": "xtls-rprx-vision"}], "decryption": "none"},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                    "dest": "127.0.0.1:443", "serverNames": ["old.example"], "privateKey": key, "shortIds": ["ab12"]}}}],
                "outbounds": [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]}
        ex.save(ex.BASE, base)
        ex.save(ex.EXITS, {"outbounds": []})
        # Only the OS network observation is simulated. Xray validates every write itself.
        ex.interface_plan = lambda a, b: {"route_status": "match", "incoming": {"address": a, "state": "UP"}, "outgoing": {"address": b, "state": "UP"}}
        ex.interface_binding_change("192.0.2.10", "198.51.100.10")
        bound = ex.load(ex.BASE)
        assert bound["inbounds"][0]["listen"] == "192.0.2.10"
        assert bound["outbounds"][0]["sendThrough"] == "198.51.100.10"
        ex.interface_binding_change()
        assert ex.load(ex.BASE) == base
        # Also validate a real SNI configuration change without testing remote TLS.
        ex.sni_set("new.example", no_check=True, keep_old=True)
        assert ex.current_sni(ex.load(ex.BASE)["inbounds"][0]["streamSettings"]["realitySettings"]) == "new.example"
        # Simulate TLS results, but use the real Xray validator on switch and rollback.
        ex.RESERVE = str(Path(temp) / "reserve.state")
        state = {"names": ["new.example", "backup.example", "third.example"], "failures": 1}
        before = ex.load(ex.BASE)
        results = iter([False, True, False])
        ex.reserve_ok = lambda domain: next(results)
        try:
            ex.reserve_local_tick(state)
            raise AssertionError("post-check failure ignored")
        except RuntimeError:
            assert ex.load(ex.BASE) == before
        ex.reserve_ok = lambda domain: domain != "new.example"
        ex.reserve_local_tick(state)
        assert ex.current_sni(ex.reserve_local()[2]) == "third.example"
        print("Real Xray: reserve switch and rollback configurations passed")
        ex.STATE = str(Path(temp) / "pereprava.state")
        ex.PP_ROOT = str(Path(temp) / "no-pp")
        Path(ex.STATE).write_text("role=simple\n")
        Path(ex.RESERVE).unlink()
        expected = ex.load(ex.BASE)
        snapshot = ex.recovery_export()
        Path(ex.BASE).unlink()
        Path(ex.EXITS).unlink()
        ex.recovery_apply(snapshot)
        assert ex.load(ex.BASE) == expected
        print("Real Xray: offline configuration recovery passed")
        print(version)
        print("Real Xray: binding, reset and SNI configuration checks passed (offline)")


if __name__ == "__main__":
    main()
