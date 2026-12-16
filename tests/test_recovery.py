"""Round-trip only temporary Xray files. No services or network."""
import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch

loader = importlib.machinery.SourceFileLoader("exitctl", str(Path(__file__).resolve().parents[1] / "exitctl"))
ex = importlib.util.module_from_spec(importlib.util.spec_from_loader("exitctl", loader))
loader.exec_module(ex)


class Recovery(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for key in ["BASE", "EXIT_CONF", "EXITS", "RESERVE", "STATE", "USERS_META",
                    "CLOSED_DIR", "PP_ROOT", "CRON_FILE"]:
            setattr(ex, key, os.path.join(tmp.name, key))
        ex.CONF_DIR = tmp.name
        ex.NO_RESTART = True
        ex.reserve_timer = Mock()
        ex.exit_allow = Mock()
        self.run = patch.object(ex.subprocess, "run", return_value=Mock(returncode=0, stdout="", stderr="")).start()
        self.addCleanup(patch.stopall)
        self.base = {"inbounds": [{"tag": "in", "port": 8443, "protocol": "vless",
            "settings": {"clients": [{"id": "test-uuid"}]},
            "streamSettings": {"realitySettings": {"privateKey": "test-private", "serverNames": ["first.example"]}}}]}
        self.exits = {"outbounds": [{"tag": "exit-nl"}]}
        self.users = {"users": {"alice": {"used": 12345}}}
        self.reserve = {"links": {"nl": {"Source": "test-secret", "Revision": 4}}}

    def test_bridge_and_subscription(self):
        Path(ex.STATE).write_text("role=bridge\n")
        self.base["routing"] = {"balancers": [{"tag": "test"}]}
        ex.save(ex.BASE, self.base)
        ex.save(ex.EXITS, self.exits)
        ex.save(ex.USERS_META, self.users)
        ex.save(ex.RESERVE, self.reserve)
        private = Path(ex.PP_ROOT) / "private"
        private.mkdir(parents=True)
        cfg = dict(domain="feed.example", host="192.0.2.1", port=8443, base="https://feed.example:8443", firewall=True)
        feed = dict(Account="alice", Source="secret", Revision=8)
        ex.save(str(private / "config.json"), cfg)
        ex.save(str(private / "alice.state"), feed)
        snap = json.loads(json.dumps(ex.recovery_export()))
        for path in [ex.BASE, ex.EXITS, ex.USERS_META, ex.RESERVE, private / "alice.state"]:
            os.remove(path)
        ex.recovery_apply(snap)
        ex.recovery_apply(snap, True)
        self.assertEqual(ex.load(ex.BASE), self.base)
        self.assertEqual(ex.load(ex.EXITS), self.exits)
        self.assertEqual(ex.load(ex.USERS_META), self.users)
        self.assertEqual(ex.load(ex.RESERVE), self.reserve)
        ex.reserve_timer.assert_called_once_with(True)
        self.assertEqual(ex.load(next(private.glob("*.state"))), feed)
        with self.assertRaises(SystemExit):
            ex.recovery_apply(snap, True)

    def test_exit(self):
        Path(ex.STATE).write_text("role=exit\nufw=from 192.0.2.1 to any port 8443 proto tcp\n"
                                  "ufw=from 192.0.2.2 to any port 8443 proto tcp\n")
        ex.save(ex.EXIT_CONF, self.base)
        Path(ex.CLOSED_DIR).mkdir()
        ex.save(os.path.join(ex.CLOSED_DIR, "00_base.json"), self.base)
        snap = ex.recovery_export()
        os.remove(ex.EXIT_CONF)
        os.remove(os.path.join(ex.CLOSED_DIR, "00_base.json"))
        ex.recovery_apply(snap)
        self.assertEqual(ex.load(ex.EXIT_CONF), self.base)
        self.assertEqual(ex.load(os.path.join(ex.CLOSED_DIR, "00_base.json")), self.base)
        ex.exit_allow.assert_called_once_with("192.0.2.2")
        Path(ex.STATE).write_text("role=exit\n")
        with self.assertRaises(SystemExit):
            ex.recovery_export()

    def test_validation_rollback(self):
        Path(ex.STATE).write_text("role=simple\n")
        ex.save(ex.BASE, self.base)
        snap = ex.recovery_export()
        ex.save(ex.BASE, {"original": True})
        self.run.return_value.returncode = 1
        with self.assertRaises(SystemExit):
            ex.recovery_apply(snap)
        self.assertEqual(ex.load(ex.BASE), {"original": True})
        Path(ex.STATE).write_text("role=bridge\n")
        with self.assertRaises(SystemExit):
            ex.recovery_apply(snap)


if __name__ == "__main__":
    unittest.main()
