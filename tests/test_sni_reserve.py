"""SNI reserve: real temporary JSON files and simulated TLS, Xray and systemd."""
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch, Mock

loader = importlib.machinery.SourceFileLoader("exitctl", str(Path(__file__).resolve().parents[1] / "exitctl"))
ex = importlib.util.module_from_spec(importlib.util.spec_from_loader("exitctl", loader))
loader.exec_module(ex)
publish = ex.reserve_publish
timer = ex.reserve_timer
names = ["first.example", "second.example", "third.example"]


class Monitor(unittest.TestCase):
    def test_metrics_and_alerts(self):
        st = dict(installed=True, mode="exit", xray={"active": False}, egress={},
                  capabilities={"exit": True}, sni=names[0], memory=dict(total=100, available=10),
                  disk=dict(total=100, free=3))
        state = dict(names=names, pending=True, links={"nl": "private-token"})
        with patch.object(ex, "status_report", return_value=st), \
                patch.object(ex, "cpu_sample", side_effect=[(100, 50), (200, 80)]), \
                patch.object(ex, "load", return_value=state), \
                patch.object(ex, "run_text", return_value="inactive"), \
                patch.object(ex, "cert_report", side_effect=lambda n: dict(ok=n != names[2], days_left=100)):
            report = ex.health_report()
        self.assertEqual(report["metrics"], dict(cpu=70, ram=90, disk=97))
        self.assertEqual(len(report["problems"]), 2)
        self.assertEqual(len(report["warnings"]), 4)
        self.assertEqual(report["reserve"]["linked"], 1)
        self.assertFalse(report["reserve"]["candidates"][1]["ok"])
        self.assertNotIn("private-token", json.dumps(report))

    def test_missing_counters(self):
        self.assertIsNone(ex.used_percent(0, 0))
        with patch.object(ex, "read_file", return_value=None):
            self.assertIsNone(ex.cpu_sample())
        with patch.object(ex, "read_file", return_value="cpu 1 2 3 4 5 6 7 8 9 10"):
            self.assertEqual(ex.cpu_sample(), (36, 9))


class Reserve(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for key in ["BASE", "EXIT_CONF", "EXITS", "RESERVE", "STATE", "USERS_META"]:
            setattr(ex, key, os.path.join(tmp.name, key))
        ex.CONF_DIR = tmp.name
        ex.NO_RESTART = False
        ex.reserve_timer = Mock()
        ex.reserve_ok = Mock(return_value=True)
        ex.reserve_publish = Mock()
        ex.restart_xray = Mock()
        ex.live_ok = Mock(return_value=False)
        self.rs = {"dest": names[0] + ":443", "serverNames": [names[0]], "privateKey": "private"}
        self.config = {"inbounds": [{"tag": "in", "streamSettings": {"realitySettings": self.rs}}]}
        ex.save(ex.EXIT_CONF, self.config)
        ex.save(ex.STATE, {})
        self.run_cmd = patch.object(ex.subprocess, "run", return_value=Mock(returncode=0, stdout="", stderr="")).start()
        self.addCleanup(patch.stopall)
        self.dispatch("enable", *names)

    def dispatch(self, *args):
        return ex.reserve_dispatch(list(args), ex.load(ex.RESERVE, {}))

    def test_threshold_skip_cooldown(self):
        ex.reserve_ok.side_effect = lambda name: name == names[2]
        self.dispatch("tick")
        ex.restart_xray.assert_not_called()
        self.dispatch("tick")
        self.assertEqual(ex.current_sni(ex.reserve_local()[2]), names[2])
        ex.reserve_publish.assert_called_once()
        ex.reserve_ok.side_effect = lambda name: name == names[0]
        self.dispatch("tick")
        self.dispatch("tick")
        ex.restart_xray.assert_called_once()
        self.assertEqual(ex.reserve_local()[2]["privateKey"], "private")

    def test_reset_and_total_outage(self):
        ex.reserve_ok.side_effect = [False, True, False, False, False, False]
        for _ in range(3):
            self.dispatch("tick")
        with self.assertRaises(SystemExit):
            self.dispatch("tick")
        self.assertEqual(ex.load(ex.EXIT_CONF), self.config)
        ex.restart_xray.assert_not_called()
        ex.reserve_publish.assert_not_called()

    def test_post_check_rollback(self):
        ex.reserve_ok.side_effect = [False, False, True, False]
        self.dispatch("tick")
        with self.assertRaises(SystemExit):
            self.dispatch("tick")
        self.assertEqual(ex.load(ex.EXIT_CONF), self.config)
        self.assertEqual(ex.restart_xray.call_count, 2)
        ex.reserve_publish.assert_not_called()
        ex.reserve_ok.side_effect = lambda name: name != names[0]
        self.dispatch("tick")
        self.assertEqual(ex.current_sni(ex.reserve_local()[2]), names[2])

    def test_restart_rollback(self):
        ex.reserve_ok.side_effect = [False, False, True]
        ex.restart_xray.side_effect = [SystemExit(1), None]
        self.dispatch("tick")
        with self.assertRaises(SystemExit):
            self.dispatch("tick")
        self.assertEqual(ex.load(ex.EXIT_CONF), self.config)
        self.assertEqual(ex.restart_xray.call_count, 2)
        ex.reserve_publish.assert_not_called()

    def test_pp_retry_without_second_restart(self):
        ex.reserve_ok.side_effect = [False, False, True, True, True]
        ex.reserve_publish.side_effect = [OSError(), None]
        self.dispatch("tick")
        with self.assertRaises(SystemExit):
            self.dispatch("tick")
        self.assertTrue(ex.load(ex.RESERVE)["pending"])
        self.dispatch("tick")
        self.assertNotIn("pending", ex.load(ex.RESERVE))
        self.assertEqual(ex.reserve_publish.call_count, 2)
        ex.restart_xray.assert_called_once()

    def test_bridge(self):
        os.remove(ex.EXIT_CONF)
        self.config["routing"] = {"rules": []}
        ex.save(ex.BASE, self.config)
        link = "vless://test@192.0.2.1:443?security=reality&pbk=key&sni=" + names[0]
        ex.save(ex.EXITS, {"outbounds": [ex.parse_vless(link, "nl")]})
        profile = {"Source": "secret", "Revision": 1, "Link": link}
        ex.reserve_fetch = Mock(return_value=profile)
        with patch("sys.stdin", io.StringIO("secret\n")):
            self.dispatch("follow", "nl")
        ex.reserve_fetch.return_value = dict(profile, Revision=2, Link=link.replace(names[0], names[1]))
        self.dispatch("tick")
        self.assertEqual(ex.load(ex.EXITS)["outbounds"][0]["streamSettings"]["realitySettings"]["serverName"], names[1])
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.dispatch("status")
        self.assertEqual(json.loads(out.getvalue())["links"], ["nl"])
        self.assertNotIn("secret", out.getvalue())
        for wrong in [link.replace("key", "changed"), link.replace("192", "193")]:
            ex.reserve_fetch.return_value = dict(profile, Revision=3, Link=wrong)
            with self.assertRaises(SystemExit):
                self.dispatch("tick")
        self.assertEqual(ex.load(ex.RESERVE)["links"]["nl"]["Revision"], 2)
        self.dispatch("unfollow", "nl")
        self.assertEqual(ex.load(ex.RESERVE)["links"], {})

    def test_duplicate(self):
        with self.assertRaises(SystemExit):
            self.dispatch("enable", names[0], names[0], names[2])

    def test_ui_checks_and_history(self):
        ex.reserve_ok.side_effect = lambda name: name != names[1]
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.dispatch("check", "--json")
        status = json.loads(out.getvalue())
        self.assertEqual(status["active"], names[0])
        self.assertFalse(status["checks"][names[1]]["ok"])
        self.assertEqual(status["history"][0]["event"], "enable")
        ex.restart_xray.assert_not_called()
        for i in range(50):
            ex.reserve_event(status, "test", name=str(i))
        self.assertEqual(len(status["history"]), 40)
        self.assertEqual(status["history"][0]["name"], "10")

    def test_publisher_reports_partial_failure(self):
        private = Path(ex.CONF_DIR) / "private"
        private.mkdir()
        (private / "config.json").write_text("{}")
        with patch.object(ex, "PP_ROOT", ex.CONF_DIR):
            (private / "sync.json").write_text('{"failed":["@exit"]}')
            with self.assertRaises(RuntimeError):
                publish()
            self.assertEqual(self.run_cmd.call_args.args[0][-1], "sync")
            (private / "sync.json").write_text('{"failed":[]}')
            publish()

    def test_timer(self):
        with patch("builtins.open", unittest.mock.mock_open()) as files, patch.object(ex.os.path, "isfile", return_value=True):
            timer(True)
            content = "".join(c.args[0] for c in files().write.call_args_list)
            self.assertIn("exitctl sni reserve tick", content)
            self.assertIn("OnUnitInactiveSec=60s", content)
            self.assertIn("enable", self.run_cmd.call_args.args[0])
            timer(False)
            self.assertIn("disable", self.run_cmd.call_args.args[0])

    def test_bridge_failure_keeps_revision(self):
        os.remove(ex.EXIT_CONF)
        ex.save(ex.BASE, self.config)
        link = "vless://test@192.0.2.1:443?security=reality&pbk=key&sni=" + names[0]
        original = {"outbounds": [ex.parse_vless(link, "nl")]}
        ex.save(ex.EXITS, original)
        profile = {"Source": "secret", "Revision": 1, "Link": link}
        ex.save(ex.RESERVE, {"links": {"nl": profile}})
        ex.reserve_fetch = Mock(return_value=dict(profile, Revision=2, Link=link.replace(names[0], names[1])))
        ex.restart_xray.side_effect = [SystemExit(1), None]
        with self.assertRaises(SystemExit):
            self.dispatch("tick")
        self.assertEqual(ex.restart_xray.call_count, 2)
        self.assertEqual(ex.load(ex.EXITS), original)
        self.assertEqual(ex.load(ex.RESERVE)["links"]["nl"], profile)


if __name__ == "__main__":
    unittest.main()
