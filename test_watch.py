"""离线验证联合监测的接管范围、连续故障判断和切换结果。"""
from contextlib import closing, nullcontext
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

import agx_watch as watch
import probe
import quality as q


class ServiceWatchTest(unittest.TestCase):
    proxy = "socks5://127.0.0.1:7890"

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        (self.home / "profiles").mkdir()
        self.path = self.home / "profiles" / "42.yaml"
        self.nodes = [{"name": "[AP:SG] " + n} for n in "ABCD"]
        self.path.write_text(q.dump({"proxies": self.nodes}), encoding="utf-8")
        self.before = self.path.read_bytes()
        with closing(sqlite3.connect(self.home / "database.sqlite")) as db:
            db.execute("create table profiles(id,type,label,url,selected_map)")
            db.execute("insert into profiles values(42,'file','demo','','{}')")
            db.execute("insert into profiles values(43,'custom','policy','','{}')")
            db.commit()
        prefs = {"flutter.config": json.dumps({"currentProfileId": 43})}
        (self.home / "shared_preferences.json").write_text(json.dumps(prefs), encoding="utf-8")
        config = {"mode": "rule", "mixed-port": 7890, "proxy-groups": [
            {"name": "Proxies", "proxies": ["自动切换", "SG"]},
            {"name": "自动切换", "type": "fallback", "use": ["demo"]}]}
        (self.home / "config.yaml").write_text(q.dump(config), encoding="utf-8")
        self.backup = self.home / "AGX切换前备份.yaml"

    def test_manual_and_wrong_profile_stay_idle(self):
        self.assertTrue(watch.managed_mode("demo", self.proxy, self.home))
        self.assertFalse(watch.managed_mode("other", self.proxy, self.home))
        self.assertFalse(watch.managed_mode("demo", "http://127.0.0.1:8888", self.home))
        with closing(sqlite3.connect(self.home / "database.sqlite")) as db:
            for selected in ({"Proxies": "SG"}, {"自动切换": "A"}, {"OpenAI": "JP"}):
                db.execute("update profiles set selected_map=? where id=43", (json.dumps(selected),))
                db.commit()
                self.assertFalse(watch.managed_mode("demo", self.proxy, self.home))

    def run_rounds(self, rounds, results, ai_bad=(), agx_bad=()):
        """每次周期等待代表本轮完成，短暂的文件加载等待不计入轮数。"""
        history, logs = [], []

        def tick(seconds):
            if seconds == 0.5:
                return
            self.assertGreater(seconds, 0)
            self.assertLessEqual(seconds, 60)
            history.append(self.path.read_bytes())
            if len(history) == rounds:
                raise KeyboardInterrupt

        with patch.object(q, "OUT", self.home), patch.object(q, "HOME", self.home), \
                patch.object(watch, "import_label", return_value="demo"), \
                patch.object(probe, "proxy_ready", return_value=True), \
                patch.object(watch, "service_failure", side_effect=results), \
                patch.object(probe, "isolated", return_value=nullcontext(["B", "C", "D"])), \
                patch.object(probe, "reach", side_effect=lambda url, *a, **kw: url not in agx_bad), \
                patch.object(probe, "ai_failure", side_effect=lambda url, ctx: "TLS" if url in ai_bad else ""), \
                self.assertRaises(KeyboardInterrupt):
            watch.watch_services("agx.invalid", 6022, self.proxy, home=self.home,
                                 log=logs.append, sleep=tick)
        self.assertFalse(any("StopIteration" in line for line in logs))
        return history, logs

    def test_three_rounds_and_verified_replacement(self):
        history, logs = self.run_rounds(7, ["TLS", "TLS", "", "TLS", "TLS", "TLS", "TLS", "", ""],
                                        ai_bad={"B"}, agx_bad={"C"})
        self.assertEqual(history[:5], [self.before] * 5)
        self.assertEqual(q.yaml.safe_load(history[5])["proxies"], self.nodes[3:] + self.nodes[:3])
        self.assertEqual(history[6], history[5])
        self.assertEqual(self.backup.read_bytes(), self.before)
        self.assertIn("切换后 AI 和 AGX 均在线", logs)

    def test_recovered_before_write_or_no_replacement(self):
        _, logs = self.run_rounds(3, ["AGX"] * 3 + [""])
        self.assertIn("原线路已恢复，保留原顺序", logs)
        _, logs = self.run_rounds(3, ["TLS"] * 3, ai_bad={"B", "C", "D"})
        self.assertTrue(any("无同时通过" in s for s in logs))
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertFalse(self.backup.exists())

    def test_manual_change_during_probe(self):
        with closing(sqlite3.connect(self.home / "database.sqlite")) as db:
            db.execute("update profiles set selected_map=? where id=43", ('{"Proxies":"SG"}',))
            db.commit()
        with self.assertRaisesRegex(ValueError, "已退出自动配置"):
            watch.save_order("demo", self.home, self.path, self.before, self.nodes[::-1], self.proxy)
        self.assertEqual(self.path.read_bytes(), self.before)
        self.assertFalse(self.backup.exists())


if __name__ == "__main__":
    unittest.main()
