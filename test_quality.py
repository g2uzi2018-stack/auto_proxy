"""Local regression tests. No live proxy or IP-service calls."""
from contextlib import closing, redirect_stdout
import io
import json
import sqlite3
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import build
import probe
import quality as q
from verify import example_profiles, fixture, local_node, run_core


class QualityTest(unittest.TestCase):
    def test_cached_template_and_node_only_sources(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            profiles = root / "profiles"
            profiles.mkdir()
            with closing(sqlite3.connect(root / "database.sqlite")) as db:
                db.execute("create table profiles(id,type,url)")
                db.executemany("insert into profiles values(?,'url',?)",
                               [(i, f"https://example.invalid/{i}") for i in range(1, 4)])
                db.commit()
            template = {"proxies": [{"name": "SG"}],
                        "proxy-groups": [{"name": "Proxies"}, {"name": "自动切换", "proxies": ["DIRECT"]}]}
            for i, rules in [(1, ["MATCH,DIRECT"]), (2, ["MATCH,Proxies"]), (3, None)]:
                doc = {**template, "rules": rules} if rules else template
                (profiles / f"{i}.yaml").write_text(q.dump(doc), encoding="utf-8")
            with patch.object(build, "HOME", root):
                sources, base = build.read_profiles()
            result = build.config(sources, base)
            self.assertEqual(result["rules"], ["MATCH,Proxies"])
            self.assertEqual(len(result["proxy-providers"]), 3)
            self.assertEqual(result["proxy-providers"]["来源1"]["url"], "https://example.invalid/2")
            self.assertEqual([g["type"] for g in result["proxy-groups"] if g["name"] == "自动切换"],
                             ["fallback"])

    def test_partial_lookup_keeps_country_and_risk(self):
        a = {"ip": "8.8.8.8", "location": {"country_code": "US"}, "risk": "unknown"}
        b = {"ip": "8.8.8.8", "cc": "JP", "type": "residential"}
        self.assertEqual(q.countries(probe.sample((a, b))), {"US", "JP"})
        a.update(location="unknown", risk={"is_datacenter": True})
        record = probe.sample((a, b))
        self.assertEqual(q.countries(record), {"JP"})
        self.assertEqual(q.classify(record, "JP"), "机房")

    def test_failed_write_cleans_up(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "out.yaml"
            path.write_bytes(b"old")
            with self.assertRaises(UnicodeEncodeError):
                q.atomic(path, "\ud800")
            with patch.object(Path, "replace", side_effect=PermissionError), self.assertRaises(PermissionError):
                q.atomic(path, "new")
            self.assertEqual(path.read_bytes(), b"old")
            self.assertEqual(list(path.parent.iterdir()), [path])

    def test_priorities_and_conflicts(self):
        items, records = [], {}
        cases = [("US", "residential", "US", False), ("JP-家宽", "residential", "JP", False),
                 ("SG-家宽", "cellular", "SG", True), ("SG-2", "residential", "SG", False),
                 ("SG-住宅", "business", "SG", False), ("SG-家庭", "residential", "SG", False),
                 ("JP-M", "business", "HK", False), ("US-N", "hosting", "JP", True)]
        for name, typ, cc, dc in cases:
            n = {"name": name}
            items.append((1, n))
            records[q.fingerprint(n)] = {"cc1": cc, "type": typ, "risk": {"is_datacenter": dc}}
        rows, skipped, _ = q.rank(items, {"checked": 10, "records": records}, {})
        self.assertEqual([(r[2], r[3]) for r in rows], [
            ("SG", "家宽"), ("SG", "住宅"), ("SG", "商业"), ("SG", "机房"),
            ("JP", "家宽"), ("JP", "机房"), ("US", "住宅")])
        self.assertEqual(skipped, [(1, "JP-M", "HK")])
        self.assertEqual(q.classify({"type": "residential", "split": True}, "家宽"), "未知")

    def test_expiry_and_no_measurements(self):
        n = {"name": "SG-test"}
        cache = {q.fingerprint(n): {"cc1": "SG", "at": 1, "type": "residential"}}
        for ts, expected in [(2, "住宅"), (q.AGE + 2, "未知")]:
            rows, _, _ = q.rank([(1, n)], {"checked": ts, "records": {}}, cache)
            self.assertEqual(rows[0][3], expected)
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(q, OUT=Path(tmp), STATE=Path(tmp) / "state.json"), \
                patch.object(q, "read_profiles", return_value=example_profiles()), \
                patch.object(q, "atomic") as write, self.assertRaisesRegex(ValueError, "不足一半"):
            q.run(batch={"checked": 12, "records": {}})
        write.assert_not_called()

    def test_file_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "profiles").mkdir()
            path = root / "profiles" / "42.yaml"
            with closing(sqlite3.connect(root / "database.sqlite")) as db:
                db.execute("create table profiles(id,type,label,url)")
                db.execute("insert into profiles values(42,'url','AP','https://example.invalid')")
                db.commit()
                with self.assertRaises(ValueError):
                    q.managed_file("AP", root)
                db.execute("update profiles set type='file',url=''")
                db.commit()
                path.write_text("proxies: [{name: other}]")
                with self.assertRaises(ValueError):
                    q.managed_file("AP", root)
                path.write_text("proxies: [{name: '[AP:JP] test'}]")
                self.assertEqual(q.managed_file("AP", root), path)

    @unittest.skipUnless(q.EXE.exists(), "需要独立 Mihomo 内核")
    def test_sync_with_fake_flclash(self):
        with tempfile.TemporaryDirectory() as tmp, redirect_stdout(io.StringIO()):
            root = Path(tmp)
            (root / "profiles").mkdir()
            path = root / "profiles" / "42.yaml"
            state = root / "state.json"
            source = root / "profiles" / "1.yaml"
            source.write_text("original subscription")
            with closing(sqlite3.connect(root / "database.sqlite")) as db:
                db.execute("create table profiles(id,type,label,url)")
                db.execute("insert into profiles values(42,'file','AutoProxy-demo','')")
                db.execute("insert into profiles values(1,'url','source','https://example.invalid')")
                db.commit()
            state.write_text(json.dumps({"label": "AutoProxy-demo"}))
            original = b"proxies: [{name: '[AP:SG] old'}]\r\n"
            path.write_bytes(original)
            nodes = [{"name": name, "type": "http", "server": "127.0.0.1", "port": 10001}
                     for name in ("JP-家宽", "SG-1")]
            profiles = ([("https://example.invalid", nodes)], {"rules": ["MATCH,Proxies"], "proxy-groups": []})
            batch = {"checked": 5, "records": {q.fingerprint(n): {"cc1": n["name"][:2],
                     "type": "residential"} for n in nodes}}
            with patch.multiple(q, HOME=root, OUT=root, STATE=state, IMPORT=root / "import.yaml",
                                REPORT=root / "report.md"), patch.object(q, "read_profiles", return_value=profiles):
                q.run(apply=True, batch=batch)
                changed = path.read_bytes()
                self.assertTrue(q.yaml.safe_load(changed)["proxies"][0]["name"].startswith("[AP:SG]"))
                self.assertEqual((root / "上次节点备份.yaml").read_bytes(), original)
                self.assertEqual(source.read_text(), "original subscription")
                with self.assertRaises(ValueError):
                    q.run(apply=True, batch={"checked": 6, "records": {}})
                self.assertEqual(changed, path.read_bytes())
                self.assertNotIn("example.invalid", (root / "import.yaml").read_text("utf-8"))

    @unittest.skipUnless(q.EXE.exists(), "需要独立 Mihomo 内核")
    def test_live_reload(self):
        # Emulate FlClash's custom import: one inline set becomes a local file.
        sources, base = example_profiles()
        payload = [{"name": f"[AP:{cc}] node-{i}"} for i, cc in enumerate(["SG", "SG", "JP", "US"])]
        doc = q.profile(sources, base, "AutoProxy-demo", payload)
        payload = next(iter(doc["proxy-providers"].values()))["payload"]
        self.assertNotIn("url", next(iter(doc["proxy-providers"].values())))
        with fixture() as server:
            nodes = [local_node(n["name"], server) for n in payload]
            with run_core(doc, [nodes], False) as api:
                result = api()
                self.assertEqual(result["自动切换"]["all"], [n["name"] for n in nodes])
                for cc in q.COUNTRIES:
                    expected = [n["name"] for n in nodes if n["name"].startswith(f"[AP:{cc}]")]
                    if expected:
                        self.assertEqual(result[cc]["all"], expected)
                path = api.folder / "source0.yaml"
                for _ in range(2):
                    nodes[0], nodes[1] = nodes[1], nodes[0]
                    q.atomic(path, q.dump({"proxies": nodes}))
                    end = time.monotonic() + 6
                    while api()["自动切换"]["now"] != nodes[0]["name"]:
                        if time.monotonic() > end:
                            self.fail("内核没有重新读取代理集合")
                        time.sleep(0.15)


if __name__ == "__main__":
    unittest.main()
