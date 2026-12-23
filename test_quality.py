"""Local regression tests. No live proxy or IP-service calls."""
from contextlib import closing, redirect_stdout
import io
import json
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import patch

import build
import agx_watch
import probe
import quality as q
from verify import example_profiles, fixture, local_node, run_core


def fake_proxy(kind):
    """接受一次连接并返回 SSH 欢迎行的本地代理，用于测试 reach。"""
    def exact(conn, count):
        data = b""
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if not chunk:
                raise OSError("closed")
            data += chunk
        return data

    server = socket.socket()
    server.bind(("127.0.0.1", 0))
    server.listen(1)
    port = server.getsockname()[1]

    def serve():
        try:
            conn, _ = server.accept()
        except OSError:
            return
        with conn:
            conn.settimeout(3)
            if kind == "http":
                head = b""
                while b"\r\n\r\n" not in head:
                    chunk = conn.recv(1024)
                    if not chunk:
                        return
                    head += chunk
                conn.sendall(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            else:
                if exact(conn, 3) != b"\x05\x01\x00":
                    return
                conn.sendall(b"\x05\x00")
                head = exact(conn, 4)
                if head[3] == 1:
                    exact(conn, 4 + 2)
                elif head[3] == 3:
                    exact(conn, exact(conn, 1)[0] + 2)
                elif head[3] == 4:
                    exact(conn, 16 + 2)
                else:
                    return
                conn.sendall(b"\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00")
            conn.sendall(b"SSH-2.0-test\r\n")

    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    return server, port, thread


class QualityTest(unittest.TestCase):
    def test_ai_tls_requires_all_hosts(self):
        proxy = "http://127.0.0.1:12345"
        with patch.object(socket, "create_connection"), patch.object(probe, "_tunnel"), \
                patch.object(probe.ssl, "create_default_context") as factory:
            context = factory.return_value
            self.assertEqual(probe.ai_failure(proxy, context), "")
            self.assertEqual([c.kwargs["server_hostname"] for c in context.wrap_socket.call_args_list],
                             ["chatgpt.com", "accounts.google.com", "daily-cloudcode-pa.googleapis.com"])
            context.wrap_socket.side_effect = [context, probe.ssl.SSLEOFError("private detail")]
            self.assertEqual(probe.ai_failure(proxy, context), "accounts.google.com SSLEOFError")
            context.wrap_socket.side_effect = TimeoutError
            self.assertEqual(probe.ai_failure(proxy, context), "chatgpt.com TimeoutError")

    def test_ai_and_agx_intersection(self):
        items = [(1, {"name": name}) for name in ("SG-1", "SG-2", "JP-1", "US-1", "SG-3")]
        keys = [q.fingerprint(n) for _, n in items]
        batch = {"checked": 10, "records": {k: {"cc1": n["name"][:2]} for k, (_, n) in zip(keys, items)},
                 "agx": {k: k != keys[1] for k in keys},
                 "ai": {keys[0]: "chatgpt.com SSLEOFError", keys[1]: "", keys[2]: "", keys[4]: ""}}
        rows, excluded, _ = q.rank(items, batch, {}, require_agx=True, require_ai=True)
        self.assertEqual([r[2] for r in rows], ["SG", "JP"])
        self.assertEqual([name for _, name, _ in excluded], ["SG-1", "SG-2", "US-1"])
        self.assertEqual(len(q.rank(items, batch, {}, require_ai=True)[0]), 3)
        self.assertEqual(len(q.rank(items, batch, {})[0]), 5)

    def test_ai_no_confirmed_survivor_preserves_files(self):
        nodes = [{"name": "SG-1"}, {"name": "SG-2"}]
        keys = [q.fingerprint(n) for n in nodes]
        batch = {"checked": 10, "records": {keys[0]: {"cc1": "SG"}},
                 "ai": {keys[0]: "chatgpt.com SSLEOFError"}}
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
                q, OUT=Path(tmp), STATE=Path(tmp) / "state.json",
                IMPORT=Path(tmp) / "import.yaml", REPORT=Path(tmp) / "report.md"), \
                patch.object(q, "read_profiles", return_value=([("https://example.invalid", nodes)], {})), \
                patch.object(q, "managed_file", return_value=Path(tmp) / "managed.yaml") as managed:
            q.STATE.write_bytes(b'{"label":"demo"}')
            q.IMPORT.write_bytes(b"original")
            managed.return_value.write_bytes(b"previous")
            for msg in ("没有同时通过", "没有确认过的目标出口"):
                with self.assertRaisesRegex(ValueError, msg):
                    q.run(apply=True, batch=batch, require_ai=True)
                self.assertIn("chatgpt.com SSLEOFError", q.REPORT.read_text("utf-8"))
                self.assertEqual(q.IMPORT.read_bytes(), b"original")
                self.assertEqual(q.STATE.read_bytes(), b'{"label":"demo"}')
                self.assertEqual(managed.return_value.read_bytes(), b"previous")
                batch["ai"][keys[1]] = ""  # 仅出口未知的节点通过，不得借用被排除节点的确认结果。

    def test_agx_config_and_reach(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "config.ini"
            path.write_text("[agx]\nhost = agx.example\nport = 6022\n"
                            "proxy = socks5://127.0.0.1:1080\n", encoding="utf-8")
            self.assertEqual(probe.agx_config(tmp), ("agx.example", 6022, "socks5://127.0.0.1:1080"))
            (Path(tmp) / "config.ini").write_text("[other]\nhost = x\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                probe.agx_config(tmp)

        for kind, scheme in (("http", "http"), ("socks5", "socks5")):
            server, port, thread = fake_proxy(kind)
            try:
                self.assertTrue(probe.reach("%s://127.0.0.1:%d" % (scheme, port),
                                            "agx.example", 6022, 3, b"SSH-"))
            finally:
                server.close()
                thread.join(timeout=3)
        # 直连端口无 SSH 欢迎行，或没有监听，均视为不可达。
        self.assertFalse(probe.reach(None, "127.0.0.1", port, 1, b"SSH-"))

    def test_watch_update(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "profiles").mkdir()
            path = root / "profiles" / "42.yaml"
            with closing(sqlite3.connect(root / "database.sqlite")) as db:
                db.execute("create table profiles(id,type,label,url)")
                db.execute("insert into profiles values(42,'file','AutoProxy-demo','')")
                db.commit()
            nodes = [{"name": "[AP:SG] " + name} for name in ("A", "B", "C")]
            path.write_text(q.dump({"proxies": nodes}), encoding="utf-8")
            reach = {probe.fingerprint(nodes[0]): True, probe.fingerprint(nodes[1]): False,
                     probe.fingerprint(nodes[2]): True}
            with patch.multiple(q, OUT=root), patch.object(probe, "check_nodes", return_value=reach):
                wrote, count = agx_watch.update("AutoProxy-demo", "agx.invalid", 6022,
                                                home=root, log=lambda *a: None)
                self.assertTrue(wrote)
                self.assertEqual(count, 2)
                self.assertEqual([n["name"] for n in q.yaml.safe_load(path.read_text())["proxies"]],
                                 ["[AP:SG] C", "[AP:SG] A", "[AP:SG] B"])
                self.assertEqual([n["name"] for n in q.yaml.safe_load(
                    (root / "AGX切换前备份.yaml").read_text())["proxies"]],
                                 ["[AP:SG] A", "[AP:SG] B", "[AP:SG] C"])
                # 当前首节点可达时轮换到下一个可达节点，避免停在旧连接上。
                reach = {probe.fingerprint(n): True for n in nodes}
                with patch.object(probe, "check_nodes", return_value=reach):
                    agx_watch.update("AutoProxy-demo", "agx.invalid", 6022,
                                     home=root, log=lambda *a: None)
                self.assertEqual([n["name"] for n in q.yaml.safe_load(path.read_text())["proxies"]],
                                 ["[AP:SG] A", "[AP:SG] B", "[AP:SG] C"])

    def test_agx_ranking_filter(self):
        items, records, reach = [], {}, {}
        for name in ("SG-家宽", "JP-住宅", "US-2"):
            n = {"name": name}
            items.append((1, n))
            records[q.fingerprint(n)] = {"cc1": name[:2], "type": "residential"}
            reach[q.fingerprint(n)] = name != "JP-住宅"
        rows, skipped, _ = q.rank(items, {"checked": 10, "records": records, "agx": reach}, {}, True)
        self.assertEqual([r[1]["name"] for r in rows],
                         ["[AP:SG] [家宽] [1] SG-家宽", "[AP:US] [住宅] [1] US-2"])
        self.assertEqual(skipped, [(1, "JP-住宅", "AGX 不可达")])
        # 启用 AGX 时未确认出口的候选也排除。
        no_country = {"name": "SG-3"}
        items.append((1, no_country))
        rows, skipped, _ = q.rank(items, {"checked": 10, "records": records,
                                          "agx": {**reach, q.fingerprint(no_country): True}},
                                  {}, True)
        self.assertEqual([r[1]["name"] for r in rows],
                         ["[AP:SG] [家宽] [1] SG-家宽", "[AP:US] [住宅] [1] US-2"])
        self.assertIn((1, "SG-3", "出口未确认"), skipped)
        # 未启用新选项时行为不变。
        rows, skipped, _ = q.rank(items, {"checked": 10, "records": records}, {})
        self.assertEqual(len(rows), 4)
        self.assertEqual(skipped, [])

    def test_agx_reachable_keeps_rank_order(self):
        nodes = [{"name": name} for name in ("a", "b", "c")]
        reach = {probe.fingerprint(node): node["name"] != "b" for node in nodes}
        # 已可达时按原顺序，无非必要重排。
        self.assertEqual(agx_watch.reorder(nodes, reach), [nodes[0], nodes[2], nodes[1]])
        # 当前首节点探测仍可达，说明旧连接坏了，轮换首位强制切走。
        self.assertEqual(agx_watch.reorder(nodes, reach, True), [nodes[2], nodes[0], nodes[1]])
        self.assertEqual(agx_watch.reorder(nodes[:1], reach, True), nodes[:1])

    @unittest.skipUnless(q.EXE.exists(), "需要独立 Mihomo 内核")
    def test_check_nodes_through_core(self):
        # 普通节点（会返回 HTTP 204，而不是 SSH 欢迎行）判为不通。
        with fixture() as server:
            node = local_node("SG-家宽", server)
            self.assertFalse(probe.check_nodes([node], "agx.example", 6022)[probe.fingerprint(node)])
        # 能建立隧道并返回 SSH 欢迎行的节点判为可达。
        server, port, thread = fake_proxy("http")
        try:
            node = {"name": "relay", "type": "http", "server": "127.0.0.1", "port": port}
            self.assertTrue(probe.check_nodes([node], "agx.example", 6022,
                                              3)[probe.fingerprint(node)])
        finally:
            server.close()
            thread.join(timeout=3)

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

    def test_agx_cycle_confirms_failure_and_rotates_once(self):
        calls, rotates = [], []
        results = [False, True, False, False, False, False]
        def fake_reach(*args, **kwargs):
            return results.pop(0)
        def fake_update(label, host, port, timeout=5, home=None, log=print, rotate=True):
            calls.append("update")
            rotates.append(rotate)
            return True, 1
        with patch.object(probe, "proxy_ready", return_value=True), \
                patch.object(probe, "reach", side_effect=fake_reach), \
                patch.object(agx_watch, "import_label", return_value="demo"), \
                patch.object(agx_watch, "update", side_effect=fake_update):
            # 第一次探测失败、确认重试成功时不切换。
            self.assertTrue(agx_watch.cycle("agx.example", 6022, "socks5://127.0.0.1:7890",
                                            tries=2, delay=0, log=lambda m: None,
                                            sleep=lambda s: None))
            self.assertEqual(calls, [])
            # 连续两次失败才切换；切换后等待重试仍失败可报告。
            with self.assertRaisesRegex(ValueError, "仍无法"):
                agx_watch.cycle("agx.example", 6022, "socks5://127.0.0.1:7890",
                                tries=2, delay=0, wait=0, log=lambda m: None,
                                sleep=lambda s: None)
            self.assertEqual(calls, ["update"])
            # 没有本地代理时仍重排，但不轮换首位，也无法验证线路，返回离线。
            self.assertFalse(agx_watch.cycle("agx.example", 6022, None, tries=2, delay=0,
                                             log=lambda m: None, sleep=lambda s: None))
            self.assertEqual(calls, ["update", "update"])
            self.assertEqual(rotates, [True, False])

    def test_agx_watch_retries_after_update_failure(self):
        upd = []

        def update(label, host, port, timeout=5, home=None, log=print, rotate=True):
            upd.append(label)
            if len(upd) == 1:
                raise ValueError("第一次探测全部节点不可达")
            return True, 1

        ticks = [0]

        def sleep(seconds):
            if seconds != 60:
                return
            ticks[0] += 1
            if ticks[0] == 3:
                raise KeyboardInterrupt

        with patch.object(probe, "proxy_ready", return_value=True), \
                patch.object(agx_watch, "online", return_value=False), \
                patch.object(agx_watch, "import_label", return_value="demo"), \
                patch.object(agx_watch, "update", side_effect=update), \
                patch.object(agx_watch, "wait_online", side_effect=lambda *a, **k: None):
            with self.assertRaises(KeyboardInterrupt):
                agx_watch.watch("agx.example", 6022, "socks5://127.0.0.1:7890", 60,
                                log=lambda m: None, sleep=sleep)
        # 第一次 update 抛错不算已切换，下一轮重试；写入成功后同一失联不再重复。
        self.assertEqual(len(upd), 2)

    def test_agx_watch_clears_switched_after_confirmed_recovery(self):
        upd = []

        def update(*a, **k):
            upd.append(1)
            return True, 1

        online = [False, False]
        def fake_online(*a, **k):
            return online.pop(0) if online else False

        ticks = [0]
        def sleep(seconds):
            if seconds == 60:
                ticks[0] += 1
                if ticks[0] == 2:
                    raise KeyboardInterrupt

        with patch.object(probe, "proxy_ready", return_value=True), \
                patch.object(agx_watch, "online", side_effect=fake_online), \
                patch.object(agx_watch, "import_label", return_value="demo"), \
                patch.object(agx_watch, "update", side_effect=update), \
                patch.object(agx_watch, "wait_online", return_value=True):
            with self.assertRaises(KeyboardInterrupt):
                agx_watch.watch("agx.example", 6022, "socks5://127.0.0.1:7890", 60,
                                log=lambda m: None, sleep=sleep)
        # wait_online 确认恢复后清除已切换标记，再次失联应能再次切换。
        self.assertEqual(len(upd), 2)

    def test_ssh_banner_requires_complete_line(self):
        class Sock:
            def __init__(self, data):
                self.data = data
                self.pos = 0
            def recv(self, n):
                chunk = self.data[self.pos:self.pos + n]
                self.pos += len(chunk)
                return chunk
        self.assertFalse(probe._expect(Sock(b"SSH-"), b"SSH-"))
        self.assertTrue(probe._expect(Sock(b"SSH-2.0-test\r\n"), b"SSH-"))
        self.assertFalse(probe._expect(Sock(b"HTTP-1.1\r\n"), b"SSH-"))

    def test_agx_all_unreachable_writes_failure_report_only(self):
        profiles = ([("https://example.invalid", [{"name": "SG-家宽"}, {"name": "JP-家宽"}])],
                    {"proxy-groups": [{"name": "Proxies", "proxies": ["SG"]}], "rules": ["MATCH,Proxies"]})
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
                q, OUT=Path(tmp), STATE=Path(tmp) / "state.json",
                IMPORT=Path(tmp) / "import.yaml", REPORT=Path(tmp) / "report.md"), \
                patch.object(q, "read_profiles", return_value=profiles), \
                patch.object(q, "validate") as validate:
            nodes = [{"name": "SG-家宽"}, {"name": "JP-家宽"}]
            batch = {"checked": 10, "records": {q.fingerprint(n): {"cc1": "SG"} for n in nodes},
                     "agx": {q.fingerprint(n): False for n in nodes}}
            with self.assertRaisesRegex(ValueError, "没有能连通 AGX"):
                q.run(batch=batch, require_agx=True)
            validate.assert_not_called()
            self.assertTrue(q.REPORT.exists())
            report = q.REPORT.read_text(encoding="utf-8")
            self.assertIn("本轮未采用任何节点", report)
            self.assertIn("AGX 不可达", report)
            self.assertFalse(q.IMPORT.exists())
            self.assertFalse(q.STATE.exists())

    def test_agx_failure_report_and_no_address(self):
        profiles = ([("https://example.invalid", [{"name": "SG-a"}, {"name": "JP-b"}])],
                    {"proxy-groups": [], "rules": []})
        with tempfile.TemporaryDirectory() as tmp, patch.multiple(
                q, OUT=Path(tmp), STATE=Path(tmp) / "state.json",
                IMPORT=Path(tmp) / "import.yaml", REPORT=Path(tmp) / "report.md"), \
                patch.object(q, "read_profiles", return_value=profiles), \
                patch.object(q, "agx_config", return_value=("secret-host.invalid", 6022, None)), \
                patch.object(q, "scan", return_value={"checked": 10, "records": {}, "agx": {}}), \
                patch.object(q, "validate") as validate:
            with self.assertRaisesRegex(ValueError, "不足一半"):
                q.run(require_agx=True)
            validate.assert_not_called()
            self.assertTrue(q.REPORT.exists())
            report = q.REPORT.read_text(encoding="utf-8")
            self.assertIn("本轮未采用任何节点", report)
            self.assertNotIn("secret-host.invalid", report)
            self.assertFalse(q.IMPORT.exists())
            self.assertFalse(q.STATE.exists())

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
