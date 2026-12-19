"""Exercise provider sorting and failover with synthetic subscriptions on loopback."""
from contextlib import contextmanager, ExitStack
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import secrets
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

from build import AUTO, COUNTRIES, OUT, Path, config, yaml
from probe import EXE, EXE_HASH


class FakeProxy(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_CONNECT(self):
        # Answer the tunneled HTTP request here. No upstream socket is opened.
        self.send_response_only(200)
        self.end_headers()
        while self.rfile.readline(8192) not in (b"\r\n", b"\n", b""):
            pass
        self.do_HEAD()

    def do_HEAD(self):
        self.server.checked = True
        self.send_response(204 if self.server.alive else 503)
        self.send_header("Content-Length", "0")
        self.send_header("Connection", "close")
        self.end_headers()

    do_GET = do_HEAD


@contextmanager
def fixture():
    with ThreadingHTTPServer(("127.0.0.1", 0), FakeProxy) as server:
        server.alive = True
        server.checked = False
        thread = threading.Thread(target=server.serve_forever, args=(0.05,), daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.shutdown()
            thread.join()


def local_node(name, server):
    return dict(name=name, type="http", server="127.0.0.1", port=server.server_port)


def example_profiles():
    names = [
        ["US-住宅", "JP-家宽", "HK-1"],
        ["SG-机房", "JP-住宅", "US-2"],
        ["SG-住宅", "日本-机房", "US-住宅"],
        ["SG-家宽", "JP-2", "美国-机房"],
    ]
    sources = [(f"https://example.invalid/{i}", [{"name": n} for n in pool])
               for i, pool in enumerate(names)]
    base = {"proxy-groups": [
        {"name": "Proxies", "proxies": ["SG"]},
        {"name": "Streaming", "proxies": ["DIRECT", "Proxies"]},
        {"name": "Final", "proxies": ["Proxies", "DIRECT"]}],
        "rules": ["DOMAIN,example.invalid,Streaming", "MATCH,Final"]}
    return sources, base


@contextmanager
def run_core(doc, pools, test_health):
    if sha256(EXE.read_bytes()).hexdigest() != EXE_HASH:
        raise RuntimeError("Mihomo SHA-256 校验失败")
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        folder = Path(tmp)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            addr = f"127.0.0.1:{s.getsockname()[1]}"
        token = secrets.token_hex(24)
        url = "http://127.0.0.1:1/check"
        doc.update({"external-controller": addr, "secret": token, "log-level": "warning",
                    "mode": "rule", "geo-auto-update": False})
        for index, provider in enumerate(doc["proxy-providers"].values()):
            for key in ("url", "interval", "payload"):
                provider.pop(key, None)
            path = f"source{index}.yaml"
            provider.update({"type": "file", "path": path})
            provider["health-check"].update({"enable": test_health, "url": url,
                                             "interval": 2 if test_health else 0, "lazy": False})
            (folder / path).write_text(yaml.safe_dump({"proxies": pools[index]}, allow_unicode=True),
                                       encoding="utf-8")
        doc["proxy-groups"][1]["url"] = url
        (folder / "config.yaml").write_text(
            yaml.safe_dump(doc, allow_unicode=True, width=10000, sort_keys=False), encoding="utf-8")
        direct = urllib.request.build_opener(urllib.request.ProxyHandler({}))

        def query():
            request = urllib.request.Request("http://" + addr + "/proxies",
                                             headers={"Authorization": "Bearer " + token})
            with direct.open(request, timeout=2) as r:
                return json.load(r)["proxies"]

        query.folder = folder

        with subprocess.Popen([str(EXE), "-d", tmp], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              creationflags=subprocess.CREATE_NO_WINDOW) as proc:
            try:
                for _ in range(70):
                    if proc.poll() is not None:
                        raise RuntimeError(proc.stdout.read().decode(errors="replace")[-1000:])
                    try:
                        if AUTO in query():
                            break
                    except OSError:
                        pass
                    time.sleep(0.1)
                else:
                    raise TimeoutError("本机测试内核启动超时")
                yield query
            finally:
                proc.terminate()
                proc.wait(timeout=5)


def verify():
    sources, base = example_profiles()

    def document():
        return config(sources, base)

    with ExitStack() as stack:
        servers = [stack.enter_context(fixture()) for _ in range(5)]
        pools = [[local_node(n["name"], servers[0]) for n in nodes] for _, nodes in sources]
        with run_core(document(), pools, False) as query:
            api = query()
            ordered = api[AUTO]["all"]
            assert api["Proxies"]["now"] == AUTO and api["Final"]["now"] == "Proxies"
            assert api["Streaming"]["now"] == "DIRECT"
            expected = []
            for cc, pattern in COUNTRIES.items():
                matches = {f"[{i}] " + n["name"] for i, (_, pool) in enumerate(sources, 1)
                           for n in pool if re.search(pattern, n["name"], re.I)}
                assert set(api[cc]["all"]) == matches
                subset = ordered[len(expected):len(expected) + len(matches)]
                assert set(subset) == matches
                if cc == "JP":
                    assert "家宽" in subset[0]
                expected.extend(subset)
                print(cc, len(matches))
            assert ordered == expected and len(ordered) == len(set(ordered))
            print(f"跨订阅排序、去重和分流检查通过，共 {len(ordered)} 条")
        # Intentionally reverse provider order. The first provider has no SG.
        pools = [[local_node("US-住宅", servers[4]), local_node("JP-家宽", servers[3])],
                 [local_node("SG-机房", servers[2])], [local_node("SG-住宅", servers[1])],
                 [local_node("SG-家宽", servers[0])]]
        names = ["[4] SG-家宽", "[3] SG-住宅", "[2] SG-机房", "[1] JP-家宽", "[1] US-住宅"]
        with run_core(document(), pools, True) as query:
            assert query()[AUTO]["all"] == names
            for i in (0, 1, 2, 3, 4, 0):
                for j, server in enumerate(servers):
                    server.alive = j >= i
                until = time.monotonic() + 9
                while True:
                    data = query()
                    if data[AUTO]["now"] == names[i] and all(s.checked for s in servers):
                        break
                    if time.monotonic() > until:
                        raise RuntimeError((names[i], data[AUTO]["now"],
                                            [s.checked for s in servers]))
                    time.sleep(0.2)
                print("模拟选中", names[i], flush=True)


if __name__ == "__main__":
    if sys.stdout is not None:
        sys.stdout.reconfigure(errors="backslashreplace")
    verify()
