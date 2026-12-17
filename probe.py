"""One isolated, temporary Mihomo. No controller, no default route, no system proxy changes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
from hashlib import sha256
import ipaddress
import json
import secrets
import socket
import subprocess
import tempfile
import time

import httpx

from build import OUT, Path, yaml

EXE = OUT / "tools" / "mihomo-windows-amd64-v1.exe"
EXE_HASH = "91252a65f22b21fe9185872f38b58e793c994bd2a3749df2327612c827eef292"
ENDPOINTS = ("https://api.ipquery.io/?format=json", "https://ident.me/json")


@contextmanager
def isolated(nodes):
    if sha256(EXE.read_bytes()).hexdigest() != EXE_HASH:
        raise RuntimeError("临时内核校验失败")
    with tempfile.TemporaryDirectory(dir=OUT) as tmp:
        secret = secrets.token_hex(18)
        proxies, listeners, urls = [], [], []
        with ExitStack() as stack:
            for i, node in enumerate(nodes):
                s = stack.enter_context(socket.socket())
                s.bind(("127.0.0.1", 0))
                port = s.getsockname()[1]
                name = f"out{i}"
                proxies.append({**node, "name": name})
                listeners.append(dict(name=f"in{i}", type="http", listen="127.0.0.1",
                                      port=port, proxy=name,
                                      users=[dict(username="probe", password=secret)]))
                urls.append(f"http://probe:{secret}@127.0.0.1:{port}")
            doc = {"mode": "rule", "log-level": "silent", "geo-auto-update": False,
                   "proxies": proxies, "listeners": listeners, "rules": ["MATCH,REJECT"]}
            (Path(tmp) / "config.yaml").write_text(yaml.safe_dump(doc), encoding="utf-8")
        with subprocess.Popen([str(EXE), "-d", tmp], creationflags=subprocess.CREATE_NO_WINDOW,
                              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as proc:
            try:
                for _ in range(80):
                    if proc.poll() is not None:
                        raise RuntimeError("临时内核无法载入节点")
                    try:
                        with socket.create_connection(("127.0.0.1", listeners[-1]["port"]), 0.2):
                            break
                    except OSError:
                        time.sleep(0.1)
                else:
                    raise RuntimeError("临时内核启动超时")
                yield urls
            finally:
                proc.terminate()
                proc.wait(timeout=6)


def lookup(proxy):
    replies = []
    with httpx.Client(proxy=proxy, trust_env=False, follow_redirects=False, timeout=6) as client:
        for url in ENDPOINTS:
            try:
                response = client.get(url)
                response.raise_for_status()
                obj = response.json()
                if (not isinstance(obj, dict) or not isinstance(obj.get("ip"), str)
                        or not ipaddress.ip_address(obj["ip"]).is_global):
                    raise ValueError("unusable address")
                replies.append(obj)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                replies.append({})
    return replies


def fingerprint(node):
    return sha256(json.dumps(node, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def sample(pair):
    """Only retain a keyed fingerprint of an exit, countries and quality indicators."""
    a, b = pair
    risk = a.get("risk") or {}
    location = a.get("location") or {}
    if not isinstance(location, dict) or not isinstance(risk, dict):
        return {}
    if not a and not b:
        return {}
    flags = {k: risk[k] for k in ("is_datacenter", "is_mobile", "is_proxy", "is_vpn", "is_tor")
             if type(risk.get(k)) is bool}
    return {"cc1": location.get("country_code"), "cc2": b.get("cc"),
            "type": b.get("type"), "risk": flags,
            "split": bool(a and b and a["ip"] != b["ip"])}


def atomic(path, data):
    with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                     delete=False) as f:
        f.write(data)
    try:
        Path(f.name).replace(path)
    finally:
        Path(f.name).unlink(missing_ok=True)


def scan(nodes):
    records = {}
    salt = secrets.token_bytes(24)
    with isolated(nodes) as proxies, ThreadPoolExecutor(max_workers=5) as workers:
        for i, (node, pair) in enumerate(zip(nodes, workers.map(lookup, proxies)), 1):
            row = sample(pair)
            if row:
                ip = (pair[0] or pair[1])["ip"]
                row["exit"] = sha256(salt + ip.encode()).hexdigest()[:16]
                records[fingerprint(node)] = row
            if i % 20 == 0 or i == len(nodes):
                print(f"已检查 {i}/{len(nodes)}，收到 {len(records)} 条结果", flush=True)
    return {"checked": int(time.time()), "records": records}
