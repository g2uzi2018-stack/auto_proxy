"""One isolated, temporary Mihomo. No controller, no default route, no system proxy changes."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager, ExitStack
import base64
import configparser
from hashlib import sha256
import ipaddress
import json
import os
import secrets
import socket
import ssl
import subprocess
import tempfile
import time
from urllib.parse import unquote, urlsplit

import httpx

from build import OUT, Path, yaml, NO_WINDOW, sys

EXE = OUT / "tools" / (
    "mihomo-windows-amd64-v1.exe" if sys.platform == "win32" else "mihomo-linux-amd64-v1"
)
EXE_HASH = (
    "91252a65f22b21fe9185872f38b58e793c994bd2a3749df2327612c827eef292"
    if sys.platform == "win32"
    else "0f3f476f9d3ae85bc8f95fe397af7ab822a1c4548a66a2e60d5de176d0c92f4a"
)
ENDPOINTS = ("https://api.ipquery.io/?format=json", "https://ident.me/json")
AI_HOSTS = ("chatgpt.com", "accounts.google.com", "daily-cloudcode-pa.googleapis.com")
AI_TIMEOUT = 5  # 与现有健康检查一致，每个域名的建连和 TLS 握手共用 5 秒。


def agx_config(home=None):
    """读取 peer-remote 的 [agx]：主机、端口和 peer-remote 所用的本地代理。"""
    home = Path(home or os.environ.get("PEER_REMOTE_HOME") or Path.home() / ".peer-remote")
    parser = configparser.ConfigParser(interpolation=None)
    if not parser.read(home / "config.ini", encoding="utf-8") or not parser.has_section("agx"):
        raise ValueError("找不到 peer-remote 的 [agx] 配置")
    host = parser.get("agx", "host", fallback="").strip()
    port = parser.get("agx", "port", fallback="").strip()
    if not host or not port.isdigit() or not 0 < int(port) < 65536:
        raise ValueError("peer-remote 的 [agx] host/port 配置无效")
    return host, int(port), parser.get("agx", "proxy", fallback="").strip() or None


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
        with subprocess.Popen([str(EXE), "-d", tmp], **NO_WINDOW,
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
                if not isinstance(obj, dict) or not isinstance(obj.get("ip"), str):
                    raise ValueError("unusable address")
                address = ipaddress.ip_address(obj["ip"])
                if not address.is_global:
                    raise ValueError("unusable address")
                # 同一 IPv6 的缩写和完整写法应计为同一出口。
                obj["ip"] = str(address)
                replies.append(obj)
            except (httpx.HTTPError, ValueError, KeyError, TypeError):
                replies.append({})
    return replies


def fingerprint(node):
    return sha256(json.dumps(node, sort_keys=True, ensure_ascii=False).encode()).hexdigest()


def _recv_exact(sock, count):
    data = b""
    while len(data) < count:
        chunk = sock.recv(count - len(data))
        if not chunk:
            raise OSError("代理连接已关闭")
        data += chunk
    return data


def _expect(sock, banner, early=b""):
    """读取完整行并核对 banner 前缀；提前断开（只收到前缀）不算可达。"""
    if not banner:
        return True
    data = early
    while b"\n" not in data and len(data) < 512:
        chunk = sock.recv(512 - len(data))
        if not chunk:
            break
        data += chunk
    line, sep, _ = data.partition(b"\n")
    if not sep or len(line.rstrip(b"\r")) > 512:
        return False
    return line.rstrip(b"\r").startswith(banner)


def _tunnel(sock, parts, host, port):
    """在已连接的代理 socket 上建立到 host:port 的隧道，返回代理提前读到的字节。"""
    scheme = parts.scheme or "http"
    if scheme in ("socks5", "socks5h"):
        if parts.username is not None:
            raise ValueError("不支持需要登录的 SOCKS5 代理")
        sock.sendall(b"\x05\x01\x00")
        reply = _recv_exact(sock, 2)
        if reply[0] != 5:
            raise OSError("不是 SOCKS5 代理")
        if reply[1] != 0:
            raise OSError("SOCKS5 代理不接受无登录连接")
        try:
            address = ipaddress.ip_address(host)
            kind, packed = (b"\x01" if address.version == 4 else b"\x04"), address.packed
        except ValueError:
            packed = host.encode("idna")
            if len(packed) > 255:
                raise OSError("主机名过长") from None
            kind, packed = b"\x03", bytes([len(packed)]) + packed
        sock.sendall(b"\x05\x01\x00" + kind + packed + int(port).to_bytes(2, "big"))
        reply = _recv_exact(sock, 4)
        if reply[0] != 5 or reply[1] != 0:
            raise OSError(f"SOCKS5 连接失败，代码 {reply[1]}")
        if reply[3] == 1:
            _recv_exact(sock, 6)
        elif reply[3] == 4:
            _recv_exact(sock, 18)
        elif reply[3] == 3:
            _recv_exact(sock, _recv_exact(sock, 1)[0] + 2)
        else:
            raise OSError("SOCKS5 地址类型无效")
        return b""
    if scheme != "http":
        raise ValueError("代理地址须为 socks5://HOST:PORT 或 http://HOST:PORT")
    target = f"[{host}]:{port}" if ":" in host and not host.startswith("[") else f"{host}:{port}"
    auth = ""
    if parts.username is not None:
        token = base64.b64encode(
            f"{unquote(parts.username)}:{unquote(parts.password or '')}".encode()
        ).decode()
        auth = f"Proxy-Authorization: Basic {token}\r\n"
    sock.sendall(f"CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n{auth}\r\n".encode())
    head = b""
    while b"\r\n\r\n" not in head and len(head) < 8192:
        chunk = sock.recv(1024)
        if not chunk:
            break
        head += chunk
    if b"\r\n\r\n" not in head:
        raise OSError("HTTP 代理响应不完整")
    header, early = head.split(b"\r\n\r\n", 1)
    status = header.split(b"\r\n", 1)[0].split()
    if len(status) < 2 or status[1] != b"200":
        raise OSError("HTTP CONNECT 被拒绝")
    return early


def reach(proxy, host, port, timeout=5, banner=None):
    """探测 host:port；proxy 为空时直连，支持 socks5/h 与 HTTP CONNECT。

    banner 非空时还要求收到该前缀（AGX 用它确认拿到 SSH 欢迎行）。
    """
    try:
        if not proxy:
            with socket.create_connection((host, port), timeout) as sock:
                sock.settimeout(timeout)
                return _expect(sock, banner)
        parts = urlsplit(proxy)
        if not parts.hostname or not parts.port:
            raise ValueError("代理地址须包含主机和端口")
        with socket.create_connection((parts.hostname, parts.port), timeout) as sock:
            sock.settimeout(timeout)
            data = _tunnel(sock, parts, host, port)
            return _expect(sock, banner, data)
    except OSError:
        return False


def proxy_ready(proxy, timeout=5):
    """已配置的本地代理端口是否能建立 TCP 连接。"""
    parts = urlsplit(proxy)
    if not parts.hostname or not parts.port:
        raise ValueError("代理地址须包含主机和端口")
    try:
        with socket.create_connection((parts.hostname, parts.port), timeout):
            return True
    except OSError:
        return False


def check_nodes(nodes, host, port, timeout=5, banner=b"SSH-"):
    """经临时 Mihomo 逐个节点探测 host:port，返回 {fingerprint: bool}。"""
    if not nodes:
        return {}
    with isolated(nodes) as proxies, ThreadPoolExecutor(max_workers=5) as workers:
        checks = workers.map(lambda url: reach(url, host, port, timeout, banner), proxies)
        return {fingerprint(node): ok for node, ok in zip(nodes, checks)}


def sample(pair):
    """各字段独立取值，单个字段异常时保留其他有效结果。"""
    a, b = pair
    if not a and not b:
        return {}
    risk = a.get("risk") if isinstance(a.get("risk"), dict) else {}
    location = a.get("location") if isinstance(a.get("location"), dict) else {}
    flags = {k: risk[k] for k in ("is_datacenter", "is_mobile", "is_proxy", "is_vpn", "is_tor")
             if type(risk.get(k)) is bool}
    return {"cc1": location.get("country_code"), "cc2": b.get("cc"),
            "type": b.get("type"), "risk": flags,
            "split": bool(a and b and a["ip"] != b["ip"])}


def ai_context():
    """批量筛选和运行监测使用相同的证书校验与应用协议。"""
    context = ssl.create_default_context()
    context.set_alpn_protocols(["h2", "http/1.1"])
    return context


def ai_failure(proxy, context, check_all=False):
    """通过 HTTP 或 SOCKS5 代理握手，不发应用请求。巡检时可一次报告全部失败站点。"""
    parts = urlsplit(proxy)
    failures = []
    for host in AI_HOSTS:
        deadline = time.monotonic() + AI_TIMEOUT
        try:
            with socket.create_connection((parts.hostname, parts.port), AI_TIMEOUT) as sock:
                _tunnel(sock, parts, host, 443)
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError
                sock.settimeout(remaining)
                with context.wrap_socket(sock, server_hostname=host):
                    pass
        except OSError as exc:
            # 只记录目标域名和错误类型，避免把代理地址或认证字段带入报告。
            failures.append(f"{host} {getattr(exc, 'reason', None) or type(exc).__name__}")
            if not check_all:
                break
    return "、".join(failures)


def scan(nodes, target=None, require_ai=False):
    records = {}
    salt = secrets.token_bytes(24)
    agx = {}
    with isolated(nodes) as proxies:
        checks = []
        if target is not None:
            with ThreadPoolExecutor(max_workers=5) as workers:
                checks = list(workers.map(
                    lambda url: reach(url, target[0], target[1], banner=b"SSH-"), proxies
                ))
        with ThreadPoolExecutor(max_workers=5) as workers:
            for i, (node, pair) in enumerate(zip(nodes, workers.map(lookup, proxies)), 1):
                row = sample(pair)
                if row:
                    ip = (pair[0] or pair[1])["ip"]
                    row["exit"] = sha256(salt + ip.encode()).hexdigest()[:16]
                    records[fingerprint(node)] = row
                if target is not None:
                    agx[fingerprint(node)] = checks[i - 1]
                if i % 20 == 0 or i == len(nodes):
                    print(f"已检查 {i}/{len(nodes)}，收到 {len(records)} 条结果", flush=True)
        if require_ai:
            # 已因 AGX 不可达被排除的节点无需再连接 AI 站点。
            eligible = [(fingerprint(n), url) for n, url in zip(nodes, proxies)
                        if target is None or agx[fingerprint(n)]]
            context = ai_context()
            print(f"正在验证 {len(eligible)} 条线路的 AI 站点 TLS 连接", flush=True)
            with ThreadPoolExecutor(max_workers=5) as workers:
                failures = workers.map(lambda item: ai_failure(item[1], context), eligible)
                ai = {key: reason for (key, _), reason in zip(eligible, failures)}
    result = {"checked": int(time.time()), "records": records}
    if target is not None:
        result["agx"] = agx
    if require_ai:
        result["ai"] = ai
    return result
