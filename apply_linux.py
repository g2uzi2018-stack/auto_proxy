#!/usr/bin/env python3
"""在本机把 AutoProxy 质量优选.yaml 导入 FlClash：停应用 → 写库 → 重启 → 自检，失败自动回滚。

用法：
    .venv/bin/python apply_linux.py          # 正式执行

回滚靠执行前用 sqlite backup API 做的快照（~/.local/share/AutoProxy/backups/linux-<时间>/）。
"""
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
DATA = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
CLASH = DATA / "com.follow.clash"
AUTO = DATA / "AutoProxy"
GUI = "/usr/bin/FlClash"

sys.path.insert(0, str(HERE))
import flclash_import as fi  # noqa: E402


def proc_scan():
    gui, core = [], []
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            argv = [c.decode(errors="replace") for c in (p / "cmdline").read_bytes().split(b"\0") if c]
        except OSError:
            continue
        if not argv:
            continue
        head = argv[0]
        if head.endswith("FlClashCore"):
            core.append(int(p.name))
        elif head.endswith("/FlClash") or os.path.basename(head) == "FlClash":
            gui.append(int(p.name))
    return gui, core


def read_env(pid):
    raw = Path("/proc/%d/environ" % pid).read_bytes()
    env = {}
    for item in raw.split(b"\0"):
        if b"=" in item:
            key, val = item.split(b"=", 1)
            env[key.decode()] = val.decode(errors="replace")
    env.pop("_", None)
    env.setdefault("DISPLAY", ":0")
    return env


def port_open():
    s = socket.socket()
    s.settimeout(1)
    try:
        s.connect(("127.0.0.1", 7890))
        return True
    except OSError:
        return False
    finally:
        s.close()


def stop_all():
    gui, core = proc_scan()
    pids = gui + core
    if not pids:
        return
    print("停止 FlClash 进程:", pids)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
    deadline = time.time() + 6
    while time.time() < deadline:
        g, c = proc_scan()
        if not g and not c:
            break
        time.sleep(0.2)
    g, c = proc_scan()
    for pid in g + c:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
    deadline = time.time() + 4
    while time.time() < deadline and port_open():
        time.sleep(0.2)
    print("FlClash 已停止, 7890 listening:", port_open())


def launch(env):
    log = open(AUTO / "flclash.log", "ab")
    p = subprocess.Popen(
        [GUI], env=env, cwd=str(Path.home()), stdin=subprocess.DEVNULL,
        stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
    )
    print("启动 FlClash pid=%d" % p.pid)
    return p


def wait_ready(timeout=45):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open():
            return True
        time.sleep(0.3)
    return False


def https_via_proxy(host, path, timeout=15, tries=3):
    """Realistic HTTPS check through the local mixed port (python TLS, browser-like)."""
    import ssl
    status = "000"
    for _ in range(tries):
        try:
            s = socket.create_connection(("127.0.0.1", 7890), timeout=timeout)
            s.settimeout(timeout)
            s.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
            head = s.recv(200)
            if b" 200" not in head:
                s.close()
                time.sleep(2)
                continue
            t = ssl.create_default_context().wrap_socket(s, server_hostname=host)
            t.sendall(("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)).encode())
            status = t.recv(200).split(b"\r\n")[0].decode(errors="replace").split(" ")[1]
            t.close()
            if status in ("204", "200"):
                return status
        except Exception as exc:  # noqa: BLE001
            status = "ERR:%s" % str(exc)[:60]
        time.sleep(2)
    return status


def rollback(backup, env):
    print("回滚到", backup)
    stop_all()
    # 记录本次导入新建的 profile 文件，回滚后清掉孤立节点文件
    orphan = set()
    try:
        con = sqlite3.connect("file:%s?mode=ro" % (CLASH / "database.sqlite"), uri=True)
        for (pid_, label) in con.execute("select id, label from profiles where label like 'AutoProxy%'"):
            orphan.add(str(pid_))
        con.close()
    except sqlite3.Error:
        pass
    for name in ("database.sqlite", "shared_preferences.json"):
        shutil.copy2(backup / name, CLASH / name)
    for suf in ("-wal", "-shm"):
        p = CLASH / ("database.sqlite" + suf)
        if p.exists():
            p.unlink()
    con = sqlite3.connect("file:%s?mode=ro" % (CLASH / "database.sqlite"), uri=True)
    keep = {str(r[0]) for r in con.execute("select id from profiles")}
    con.close()
    for pid_ in orphan - keep:
        f = CLASH / "profiles" / (pid_ + ".yaml")
        if f.exists():
            f.unlink()
            print("清理孤立节点文件", f.name)
    launch(env)
    print("回滚后 FlClash 就绪:", wait_ready(40))


def verify():
    import yaml
    res = {}
    cfg_text = (CLASH / "config.yaml").read_text(errors="replace")
    doc = yaml.safe_load(cfg_text) or {}
    providers = doc.get("proxy-providers") or {}
    cond = sqlite3.connect("file:%s?mode=ro" % (CLASH / "database.sqlite"), uri=True)
    cur = cond.execute("select id, label from profiles where type='custom' order by last_update_date desc limit 1")
    row = cur.fetchone()
    cond.close()
    custom_id, label = row if row else (None, None)
    res["custom_profile"] = {"id": custom_id, "label": label}
    res["providers_in_config"] = list(providers)
    if providers:
        prov = next(iter(providers.values()))
        res["provider_type"] = prov.get("type")
        res["provider_path_exists"] = Path(str(prov.get("path", ""))).exists()
        res["provider_health_check"] = bool(prov.get("health-check"))
    groups = [g.get("name") for g in (doc.get("proxy-groups") or [])]
    res["groups_count"] = len(groups)
    res["groups_head"] = groups[:6]
    res["rules_count"] = len(doc.get("rules") or [])
    res["mode"] = doc.get("mode")
    res["https_gstatic"] = https_via_proxy("www.gstatic.com", "/generate_204")
    res["https_cloudflare"] = https_via_proxy("www.cloudflare.com", "/cdn-cgi/trace")
    res["ok"] = bool(
        providers and res.get("provider_path_exists") and res["groups_count"] >= 5
        and res["rules_count"] > 1000
        and (res["https_gstatic"] == "204" or res["https_cloudflare"] == "200")
    )
    return res


def main():
    gui, core = proc_scan()
    if not gui:
        sys.exit("FlClash GUI 没在运行；先手工启动 FlClash 再跑，或手动 flclash_import.py --apply")
    env = read_env(gui[0])
    print("当前 FlClash pid:", gui, "core:", core)
    backup = fi.snapshot(CLASH, AUTO / "backups")
    print("备份:", backup)

    stop_all()
    r = subprocess.run([sys.executable, str(HERE / "flclash_import.py"), "--apply"],
                       cwd=str(HERE), capture_output=True, text=True)
    print(r.stdout.strip())
    if r.stderr.strip():
        print(r.stderr.strip())
    if r.returncode != 0:
        print("导入失败，回滚")
        rollback(backup, env)
        sys.exit(1)

    launch(env)
    if not wait_ready(45):
        print("启动后 45s 内 7890 未监听，回滚")
        rollback(backup, env)
        sys.exit(1)
    time.sleep(1.5)
    res = verify()
    print(json.dumps(res, ensure_ascii=False, indent=1))
    if not res["ok"]:
        print("自检未通过，回滚")
        rollback(backup, env)
        sys.exit(1)
    print("迁移成功。回滚点:", backup)


if __name__ == "__main__":
    main()
