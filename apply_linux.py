#!/usr/bin/env python3
"""在本机把 AutoProxy 质量优选.yaml 导入 FlClash：停应用 → 写库 → 重启 → 自检，失败自动回滚。

用法：
    .venv/bin/python apply_linux.py          # 正式执行

回滚靠执行前用 sqlite backup API 做的快照（~/.local/share/AutoProxy/backups/linux-<时间>/）。
"""
from contextlib import closing
import json
import os
import shutil
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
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
    uid = os.getuid()
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            if p.stat().st_uid != uid:
                continue
            argv = [c.decode(errors="replace") for c in (p / "cmdline").read_bytes().split(b"\0") if c]
        except OSError:
            continue
        if not argv:
            continue
        base = os.path.basename(argv[0])
        if base == "FlClashCore":
            core.append(int(p.name))
        elif base == "FlClash":
            gui.append(int(p.name))
    return gui, core


def read_env(pid):
    raw = Path("/proc/%d/environ" % pid).read_bytes()
    env = {}
    for item in raw.split(b"\0"):
        if b"=" in item:
            key, val = item.split(b"=", 1)
            env[key.decode(errors="replace")] = val.decode(errors="replace")
    env.pop("_", None)
    env.setdefault("DISPLAY", ":0")
    return env


def detect_port(default=7890):
    cfg_path = CLASH / "config.yaml"
    if not cfg_path.is_file():
        return default
    try:
        import yaml
        doc = yaml.safe_load(cfg_path.read_text(encoding="utf-8", errors="replace")) or {}
        if isinstance(doc, dict):
            for key in ("mixed-port", "port"):
                val = doc.get(key)
                if isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= 65535:
                    return val
    except Exception:  # noqa: BLE001
        pass
    return default


def port_open(port=7890):
    with socket.socket() as s:
        s.settimeout(1)
        try:
            s.connect(("127.0.0.1", port))
            return True
        except OSError:
            return False


def stop_all(port=7890):
    gui, core = proc_scan()
    pids = gui + core
    if not pids:
        return []
    print("停止 FlClash 进程:", pids)
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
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
        except (ProcessLookupError, PermissionError):
            pass
    deadline = time.time() + 4
    while time.time() < deadline:
        g, c = proc_scan()
        if not g and not c and not port_open(port):
            break
        time.sleep(0.2)
    g, c = proc_scan()
    print("FlClash 已停止, %d listening: %s" % (port, port_open(port)))
    return g + c


def launch(env):
    AUTO.mkdir(parents=True, exist_ok=True)
    with open(AUTO / "flclash.log", "ab") as log:
        p = subprocess.Popen(
            [GUI], env=env, cwd=str(Path.home()), stdin=subprocess.DEVNULL,
            stdout=log, stderr=subprocess.STDOUT, start_new_session=True,
        )
    print("启动 FlClash pid=%d" % p.pid)
    return p


def wait_ready(timeout=45, port=7890):
    deadline = time.time() + timeout
    while time.time() < deadline:
        if port_open(port):
            return True
        time.sleep(0.3)
    return False


def https_via_proxy(host, path, timeout=15, tries=3, port=7890):
    """Realistic HTTPS check through the local mixed port (python TLS, browser-like)."""
    import ssl
    status = "000"
    for _ in range(tries):
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(("CONNECT %s:443 HTTP/1.1\r\nHost: %s:443\r\n\r\n" % (host, host)).encode())
                head = b""
                while b"\r\n\r\n" not in head and len(head) < 4096:
                    chunk = s.recv(1024)
                    if not chunk:
                        break
                    head += chunk
                status_line = head.split(b"\r\n", 1)[0]
                if b"\r\n\r\n" not in head or b" 200" not in status_line:
                    time.sleep(2)
                    continue
                with ssl.create_default_context().wrap_socket(s, server_hostname=host) as t:
                    t.sendall(
                        ("GET %s HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n" % (path, host)).encode()
                    )
                    first_line = t.recv(200).split(b"\r\n", 1)[0].decode(errors="replace")
                    parts = first_line.split()
                    status = parts[1] if len(parts) >= 2 else "000"
                if status in ("204", "200"):
                    return status
        except Exception as exc:  # noqa: BLE001
            status = "ERR:%s" % str(exc)[:60]
        time.sleep(2)
    return status


def atomic_copy(src, dst):
    dst.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(dir=dst.parent, prefix=dst.name + ".", suffix=".tmp")
    os.close(fd)
    tmp_path = Path(tmp_name)
    try:
        shutil.copy2(src, tmp_path)
        os.replace(tmp_path, dst)
    finally:
        tmp_path.unlink(missing_ok=True)


def rollback(backup, env, before_profiles=None, port=7890):
    print("回滚到", backup)
    stop_all(port=port)
    # 记录本次导入新建的 profile 文件，回滚后清掉孤立节点文件
    orphan_files = set()
    db_path = CLASH / "database.sqlite"
    if db_path.is_file():
        try:
            with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as con:
                for (pid_,) in con.execute("select id from profiles where label like 'AutoProxy%'"):
                    orphan_files.add("%s.yaml" % pid_)
        except sqlite3.Error:
            pass
    profiles_dir = CLASH / "profiles"
    if before_profiles is not None and profiles_dir.is_dir():
        for f in profiles_dir.glob("*.yaml"):
            if f.name not in before_profiles:
                orphan_files.add(f.name)
    for name in ("database.sqlite", "shared_preferences.json", "config.yaml"):
        src = backup / name
        if src.is_file():
            atomic_copy(src, CLASH / name)
    for suf in ("-wal", "-shm"):
        p = CLASH / ("database.sqlite" + suf)
        if p.exists():
            p.unlink()
    keep_files = set()
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as con:
        keep_files = {"%s.yaml" % r[0] for r in con.execute("select id from profiles")}
    for fname in sorted(orphan_files - keep_files):
        f = profiles_dir / fname
        if f.exists():
            f.unlink()
            print("清理孤立节点文件", f.name)
    launch(env)
    print("回滚后 FlClash 就绪:", wait_ready(40, port=port))


def verify(expected_label=None, port=7890):
    import yaml
    res = {}
    cfg_path = CLASH / "config.yaml"
    if not cfg_path.is_file():
        res["error"] = "config.yaml 不存在"
        res["ok"] = False
        return res
    cfg_text = cfg_path.read_text(encoding="utf-8", errors="replace")
    doc = yaml.safe_load(cfg_text) or {}
    if not isinstance(doc, dict):
        doc = {}
    providers = doc.get("proxy-providers") or {}
    if not isinstance(providers, dict):
        providers = {}

    current_id = None
    prefs_path = CLASH / "shared_preferences.json"
    if prefs_path.is_file():
        try:
            prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
            cfg = json.loads(prefs.get("flutter.config", "{}"))
            current_id = cfg.get("currentProfileId")
        except (OSError, json.JSONDecodeError, TypeError):
            pass

    db_path = CLASH / "database.sqlite"
    with closing(sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)) as cond:
        row = None
        if current_id is not None:
            row = cond.execute("select id, label from profiles where id=?", (current_id,)).fetchone()
        if row is None:
            row = cond.execute(
                "select id, label from profiles where type='custom' order by last_update_date desc limit 1"
            ).fetchone()
    custom_id, label = row if row else (None, None)
    res["custom_profile"] = {"id": custom_id, "label": label}
    res["providers_in_config"] = list(providers)
    prov = providers.get(expected_label) if expected_label else (next(iter(providers.values())) if providers else None)
    res["expected_provider_present"] = (expected_label in providers) if expected_label else bool(providers)
    if isinstance(prov, dict):
        res["provider_type"] = prov.get("type")
        raw_path = prov.get("path")
        if raw_path:
            prov_path = Path(str(raw_path))
            if not prov_path.is_absolute():
                prov_path = CLASH / prov_path
            res["provider_path_exists"] = prov_path.is_file()
        else:
            res["provider_path_exists"] = False
        res["provider_health_check"] = bool(prov.get("health-check"))
    else:
        res["provider_path_exists"] = False
    groups = [g.get("name") for g in (doc.get("proxy-groups") or []) if isinstance(g, dict)]
    res["groups_count"] = len(groups)
    res["groups_head"] = groups[:6]
    res["rules_count"] = len(doc.get("rules") or [])
    res["mode"] = doc.get("mode")
    res["https_gstatic"] = https_via_proxy("www.gstatic.com", "/generate_204", port=port)
    res["https_cloudflare"] = https_via_proxy("www.cloudflare.com", "/cdn-cgi/trace", port=port)
    res["ok"] = bool(
        res["expected_provider_present"] and res.get("provider_path_exists") and res["groups_count"] >= 5
        and res["rules_count"] > 0
        and (res["https_gstatic"] == "204" or res["https_cloudflare"] == "200")
    )
    return res


def main():
    gui, core = proc_scan()
    if not gui:
        sys.exit("FlClash GUI 没在运行；先手工启动 FlClash 再跑，或手动 flclash_import.py --apply")
    env = read_env(gui[0])
    port = detect_port()
    print("当前 FlClash pid:", gui, "core:", core, "port:", port)

    # 先在不停 FlClash 的情况下演练校验，避免前置错误（如已导入/缺文件）导致无谓停机
    dry = subprocess.run([sys.executable, str(HERE / "flclash_import.py")],
                         cwd=str(HERE), capture_output=True, text=True)
    if dry.returncode != 0:
        if dry.stdout.strip():
            print(dry.stdout.strip())
        if dry.stderr.strip():
            print(dry.stderr.strip())
        sys.exit(dry.returncode)

    import yaml
    expected_label = None
    yaml_path = AUTO / "质量优选.yaml"
    if yaml_path.is_file():
        doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and isinstance(doc.get("proxy-providers"), dict) and doc["proxy-providers"]:
            expected_label = next(iter(doc["proxy-providers"]))

    remaining = stop_all(port=port)
    if remaining:
        sys.exit("FlClash 进程未能完全停止，中止导入以避免损坏数据库: %s" % remaining)

    backup = fi.snapshot(CLASH, AUTO / "backups")
    print("备份:", backup)
    profiles_dir = CLASH / "profiles"
    before_profiles = {p.name for p in profiles_dir.glob("*.yaml")} if profiles_dir.is_dir() else set()

    try:
        r = subprocess.run([sys.executable, str(HERE / "flclash_import.py"), "--apply", "--no-backup"],
                           cwd=str(HERE), capture_output=True, text=True)
        print(r.stdout.strip())
        if r.stderr.strip():
            print(r.stderr.strip())
        if r.returncode != 0:
            print("导入失败，回滚")
            rollback(backup, env, before_profiles=before_profiles, port=port)
            sys.exit(1)

        launch(env)
        if not wait_ready(45, port=port):
            print("启动后 45s 内 %d 未监听，回滚" % port)
            rollback(backup, env, before_profiles=before_profiles, port=port)
            sys.exit(1)
        time.sleep(1.5)
        res = verify(expected_label=expected_label, port=port)
        print(json.dumps(res, ensure_ascii=False, indent=1))
        if not res["ok"]:
            print("自检未通过，回滚")
            rollback(backup, env, before_profiles=before_profiles, port=port)
            sys.exit(1)
    except SystemExit:
        raise
    except Exception as exc:  # noqa: BLE001
        print("执行异常，回滚:", exc)
        rollback(backup, env, before_profiles=before_profiles, port=port)
        sys.exit(1)
    print("迁移成功。回滚点:", backup)


if __name__ == "__main__":
    main()
