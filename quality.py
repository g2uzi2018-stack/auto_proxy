"""Measure the subscribed nodes and build one ranked FlClash file provider."""
import argparse
from collections import Counter
from contextlib import closing, contextmanager
import datetime as dt
import json
from pathlib import Path
import re
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import time

from build import HOME, OUT, COUNTRIES, TARGET, TYPES, atomic, config, read_profiles, yaml, NO_WINDOW
from probe import AI_HOSTS, AI_TIMEOUT, EXE, EXE_HASH, agx_config, fingerprint, scan, sha256

IMPORT = OUT / "质量优选.yaml"
REPORT = OUT / "质量报告.md"
STATE = OUT / "quality-state.json"
AGE = 7 * 86400
TIER = ["家宽", "住宅", "商业", "移动", "未知", "机房"]
RISK = {"is_vpn": 15, "is_proxy": 20, "is_tor": 70}


def candidates(sources):
    return [(i, n) for i, (_, pool) in enumerate(sources, 1)
            for n in pool if re.search(TARGET, n["name"])]


def countries(row):
    return {v for v in (row.get("cc1"), row.get("cc2"))
            if isinstance(v, str) and re.fullmatch("[A-Z]{2}", v)}


def classify(row, name):
    declared, flags = row.get("type"), row.get("risk", {})
    if declared in ("hosting", "datacenter") or flags.get("is_datacenter"):
        return "机房"
    if row.get("split"):
        return "未知"
    if declared in ("cellular", "mobile", "wireless") or flags.get("is_mobile"):
        return "移动"
    if declared in ("business", "education", "government", "banking"):
        return "商业"
    if declared in ("isp", "residential"):
        return "家宽" if re.search(TYPES["家宽"], name, re.I) else "住宅"
    return "未知"


def rank(items, batch, previous, require_agx=False, require_ai=False):
    now, fresh = batch["checked"], batch["records"]
    agx = batch.get("agx", {})
    ai = batch.get("ai", {})
    cache, rows, excluded = {}, [], []
    for index, node in items:
        key = fingerprint(node)
        name = node["name"]
        original = next(cc for cc, pat in COUNTRIES.items() if re.search(pat, name, re.I))
        record = fresh.get(key, {})
        old = previous.get(key, {})
        note = []
        observed = countries(record)
        if not observed:
            if old and 0 <= now - old["at"] <= AGE:
                record = old
                observed = countries(record)
                note.append("沿用上次检测")
            else:
                record = {}
                note.append("查询失败，按名称保留")
        else:
            record = {**record, "at": now}
        if record:
            cache[key] = record
        if require_agx and not agx.get(key):
            excluded.append((index, name, "AGX 不可达"))
            continue
        # 只认可本轮全部 TLS 握手成功，出口缓存不能代替站点连通性。
        if require_ai and ai.get(key) != "":
            excluded.append((index, name, f"AI TLS 失败：{ai.get(key) or '未检测'}"))
            continue
        if require_agx and not observed:
            excluded.append((index, name, "出口未确认"))
            continue
        if len(observed) > 1 or observed - COUNTRIES.keys():
            excluded.append((index, name, "/".join(sorted(observed))))
            continue
        cc = next(iter(observed), original)
        if original != cc:
            note.append(f"标注为 {original}")
        kind = classify(record, name)
        flags = record.get("risk", {})
        if record.get("split"):
            note.append("两次出口不同")
        if flags.get("is_datacenter") and record.get("type") not in (None, "hosting", "datacenter"):
            note.append("类型冲突，按机房")
        if record and record.get("cc1") != record.get("cc2"):
            note.append("单源")
        penalty = sum(v for k, v in RISK.items() if flags.get(k))
        note.extend(k[3:].upper() for k in RISK if flags.get(k))
        if not flags:
            note.append("无风险数据")
        # Avoid score jitter. Equal evidence keeps the original subscription order.
        sort = (list(COUNTRIES).index(cc), not observed, TIER.index(kind), penalty,
                not flags, bool(note), bool(re.search("测试|实验|實驗|測試", name)))
        alias = f"[AP:{cc}] [{kind}] [{index}] {name}"
        rows.append((sort, {**node, "name": alias}, cc, kind, "、".join(note) or "双源一致"))
    rows.sort(key=lambda x: x[0])
    return rows, excluded, cache


def profile(sources, base, label, nodes):
    doc = config(sources, base)
    health = next(iter(doc["proxy-providers"].values()))["health-check"]
    doc["proxy-providers"] = {label: {"type": "inline", "payload": nodes, "health-check": health}}
    for g in doc["proxy-groups"]:
        if "use" in g:
            g["use"] = [label]
            if g["type"] == "fallback":
                g.pop("filter")
            else:
                g["filter"] = r"^\[AP:" + g["name"] + r"\]"
    return doc


def managed_file(label, home=None):
    # A custom import creates a new, separate local file profile. Never change
    # the source subscriptions, the database, or the running config.yaml.
    home = home or HOME
    with closing(sqlite3.connect((home / "database.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        matches = db.execute("SELECT id FROM profiles WHERE type='file' AND label=? "
                             "AND coalesce(url,'')=''", (label,)).fetchall()
    if len(matches) != 1 or not str(matches[0][0]).isdigit():
        raise ValueError("未找到唯一的专用节点文件，请先导入一次质量优选配置")
    directory = (home / "profiles").resolve()
    path = directory / f"{matches[0][0]}.yaml"
    if path.is_symlink() or path.resolve().parent != directory:
        raise ValueError("拒绝写入未知路径")
    current = yaml.safe_load(path.read_bytes())
    if (not isinstance(current, dict) or set(current) != {"proxies"} or not current["proxies"]
            or not all(n["name"].startswith("[AP:") for n in current["proxies"])):
        raise ValueError("检测到非托管内容，保留原文件")
    return path


def dump(doc):
    return yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=10000)


@contextmanager
def write_lock():
    """quality.py 与 AGX 监测共用写入锁，避免检查后被另一进程覆盖。"""
    OUT.mkdir(exist_ok=True, parents=True)
    with open(OUT / "写入.lock", "a+b") as lock:
        if sys.platform == "win32":
            import msvcrt
            while True:
                lock.seek(0)
                try:
                    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
                    break
                except OSError:
                    time.sleep(0.05)
            try:
                yield
            finally:
                lock.seek(0)
                msvcrt.locking(lock.fileno(), msvcrt.LK_UNLCK, 1)
        else:
            import fcntl
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)


def validate(nodes):
    if not nodes or len({n["name"] for n in nodes}) != len(nodes):
        raise ValueError("节点为空或重名")
    if sha256(EXE.read_bytes()).hexdigest() != EXE_HASH:
        raise RuntimeError("内核校验失败")
    with tempfile.TemporaryDirectory(dir=OUT) as folder:
        path = Path(folder) / "config.yaml"
        path.write_text(dump({"proxies": nodes, "rules": ["MATCH,REJECT"]}), encoding="utf-8")
        subprocess.run([str(EXE), "-d", folder, "-t"], capture_output=True, check=True,
                       timeout=20, **NO_WINDOW)


def report(rows, excluded, batch, total, published=True):
    def clean(name):
        return re.sub(r"[\r\n|]", " ", name)

    stamp = dt.datetime.fromtimestamp(batch["checked"]).strftime("%Y-%m-%d %H:%M")
    stats = Counter((cc, kind) for _, _, cc, kind, _ in rows)
    answered = len(batch["records"])
    exits = {r["exit"] for r in batch["records"].values() if "exit" in r}
    body = ["# 代理出口质量报告", "", f"{stamp} 本地时间 · 共 {total} 条 · 收到查询结果 "
            f"{answered} 条 · 未返回 {total-answered} 条 · 暂不采用 {len(excluded)} 条", "",
            (f"当前首选 **{clean(rows[0][1]['name'])}**" if published
             else "**本轮未采用任何节点，保留上次配置**"), "",
            f"按每条线路首次返回的 IP 统计，共观察到 {len(exits)} 个不同出口。查询失败的节点不一定离线。", "",
            "先按国家再按类型排序。同类优先风险加权分较低的节点。没有风险数据不等于没有风险。",
            "家宽表示名称标有家宽且检测为住宅。类型来自第三方数据库，不能证明是独享住宅 IP。",
            "IPQuery 提供国家和风险标记，ident.me 提供国家和网络类型。若任一来源明确提示机房，按机房处理。", "",
            ]
    if "agx" in batch:
        body += ["已启用 AGX 连通筛选：只保留经候选节点探测时能收到 AGX SSH 欢迎行的节点。", ""]
    if "ai" in batch:
        body += [f"已启用 AI TLS 筛选：{'、'.join(AI_HOSTS)} 均须通过证书校验，每个域名限时 "
                 f"{AI_TIMEOUT} 秒。只验证本轮连接，未登录或测试会话。", ""]
    body += ["| 国家 | " + " | ".join(TIER) + " |", "|---|" + "---:|" * len(TIER)]
    for cc in COUNTRIES:
        body.append("| " + cc + " | " + " | ".join(str(stats[cc, k]) for k in TIER) + " |")
    body += ["", "## 自动切换顺序", "", "| 顺序 | 节点 | 判断依据和例外 |", "|---:|---|---|"]
    for i, (_, node, _, _, note) in enumerate(rows, 1):
        body.append(f"| {i} | {clean(node['name'])} | {note} |")
    if excluded:
        if "ai" in batch:
            title = "## 排除的节点及原因"
        elif "agx" in batch:
            title = "## 排除的节点（出口国家不符、未确认或 AGX 不可达）"
        else:
            title = "## 出口国家不一致或不在目标范围"
        body += ["", title, ""]
        body += [f"- [{idx}] {clean(name)} → {cc}" for idx, name, cc in excluded]
    return "\n".join(body) + "\n"


def run(apply=False, batch=None, require_agx=False, require_ai=False):
    OUT.mkdir(exist_ok=True, parents=True)
    state = json.loads(STATE.read_text("utf-8")) if STATE.exists() else {}
    label = state.get("label") or "AutoProxy-" + secrets.token_hex(5)
    destination = managed_file(label) if apply else None
    before = destination.read_bytes() if destination else None
    sources, base = read_profiles()
    items = candidates(sources)
    if not items:
        raise ValueError("未找到目标节点")
    if batch is None:
        target = agx_config()[:2] if require_agx else None
        batch = scan([node for _, node in items], target=target, require_ai=require_ai)
    fresh = batch["records"]
    usable = sum(bool(countries(fresh.get(fingerprint(n), {}))) for _, n in items)
    rows, excluded, cache = rank(items, batch, state.get("cache", {}), require_agx, require_ai)
    nodes = [r[1] for r in rows]

    def reject(reason):
        if require_agx or require_ai:
            atomic(REPORT, report(rows, excluded, batch, len(items), published=False))
        raise ValueError(reason + "，保留上次配置")

    if usable * 2 < len(items):
        reject("不足一半节点返回国家")
    if require_ai and not rows:
        reject("没有同时通过 AI TLS 和其他筛选的候选节点")
    if require_agx and not rows:
        reject("没有能连通 AGX 且出口确认的候选节点")
    # 至少一条通过所有启用筛选的线路必须在本轮确认目标出口。
    if not any(countries(fresh.get(key, {})) in ({"SG"}, {"JP"}, {"US"})
               for key in (fingerprint(n) for _, n in items)
               if (not require_agx or batch.get("agx", {}).get(key))
               and (not require_ai or batch.get("ai", {}).get(key) == "")):
        reject("没有确认过的目标出口")
    validate(nodes)
    document = profile(sources, base, label, nodes)
    rendered = dump(document)
    if yaml.safe_load(rendered) != document:
        raise ValueError("配置回读失败")
    with write_lock():
        if destination and (destination != managed_file(label) or destination.read_bytes() != before):
            raise ValueError("导入文件发生变化，未写入")
        atomic(IMPORT, "# 含私人节点凭据，请勿外传。导入新的 FlClash 自定义配置。\n" + rendered)
        atomic(REPORT, report(rows, excluded, batch, len(items)))
        atomic(STATE, json.dumps({"label": label, "cache": cache}, ensure_ascii=False))
        if destination:
            if yaml.safe_load(before) != {"proxies": nodes}:
                updated = dump({"proxies": nodes})
                atomic(OUT / "上次节点备份.yaml", before)
                atomic(destination, updated)
                print("已更新专用节点文件，原文件已备份")
            else:
                print("排序和节点内容未变化，无需写入")
    print(f"共 {len(items)} 条，收到有效国家 {usable} 条，保留 {len(rows)} 条，排除 {len(excluded)} 条")
    print(f"排序首位 {nodes[0]['name']}")
    print(IMPORT, REPORT, sep="\n")


if __name__ == "__main__":
    # 节点名称中的旗帜等字符可能超出重定向输出的代码页。
    if sys.stdout is not None:
        sys.stdout.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apply", action="store_true", help="同时同步到已导入的专用节点文件")
    parser.add_argument("--require-agx", action="store_true",
                        help="只保留能从候选节点连通 peer-remote [agx] 的节点")
    parser.add_argument("--require-ai", action="store_true",
                        help="只保留通过 ChatGPT、Google 登录和 Antigravity 接口 TLS 校验的节点")
    args = parser.parse_args()
    try:
        run(args.apply, require_agx=args.require_agx, require_ai=args.require_ai)
    except Exception as exc:
        detail = str(exc) if type(exc) in (ValueError, RuntimeError) else type(exc).__name__
        raise SystemExit(f"检测未完成，原因为 {detail}") from None
