"""监测 AGX，可同时检查 ChatGPT、Google 登录和 Antigravity，持续失联时调整托管节点顺序。"""
import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import datetime as dt
import json
from pathlib import Path
import sqlite3
import sys
import time
from urllib.parse import urlsplit

import probe
import quality as q
from build import AUTO, yaml

BANNER = b"SSH-"
DEFAULT_INTERVAL = 60
CONFIRM_TRIES = 3
CONFIRM_DELAY = 2


def reorder(nodes, reach, rotate=False):
    """AGX 可达节点在前、不可达在后，各自保持原顺序；rotate 时把首个可达节点移到末尾。"""
    good = [node for node in nodes if reach.get(probe.fingerprint(node))]
    bad = [node for node in nodes if not reach.get(probe.fingerprint(node))]
    if rotate and len(good) > 1:
        good = good[1:] + good[:1]
    return good + bad


def update(label, host, port, timeout=5, home=None, log=print, rotate=True):
    """重排专用节点文件。返回 (是否写入, 可连通节点数)。"""
    path = q.managed_file(label, home)
    before = path.read_bytes()
    nodes = yaml.safe_load(before)["proxies"]
    reach = probe.check_nodes(nodes, host, port, timeout, BANNER)
    if not any(reach.values()):
        raise ValueError("专用节点文件中没有能连通 AGX 的节点")
    # 当前首节点若从新连接看仍可达，说明多半是旧连接/旧路由坏了，轮换首位强制切走。
    # 未配置本地代理时无法确认切换是否作用于实际线路，不做轮换。
    turn = rotate and bool(reach.get(probe.fingerprint(nodes[0])))
    ordered = reorder(nodes, reach, turn)
    if ordered == nodes:
        return False, sum(reach.values())
    save_order(label, home, path, before, ordered)
    log(f"已把 {ordered[0]['name']} 提到首位（可连通 {sum(reach.values())}/{len(nodes)}）")
    return True, sum(reach.values())


def save_order(label, home, path, before, ordered, proxy=None):
    """与质量同步共用写锁。联合监测在写入前再次确认自动配置仍生效。"""
    with q.write_lock():
        if proxy and not managed_mode(label, proxy, home):
            raise ValueError("已退出自动配置，保留原顺序")
        if path != q.managed_file(label, home) or path.read_bytes() != before:
            raise ValueError("导入文件发生变化，未写入")
        q.OUT.mkdir(exist_ok=True, parents=True)
        q.atomic(q.OUT / "AGX切换前备份.yaml", before)
        q.atomic(path, q.dump({"proxies": ordered}))


def online(host, port, proxy, timeout=5, tries=1, delay=CONFIRM_DELAY, sleep=time.sleep):
    """连续多次探测 AGX，避免一次瞬时超时导致切换。"""
    for i in range(tries):
        if probe.reach(proxy, host, port, timeout, BANNER):
            return True
        if i + 1 < tries:
            sleep(delay)
    return False


def wait_online(host, port, proxy, timeout=5, wait=15, log=print, sleep=time.sleep):
    """等待本地代理恢复连通 AGX；确认恢复返回 True。未配置本地代理时无法验证。"""
    if not proxy:
        log("未配置本地代理，无法验证切换后的线路")
        return False
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if probe.reach(proxy, host, port, timeout, BANNER):
            log("AGX 已恢复")
            return True
        sleep(0.5)
    raise ValueError("仍无法经本地代理连通 AGX，请确认 FlClash 正在运行且 Proxies 使用自动切换")


def cycle(host, port, proxy, label=None, timeout=5, wait=15, home=None, log=print,
          sleep=time.sleep, tries=CONFIRM_TRIES, delay=CONFIRM_DELAY):
    """探测一次；确认不可达时切换并等待恢复。返回是否在线。"""
    if proxy and not probe.proxy_ready(proxy, timeout):
        raise ValueError("本地代理端口不可用，请确认 FlClash 正在运行")
    if online(host, port, proxy, timeout, tries, delay, sleep):
        log("AGX 在线")
        return True
    log("AGX 不可达，检查已导入节点")
    update(label or import_label(), host, port, timeout, home, log, rotate=bool(proxy))
    wait_online(host, port, proxy, timeout, wait, log, sleep)
    return bool(proxy)


def import_label():
    if q.STATE.exists():
        value = json.loads(q.STATE.read_text("utf-8")).get("label")
        if isinstance(value, str) and value:
            return value
    raise ValueError("找不到质量优选导入标签，请先运行 quality.py 并导入 质量优选.yaml")


def safe_error(exc):
    # PyYAML 异常正文可能包含含凭据的原始行；只显示自写检查的 ValueError/RuntimeError。
    return str(exc) if type(exc) in (ValueError, RuntimeError) else type(exc).__name__


def watch(host, port, proxy, interval, timeout=5, wait=15, home=None, log=print,
          sleep=time.sleep, tries=CONFIRM_TRIES, delay=CONFIRM_DELAY):
    """持续探测。每次失联只在确实写入后记为已切换，恢复在线即清除。"""
    switched = False
    while True:
        try:
            if proxy and not probe.proxy_ready(proxy, timeout):
                raise ValueError("本地代理端口不可用，请确认 FlClash 正在运行")
            if online(host, port, proxy, timeout, tries, delay, sleep):
                if switched:
                    log("AGX 已恢复")
                    switched = False
                sleep(interval)
                continue
            if switched:
                log("AGX 仍不可达，本次失联已切换过，等待恢复")
            else:
                log("AGX 不可达，检查已导入节点")
                wrote, _ = update(import_label(), host, port, timeout, home, log,
                                  rotate=bool(proxy))
                switched = wrote
                if not wrote:
                    log("节点顺序无需调整")
                if wait_online(host, port, proxy, timeout, wait, log, sleep):
                    switched = False
        except Exception as exc:
            log(f"AGX 监测本轮失败：{safe_error(exc)}")
        sleep(interval)


def managed_mode(label, proxy, home=None):
    """仅接管本地代理正在使用的质量优选。原订阅、手动固定或其他模式下保持待机。"""
    home = home or q.HOME
    prefs = json.loads((home / "shared_preferences.json").read_text("utf-8"))
    current = json.loads(prefs["flutter.config"]).get("currentProfileId")
    with closing(sqlite3.connect((home / "database.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        row = db.execute("SELECT selected_map FROM profiles WHERE id=? AND type='custom'",
                         (current,)).fetchone()
    if not row:
        return False
    selected = json.loads(row[0] or "{}")
    if selected.get("Proxies", AUTO) != AUTO or selected.get(AUTO):
        return False
    if any(selected.get(k, "Proxies") != "Proxies" for k in ("Google", "OpenAI", "Final")):
        return False
    config = yaml.load((home / "config.yaml").read_bytes(),
                       Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    parts = urlsplit(proxy)
    port_key = "socks-port" if parts.scheme in ("socks5", "socks5h") else "port"
    if (parts.hostname not in ("localhost", "127.0.0.1", "::1") or not parts.port
            or parts.port not in (config.get("mixed-port"), config.get(port_key))
            or config.get("mode") != "rule"):
        return False
    groups = {g["name"]: g for g in config.get("proxy-groups") or []}
    auto = groups.get(AUTO, {})
    choices = groups.get("Proxies", {}).get("proxies") or []
    return (auto.get("type") == "fallback" and auto.get("use") == [label]
            and (selected.get("Proxies") == AUTO or choices[:1] == [AUTO]))


def service_failure(host, port, proxy, context):
    """每轮独立检查三个 TLS 目标及 AGX 欢迎行，空串表示全部通过。"""
    ai = probe.ai_failure(proxy, context, check_all=True)
    agx = probe.reach(proxy, host, port, banner=BANNER)
    return "、".join(s for s in (ai, "" if agx else "AGX 未收到 SSH 欢迎行") if s)


def switch_services(label, host, port, proxy, context, home, path, before):
    """按原顺序分批验证备选。当前线路已恢复或无合格候选时不写入。"""
    nodes = yaml.safe_load(before)["proxies"]
    if len(nodes) < 2:
        raise ValueError("没有其他节点，保留原顺序")

    def usable(url):
        return (probe.reach(url, host, port, banner=BANNER)
                and not probe.ai_failure(url, context))

    # 沿用批量检测的五路并发，找到最高优先级的合格备选即可停止。
    with probe.isolated(nodes[1:]) as urls, ThreadPoolExecutor(max_workers=5) as pool:
        for start in range(0, len(urls), 5):
            checks = list(pool.map(usable, urls[start:start + 5]))
            if any(checks):
                index = start + checks.index(True) + 1
                break
        else:
            raise ValueError("无同时通过 AI 和 AGX 的备选，保留原顺序")
    if not probe.proxy_ready(proxy):
        raise ValueError("本地代理已停止，保留原顺序")
    if not service_failure(host, port, proxy, context):
        return False
    # 已失败的前缀移到末尾，恢复后也不主动切回旧首位。
    save_order(label, home, path, before, nodes[index:] + nodes[:index], proxy)
    return True


def watch_services(host, port, proxy, interval=DEFAULT_INTERVAL, home=None, log=print,
                   sleep=time.sleep):
    """按轮计数，三轮连续失败才切换。待机、恢复或配置变更均重新计数。"""
    context = probe.ai_context()
    failures, previous, last_message = 0, None, None

    def announce(message):
        nonlocal last_message
        if message != last_message:
            log(message)
            last_message = message

    while True:
        started = time.monotonic()
        try:
            label = import_label()
            if not managed_mode(label, proxy, home) or not probe.proxy_ready(proxy):
                failures, previous = 0, None
                announce("待机，等待本地 FlClash 启用质量优选和自动切换")
            else:
                path = q.managed_file(label, home)
                before = path.read_bytes()
                identity = (path, before)
                if identity != previous:
                    failures, previous = 0, identity
                reason = service_failure(host, port, proxy, context)
                if not reason:
                    failures = 0
                    announce("AI 和 AGX 均在线")
                else:
                    failures += 1
                    announce(f"连续 {failures} 轮异常，{reason}")
                    if failures >= CONFIRM_TRIES:
                        failures = 0
                        if switch_services(label, host, port, proxy, context, home, path, before):
                            announce("已更新节点顺序，等待 FlClash 重新加载")
                            sleep(0.5)
                            reason = service_failure(host, port, proxy, context)
                            announce(f"切换后仍异常，{reason}" if reason else "切换后 AI 和 AGX 均在线")
                        else:
                            announce("原线路已恢复，保留原顺序")
        except Exception as exc:
            failures, previous = 0, None
            announce(f"联合监测本轮未完成，{safe_error(exc)}")
        sleep(max(0, interval - (time.monotonic() - started)))


def monitor_log(message):
    """后台无控制台时仅写状态变化，日志写入失败不影响巡检。"""
    if sys.stdout is not None:
        print(message, flush=True)
        return
    now = dt.datetime.now().astimezone()
    folder = Path(__file__).resolve().parent / "log" / now.strftime("%Y-%m-%d")
    level = "WARN" if "异常" in message or "未完成" in message else "INFO"
    try:
        folder.mkdir(parents=True, exist_ok=True)
        with (folder / "log_agx_watch.log").open("a", encoding="utf-8") as stream:
            stream.write(f"{now.isoformat(timespec='seconds')} {level} agx_watch {message}\n")
    except OSError:
        pass


def main():
    if sys.stdout is not None:
        sys.stdout.reconfigure(errors="backslashreplace")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--once", action="store_true", help="只探测一次，联合监测模式下只报告不切换")
    parser.add_argument("--require-ai", action="store_true", help="联合监测 AI 与 AGX，连续三轮失败切换")
    parser.add_argument("--interval", type=float, default=DEFAULT_INTERVAL,
                        help=f"循环探测间隔秒数，默认 {DEFAULT_INTERVAL}")
    args = parser.parse_args()
    try:
        host, port, proxy = probe.agx_config()
        if args.require_ai:
            if not proxy:
                raise ValueError("联合监测需在 [agx] 中配置 FlClash 的本地代理 proxy")
            if args.once:
                reason = service_failure(host, port, proxy, probe.ai_context())
                if reason:
                    raise ValueError(reason)
                monitor_log("AI 和 AGX 均在线")
            else:
                if args.interval <= 0:
                    raise ValueError("探测间隔必须大于 0 秒")
                watch_services(host, port, proxy, args.interval, log=monitor_log)
        elif args.once:
            cycle(host, port, proxy, log=lambda m: print(m, flush=True))
        else:
            if args.interval <= 0:
                raise ValueError("探测间隔必须大于 0 秒")
            watch(host, port, proxy, args.interval, log=lambda m: print(m, flush=True))
    except Exception as exc:
        raise SystemExit(f"AGX 监测未完成，原因为 {safe_error(exc)}") from None


if __name__ == "__main__":
    main()
