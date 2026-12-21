"""Build a FlClash import from the local subscriptions. No network access."""
from __future__ import annotations

from contextlib import closing
import os
from pathlib import Path
import re
import sqlite3
import subprocess
import sys
import tempfile

import yaml


if os.name == "nt":
    HOME = Path(os.environ["APPDATA"]) / "com.follow" / "clash"
    OUT = Path(os.environ["LOCALAPPDATA"]) / "AutoProxy"
    NO_WINDOW = {"creationflags": subprocess.CREATE_NO_WINDOW}
else:
    DATA = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share")
    HOME = DATA / "com.follow.clash"
    OUT = DATA / "AutoProxy"
    NO_WINDOW = {}
FILENAME = "自动切换.yaml"
AUTO = "自动切换"
TEST_URL = "https://www.gstatic.com/generate_204"
COUNTRIES = {
    "SG": r"新加坡|新嘉坡|星加坡|狮城|獅城|🇸🇬|Singapore|(?<![A-Za-z])SG(?![A-Za-z])",
    "JP": r"日本|东京|東京|大阪|🇯🇵|Japan|Tokyo|Osaka|(?<![A-Za-z])JP(?![A-Za-z])",
    "US": r"美国|美國|🇺🇸|United States|(?<![A-Za-z])USA?(?![A-Za-z])",
}
TYPES = {
    "家宽": r"家宽|家寬|家庭|家用|Home Broadband",
    "住宅": r"住宅|住家|Residential",
    "商业": r"商业|商業|商用|Business",
    "机房": r"机房|機房|Hosting|Data[ -]?Cent(?:er|re)",
}
TARGET = "(?i)(?:" + "|".join(COUNTRIES.values()) + ")"


def priority_filter():
    # Mihomo processes backtick-separated expressions in order across all
    # providers. A name appears only once, at the first match.
    parts = []
    for country in COUNTRIES.values():
        start = f"(?i)^(?=.*(?:{country}))"
        for kind in ("家宽", "住宅", "商业"):
            parts.append(start + f".*(?:{TYPES[kind]})")
        # Prefer ordinary, unlabelled lines to experimental ones. Explicit
        # hosting is last in this country, still before the next country.
        parts.append(start + f"(?!.*(?:{TYPES['机房']}|实验|實驗|测试|測試|experimental)).*")
        parts.append(start + f"(?!.*(?:{TYPES['机房']})).*")
        parts.append(start + ".*")
    return chr(96).join(parts)


def read_profiles():
    with closing(sqlite3.connect((HOME / "database.sqlite").as_uri() + "?mode=ro", uri=True)) as db:
        rows = db.execute("SELECT id, url FROM profiles WHERE type='url' ORDER BY id").fetchall()
    sources = []
    base = None
    for key, url in rows:
        path = HOME / "profiles" / f"{key}.yaml"
        cfg = yaml.load(path.read_bytes(), Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
        nodes = cfg.get("proxies") or []
        if not any(re.search(TARGET, n["name"]) for n in nodes):
            continue
        if not url.startswith(("http://", "https://")):
            raise ValueError("订阅地址格式异常")
        sources.append((url, nodes))
        # 缺少规则的订阅仍可提供节点，不覆盖已有的分流模板。
        groups = cfg.get("proxy-groups")
        if (isinstance(cfg.get("rules"), list) and isinstance(groups, list)
                and any(isinstance(g, dict) and g.get("name") == "Proxies" for g in groups)):
            base = cfg
            sources.insert(0, sources.pop())
    if base is None:
        raise ValueError("找不到包含目标节点、Proxies 和 rules 的分流模板，保留原文件")
    return sources, base


def config(sources, base):
    providers = {}
    for index, (url, _) in enumerate(sources, start=1):
        name = f"来源{index}"
        providers[name] = {
            "type": "http", "url": url, "interval": 86400,
            "filter": TARGET, "override": {"additional-prefix": f"[{index}] "},
            "health-check": {
                "enable": True, "url": TEST_URL, "interval": 120,
                "timeout": 5000, "lazy": True, "expected-status": "204",
            },
        }
    groups = [
        {"name": "Proxies", "type": "select", "proxies": [AUTO, *COUNTRIES]},
        {
            "name": AUTO, "type": "fallback", "use": list(providers),
            "filter": priority_filter(), "empty-fallback": "REJECT",
            "url": TEST_URL, "expected-status": "204",
            "timeout": 5000, "max-failed-times": 2,
        },
    ]
    for cc, regex in COUNTRIES.items():
        groups.append({"name": cc, "type": "select", "use": list(providers),
                       "filter": "(?i)(?:" + regex + ")", "empty-fallback": "REJECT"})
    # Preserve each service's original default (including Bilibili's DIRECT).
    for group in base["proxy-groups"]:
        if group["name"] in ("Proxies", AUTO, "HK", "TW", *COUNTRIES):
            continue
        choices = [v for v in group["proxies"] if v in ("Proxies", "DIRECT", "REJECT", *COUNTRIES)]
        if not choices or choices[0] != group["proxies"][0]:
            raise ValueError("原分流策略发生变化，无法保留默认选项")
        groups.append({"name": group["name"], "type": "select", "proxies": choices})
    return {"proxy-providers": providers, "proxy-groups": groups, "rules": base["rules"]}


def atomic(path, data):
    """同目录写完再替换，备份传入原始字节以保留编码和换行。"""
    options = {"mode": "w", "encoding": "utf-8"} if isinstance(data, str) else {}
    tmp = tempfile.NamedTemporaryFile(dir=path.parent, delete=False, **options)
    try:
        with tmp:
            tmp.write(data)
        Path(tmp.name).replace(path)
    finally:
        Path(tmp.name).unlink(missing_ok=True)


def generate():
    sources, base = read_profiles()
    doc = config(sources, base)
    raw = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False, width=10000)
    if yaml.safe_load(raw) != doc:
        raise ValueError("配置回读校验失败")
    OUT.mkdir(parents=True, exist_ok=True)
    target = OUT / FILENAME
    atomic(target, "# 私人配置，含订阅链接，请勿分享。请导入全新的 FlClash 自定义配置。\n" + raw)
    print(target)
    print(f"{len(sources)} 份订阅，{len(doc['rules'])} 条分流规则")
    for cc, pattern in COUNTRIES.items():
        names = [n["name"] for _, nodes in sources for n in nodes if re.search(pattern, n["name"], re.I)]
        print(cc, len(names), {k: sum(bool(re.search(p, v, re.I)) for v in names) for k, p in TYPES.items()})


if __name__ == "__main__":
    # Windows 重定向可能使用本地代码页，避免文件已生成却因打印中文而报错。
    if sys.stdout is not None:
        sys.stdout.reconfigure(errors="backslashreplace")
    try:
        generate()
    except (OSError, ValueError, KeyError, sqlite3.Error, yaml.YAMLError) as exc:
        # Parser errors can contain whole lines with private node credentials.
        raise SystemExit(f"生成失败（{type(exc).__name__}），请检查 FlClash 中的订阅和分流模板。") from None
