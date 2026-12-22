#!/usr/bin/env python3
"""把 AutoProxy 生成的 质量优选.yaml 导入本机 FlClash（Linux）数据目录。

做的事和 FlClash「导入配置」按钮等价，只是不经过界面：
  1. 新建一个 file 类型的 Profile（节点文件，标签 = 质量优选.yaml 里的 provider 名），
     把 provider 的内联节点写成 profiles/<id>.yaml；
  2. 新建一个 custom 类型的 Profile，写 proxy_groups（Proxies / 自动切换 / SG / JP / US / …）
     和 rules，overrides 里挂上 proxy-providers；
  3. 把 shared_preferences.json 的 currentProfileId 切到新 Profile。

运行前必须先关掉 FlClash（见 apply_linux.py）。默认只演练，加 --apply 才落盘。
"""
import argparse
from contextlib import closing
import copy
import datetime
import json
import os
import random
import shutil
import sqlite3
import sys
import tempfile
import time
from pathlib import Path

import yaml

from _indexing import generate_n_keys

AUTO = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "AutoProxy"
CLASH = Path(os.environ.get("XDG_DATA_HOME") or Path.home() / ".local" / "share") / "com.follow.clash"

CUSTOM_LABEL = "AutoProxy 质量优选"
DIRECT_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS", "COMPATIBLE"}

# lib/enum/enum.dart RuleAction
RULE_ACTIONS = [
    "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-REGEX", "DOMAIN-WILDCARD",
    "GEOSITE", "IP-CIDR", "IP-CIDR6", "IP-SUFFIX", "IP-ASN", "GEOIP", "SRC-GEOIP",
    "SRC-IP-ASN", "SRC-IP-CIDR", "SRC-IP-SUFFIX", "DST-PORT", "SRC-PORT", "IN-PORT",
    "IN-TYPE", "IN-USER", "IN-NAME", "REMATCH-NAME", "PROCESS-PATH",
    "PROCESS-PATH-REGEX", "PROCESS-PATH-WILDCARD", "PROCESS-NAME",
    "PROCESS-NAME-REGEX", "PROCESS-NAME-WILDCARD", "UID", "NETWORK", "DSCP",
    "RULE-SET", "AND", "OR", "NOT", "SUB-RULE", "MATCH",
]
ACTION_VALUES = {a: True for a in RULE_ACTIONS}
HAS_COMMA_PAYLOAD = {
    "AND", "OR", "NOT", "SUB-RULE", "DOMAIN-REGEX", "PROCESS-NAME-REGEX", "PROCESS-PATH-REGEX",
}
GROUP_TYPES = {"select", "url-test", "fallback", "load-balance", "relay"}
GROUP_EXTRA_KEYS = {
    "interval", "lazy", "disable-udp", "url", "timeout", "max-failed-times", "filter",
    "exclude-filter", "exclude-type", "expected-status", "tolerance", "strategy", "hash-key",
    "default-selected", "empty-fallback", "include-all-proxies", "include-all-providers",
    "hidden", "icon", "memberLayout", "use-position",
}
GROUP_COLUMN_KEYS = {"profileId", "id", "name", "type", "proxies", "use", "order"}


def parse_rule(value):
    """Mirrors Rule.parse in FlClash (lib/models/clash_config.dart)."""
    fields = [item.strip() for item in value.split(",")]
    rule_type = fields[0].upper()
    rest = fields[1:]
    action = rule_type if rule_type in ACTION_VALUES else "DOMAIN"
    payload = None
    target = None
    params = []
    if action == "MATCH":
        target = rest[0] if rest else None
    elif action in HAS_COMMA_PAYLOAD:
        target = rest[-1] if rest else None
        payload = ",".join(rest[:-1]) if len(rest) > 1 else None
    else:
        payload = rest[0] if len(rest) > 0 else None
        target = rest[1] if len(rest) > 1 else None
        params = rest[2:]
    payload = payload if payload else None
    target = target if target else None
    return {
        "rule_action": action.replace("-", "_"),
        "content": None if action == "RULE-SET" else payload,
        "rule_provider": payload if action == "RULE-SET" else None,
        "rule_target": None if action == "SUB-RULE" else target,
        "sub_rule": target if action == "SUB-RULE" else None,
        "no_resolve": int("no-resolve" in params),
        "src": int("src" in params),
    }


def provider_options(provider):
    health = provider.get("health-check") or {}
    options = {
        "health-check": None,
        "filter": provider.get("filter"),
        "exclude-filter": provider.get("exclude-filter"),
        "override": {
            "additional-prefix": None,
            "additional-suffix": None,
            "udp": None,
            "skip-cert-verify": None,
            "ip-version": None,
        },
        "memberLayout": None,
    }
    if health.get("enable") is True:
        status = health.get("expected-status")
        options["health-check"] = {
            "url": health.get("url"),
            "interval": health.get("interval"),
            "timeout": health.get("timeout"),
            "lazy": health.get("lazy"),
            "expected-status": None if status is None else str(status),
        }
    override = provider.get("override")
    if isinstance(override, dict):
        for key in options["override"]:
            if override.get(key) is not None:
                options["override"][key] = override[key]
    return options


def build_rows(doc):
    if not isinstance(doc, dict):
        raise SystemExit("质量优选.yaml 内容不是有效的 YAML 映射")
    providers = doc.get("proxy-providers") or {}
    if len(providers) != 1:
        raise SystemExit("质量优选.yaml 里应当恰好有 1 个 proxy-provider，实际 %d 个" % len(providers))
    label, provider = next(iter(providers.items()))
    payload = provider.get("payload")
    if not isinstance(payload, list) or not payload:
        raise SystemExit("provider %s 没有内联节点 payload" % label)
    if provider.get("type") != "inline":
        raise SystemExit("provider %s 不是 inline 类型" % label)

    groups = []
    names = set()
    for group in doc.get("proxy-groups") or []:
        name = group.get("name")
        kind = group.get("type")
        if not name or kind not in GROUP_TYPES:
            raise SystemExit("分组不合法: %r" % (group,))
        if name in names:
            raise SystemExit("分组重名: %s" % name)
        names.add(name)
        definition = {}
        for key in GROUP_EXTRA_KEYS:
            if key in group and group[key] is not None:
                value = group[key]
                if key == "expected-status" and value is not None:
                    value = str(value)
                definition[key] = value
        groups.append({
            "name": name,
            "type": kind,
            "proxies": json.dumps(group["proxies"], ensure_ascii=False) if group.get("proxies") else None,
            "use": json.dumps(group["use"], ensure_ascii=False) if group.get("use") else None,
            "definition": json.dumps(definition, ensure_ascii=False),
        })
    if not groups:
        raise SystemExit("质量优选.yaml 里没有 proxy-groups")
    group_names = {g["name"] for g in groups}
    for g in groups:
        for ref in json.loads(g["proxies"] or "[]"):
            if ref not in group_names and ref not in DIRECT_TARGETS:
                raise SystemExit("分组 %s 的 proxies 引用了不存在的名字: %s" % (g["name"], ref))
        for ref in json.loads(g["use"] or "[]"):
            if ref != label:
                raise SystemExit("分组 %s 的 use 引用了不存在的 provider: %s" % (g["name"], ref))

    rules = []
    unknown_targets = {}
    for line in doc.get("rules") or []:
        rule = parse_rule(str(line))
        target = rule["sub_rule"] if rule["sub_rule"] is not None else rule["rule_target"]
        if rule["rule_action"] != "SUB_RULE" and target not in group_names and target not in DIRECT_TARGETS:
            unknown_targets[target] = unknown_targets.get(target, 0) + 1
        rules.append(rule)
    if not rules:
        raise SystemExit("质量优选.yaml 里没有 rules")
    return label, provider, groups, rules, unknown_targets


def next_ids(count, base=394210000000000000):
    return [base + random.randrange(0, 1 << 20) * 4096 + random.randrange(0, 4096) for _ in range(count)]


def usable_ids(con, ids):
    used = set()
    for table in ("profiles", "proxy_groups", "rules"):
        used.update(row[0] for row in con.execute("select id from %s" % table))
    result = []
    next_free = {}
    for i in ids:
        cand = next_free.get(i, i)
        while cand in used:
            cand += 1
        used.add(cand)
        next_free[i] = cand + 1
        result.append(cand)
    return result


def atomic_write_text(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = tempfile.NamedTemporaryFile(
        mode="w", encoding="utf-8", dir=path.parent, prefix=path.name + ".", suffix=".tmp", delete=False
    )
    tmp_path = Path(tmp.name)
    try:
        with tmp:
            tmp.write(text)
        os.replace(tmp_path, path)
    finally:
        tmp_path.unlink(missing_ok=True)


def load_prefs(prefs_path):
    try:
        prefs = json.loads(prefs_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SystemExit("无法读取 shared_preferences.json: %s" % exc)
    if not isinstance(prefs, dict):
        raise SystemExit("shared_preferences.json 结构不符：根节点不是 JSON 对象")
    raw_config = prefs.get("flutter.config")
    if not isinstance(raw_config, str):
        raise SystemExit("shared_preferences.json 结构不符：flutter.config 不是字符串")
    try:
        config = json.loads(raw_config)
    except json.JSONDecodeError as exc:
        raise SystemExit("shared_preferences.json 结构不符：flutter.config 不是合法 JSON: %s" % exc)
    if not isinstance(config, dict):
        raise SystemExit("shared_preferences.json 结构不符：flutter.config 不是 JSON 对象")
    return prefs, config


def snapshot(data_dir, backup_root):
    stamp = datetime.datetime.now().strftime("%Y%m%d-%H%M%S")
    dest = backup_root / ("linux-" + stamp)
    n = 1
    while dest.exists():
        dest = backup_root / ("linux-%s-%d" % (stamp, n))
        n += 1
    dest.mkdir(parents=True, exist_ok=False)
    with closing(sqlite3.connect(str(data_dir / "database.sqlite"))) as src, \
            closing(sqlite3.connect(str(dest / "database.sqlite"))) as dst:
        with dst:
            src.backup(dst)
    for name in ("shared_preferences.json", "config.yaml"):
        if (data_dir / name).exists():
            shutil.copy2(data_dir / name, dest / name)
    return dest


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--yaml", default=str(AUTO / "质量优选.yaml"))
    ap.add_argument("--profile-name", default=CUSTOM_LABEL)
    ap.add_argument("--apply", action="store_true")
    ap.add_argument("--no-backup", action="store_true", help=argparse.SUPPRESS)
    args = ap.parse_args()

    yaml_path = Path(args.yaml)
    if not yaml_path.is_file():
        raise SystemExit("找不到 %s" % yaml_path)
    doc = yaml.safe_load(yaml_path.read_text(encoding="utf-8"))
    label, provider, groups, rules, unknown_targets = build_rows(doc)
    payload = provider["payload"]
    print("provider=%s 节点=%d 分组=%d 规则=%d" % (label, len(payload), len(groups), len(rules)))
    if unknown_targets:
        print("警告：规则目标不在分组/内置目标里:", unknown_targets)

    db_path = CLASH / "database.sqlite"
    prefs_path = CLASH / "shared_preferences.json"
    for p in (db_path, prefs_path):
        if not p.exists():
            raise SystemExit("找不到 %s" % p)
    prefs, config = load_prefs(prefs_path)

    if args.apply:
        con = sqlite3.connect(str(db_path))
    else:
        con = sqlite3.connect(db_path.resolve().as_uri() + "?mode=ro", uri=True)
    with closing(con):
        con.execute("pragma foreign_keys=on")
        labels = {row[0] for row in con.execute("select label from profiles")}
        if label in labels:
            raise SystemExit("Profiles 里已经有同名 %s（已导入过？）" % label)
        if args.profile_name in labels:
            raise SystemExit("Profiles 里已经有同名 %s" % args.profile_name)

        ids = usable_ids(con, next_ids(2 + len(groups) + len(rules)))
        file_id = ids[0]
        custom_id = ids[1]
        group_ids = ids[2:2 + len(groups)]
        rule_ids = ids[2 + len(groups):]

        file_profile = {
            "id": file_id, "type": "file", "label": label, "current_group_name": None,
            "url": "", "age_secret_key": None, "last_update_date": int(time.time()),
            "extend_type": "standard", "script_id": None, "match_target": None,
            "exit_targets": "{}", "auto_update_duration_millis": 86400000,
            "subscription_info": None, "auto_update": 1, "selected_map": "{}",
            "unfold_set": "[]", "order": None, "overrides": None,
        }
        overrides = {
            "proxy-providers": {label: provider_options(provider)},
        }
        custom_profile = copy.deepcopy(file_profile)
        custom_profile.update({
            "id": custom_id, "type": "custom", "label": args.profile_name,
            "current_group_name": "Proxies", "auto_update": 0,
            "overrides": json.dumps(overrides, ensure_ascii=False),
        })
        if "Proxies" not in {g["name"] for g in groups}:
            custom_profile["current_group_name"] = groups[0]["name"]

        print("新 profile: file=%d (%s) custom=%d (%s) groups=%d rules=%d" % (
            file_id, label, custom_id, args.profile_name, len(groups), len(rules)))

        content = yaml.safe_dump({"proxies": payload}, allow_unicode=True, sort_keys=False, width=10 ** 6)
        profile_file = CLASH / "profiles" / ("%d.yaml" % file_id)

        if not args.apply:
            print("--- 演练模式，未写任何文件（加 --apply 才落盘）---")
            print("节点文件会写到", profile_file, "大小", len(content.encode()))
            print("overrides:", json.dumps(overrides, ensure_ascii=False)[:400], "...")
            return

        backup = None
        if not args.no_backup:
            backup = snapshot(CLASH, AUTO / "backups")
            print("已备份到", backup)

        atomic_write_text(profile_file, content)

        cols = list(file_profile.keys())
        sql_profile = "insert into profiles (%s) values (%s)" % (
            ",".join('"%s"' % c for c in cols), ",".join("?" * len(cols)))
        try:
            with con:
                con.execute(sql_profile, [file_profile[c] for c in cols])
                con.execute(sql_profile, [custom_profile[c] for c in cols])
                orders = generate_n_keys(len(groups))
                con.executemany(
                    'insert into proxy_groups (id, profile_id, name, type, proxies, use, definition, "order")'
                    " values (?,?,?,?,?,?,?,?)",
                    [
                        (gid, custom_id, g["name"], g["type"], g["proxies"], g["use"], g["definition"], order)
                        for gid, g, order in zip(group_ids, groups, orders)
                    ],
                )
                orders = generate_n_keys(len(rules))
                con.executemany(
                    'insert into rules (id, profile_id, rule_action, content, rule_target, rule_provider,'
                    ' sub_rule, no_resolve, src, "order", custom_exit) values (?,?,?,?,?,?,?,?,?,?,?)',
                    [
                        (rid, custom_id, r["rule_action"], r["content"], r["rule_target"],
                         r["rule_provider"], r["sub_rule"], r["no_resolve"], r["src"], order, 0)
                        for rid, r, order in zip(rule_ids, rules, orders)
                    ],
                )
        except Exception:
            profile_file.unlink(missing_ok=True)
            raise

    config["currentProfileId"] = custom_id
    prefs["flutter.config"] = json.dumps(config, ensure_ascii=False)
    atomic_write_text(prefs_path, json.dumps(prefs, ensure_ascii=False))

    print("完成：currentProfileId -> %d" % custom_id)
    if backup is not None:
        print(
            "回滚：先停止 FlClash，再把 %s 里的 database.sqlite / shared_preferences.json 拷回 %s，"
            "删除 database.sqlite-wal / database.sqlite-shm 后重启 FlClash" % (backup, CLASH)
        )


if __name__ == "__main__":
    main()
