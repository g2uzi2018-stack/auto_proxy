#!/usr/bin/env bash
# Linux 版「检测一次」：检测候选节点并生成 质量优选.yaml / 质量报告.md，不改 FlClash。
# 更新已导入的实测版节点文件：./检测一次.sh --apply
set -euo pipefail
cd "$(dirname "$0")"
PY=.venv/bin/python
if [ ! -x "$PY" ]; then
    PY=python3
fi
export PYTHONUTF8=1
"$PY" quality.py "$@"
