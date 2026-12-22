# auto_proxy

为 [FlClash](https://github.com/concord-net/FlClash)（Windows / Linux）合并多份订阅，按出口国家和 IP 类型生成自动故障切换配置。

默认顺序是 **新加坡 → 日本 → 美国**。国家优先于 IP 类型，所以可用的新加坡机房线路会排在日本家宽之前。脚本负责检测并排序，日常连通性检查与故障切换由 [Mihomo](https://wiki.metacubex.one/config/proxy-groups/fallback/) 负责。

## 选择用法

| 目的 | 操作 | 结果 |
| --- | --- | --- |
| 按节点名称生成配置 | `python build.py` | `自动切换.yaml`，不发出质量查询 |
| 检测实际出口，预览新排序 | `python quality.py` 或双击 `检测一次.cmd` | `质量优选.yaml` 和 `质量报告.md`，不改 FlClash |
| 更新已导入的实测版 | `python quality.py --apply` | 重新检测、备份并更新专用节点文件 |

生成的配置、报告、状态和备份均在 `%LOCALAPPDATA%\AutoProxy`（Linux 为 `~/.local/share/AutoProxy`）。`--apply` 还会同步 FlClash 中的专用节点文件。**配置及备份含订阅链接或代理凭据，报告含节点名称，请勿公开这些文件。** 项目不包含可用节点，也不会自动创建计划任务。

## 使用前检查

- Windows x64，Python 3.10 或更高版本。开发时使用 Python 3.12 和 FlClash 0.9.6。
- 脚本从 `%APPDATA%\com.follow\clash` 读取 FlClash 数据库和各 URL 订阅的本地缓存。只合并顶层 `proxies` 中有目标国家名称的来源。缓存文件缺失、为空或返回 HTML 错误页时，本次生成或同步中止，原文件保留。请在 FlClash 中更新订阅后重试。
- 参与合并的订阅中，至少一份须在 `proxy-groups` 中包含主策略组 `Proxies`，且有 `rules` 列表。满足条件且 ID 最大的订阅提供分流模板，其他订阅仍可提供节点。`自动切换` 为生成的故障切换组保留。
- 脚本保留模板规则及兼容的服务组默认去向，不复制 DNS、入站、控制端口和外部规则集。规则直接引用 `HK`、`TW` 或外部规则集时，导入前需自行适配。自定义组名、链式代理、仅引用外部提供方的订阅也需自行适配。

## 安装

在项目目录打开 PowerShell，通过虚拟环境安装 Python 依赖。

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

仅按名称排序可以直接运行 `.\.venv\Scripts\python.exe build.py`。检测真实出口还需要独立的 [Mihomo v1.19.35](https://github.com/MetaCubeX/mihomo/releases/tag/v1.19.35) 内核。以下命令从官方发行页下载 Windows x64 版本，并在解压前核对 SHA-256。

```powershell
$tools = Join-Path $env:LOCALAPPDATA 'AutoProxy\tools'
New-Item -ItemType Directory -Path $tools -Force | Out-Null
$zip = Join-Path $tools 'mihomo-v1.19.35.zip'
$url = 'https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-windows-amd64-v1-v1.19.35.zip'
Invoke-WebRequest -Uri $url -OutFile $zip
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne '41c6bb95874d4975a4438e7afbebbb148cfc3167bf81d421a7243ceb9a338962') {
    throw 'Mihomo archive checksum mismatch'
}
Expand-Archive -LiteralPath $zip -DestinationPath $tools -Force
```

脚本会再次校验 `mihomo-windows-amd64-v1.exe`。其他版本的内核需要重新验证兼容性并调整 `probe.py` 中的哈希值。

## Linux（本机）

路径：脚本输出 `~/.local/share/AutoProxy`（可用 `XDG_DATA_HOME` 改写），FlClash 数据在 `~/.local/share/com.follow.clash`。以下以本机 `~/workspace/auto_proxy` 为准。

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
# 独立内核 mihomo-linux-amd64-v1（v1.19.35，脚本会校验其 SHA-256）
mkdir -p ~/.local/share/AutoProxy/tools
curl -L --http1.1 -o /tmp/mihomo.gz https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-v1-v1.19.35.gz
gunzip -c /tmp/mihomo.gz > ~/.local/share/AutoProxy/tools/mihomo-linux-amd64-v1
chmod +x ~/.local/share/AutoProxy/tools/mihomo-linux-amd64-v1
```

检测与更新：

```bash
./检测一次.sh            # 等同 quality.py：生成 质量优选.yaml / 质量报告.md
./检测一次.sh --apply    # 重新检测并更新已导入的专用节点文件
```

第一次导入（需要 FlClash 正在运行；脚本会停掉它、写库、重启并自检，失败自动回滚）：

```bash
.venv/bin/python apply_linux.py
```

它做的是 FlClash「配置 → ＋ → 自定义 → 导入 → 通过文件导入 质量优选.yaml」的等价操作：建一个 file 节点配置 `AutoProxy-…`（`profiles/<id>.yaml`）、一个 custom 配置 `AutoProxy 质量优选`（分组 + 规则，overrides 挂 proxy-providers），并把 `currentProfileId` 切到新配置。相关脚本：`flclash_import.py` 写 FlClash 数据库，`_indexing.py` 是 FlClash `indexing.dart` 的 Python 移植（生成排序键）。执行前的数据库与 `shared_preferences.json` 备份在 `~/.local/share/AutoProxy/backups/linux-<时间>/`，手动回滚时先停止 FlClash，再将它们拷回 FlClash 数据目录并删除可能残留的 `database.sqlite-wal` / `database.sqlite-shm` 后重启即可。

注意：本机 curl（OpenSSL 3.5）默认 ClientHello 带 X25519MLKEM768，经这些 SS+obfs 节点访问部分 HTTPS 站点会意外断连（`curl --curves X25519`、Python ssl 和浏览器正常），所以 `apply_linux.py` 的连通性自检用 Python TLS，不用 curl。

## 第一次运行

1. 在 FlClash 中更新原订阅。双击 `检测一次.cmd`，或运行 `.\.venv\Scripts\python.exe quality.py`。双击时优先使用项目的 `.venv`，其次是 `%USERPROFILE%\miniconda3\envs\codex\python.exe`，最后使用 PATH 中的 `python`。
2. 打开 `%LOCALAPPDATA%\AutoProxy\质量报告.md`，查看国家、类型、风险标记和候选顺序。
3. 在 FlClash 选择 **配置 → ＋ → 自定义 → 导入 → 通过文件导入**，选择 `质量优选.yaml`。请新建空白自定义配置，避免覆盖原配置。按名称排序时选择 `自动切换.yaml`。
4. 启用新配置，保持 **规则** 模式，确认 **Proxies → 自动切换**。手动固定节点可能影响自动回切。需要恢复时直接选回原配置。

### 后续同步

实测版通过自定义导入生成一个名为 `AutoProxy-…` 的本地节点文件。请保留它、原订阅和 `quality-state.json`。普通文件导入只能使用当次快照。

```powershell
.\.venv\Scripts\python.exe quality.py --apply
```

脚本只写入唯一匹配且通过内容检查的专用节点文件，变化前把原文件逐字节备份到输出目录的 `上次节点备份.yaml`，仅保留上一次。原始订阅、FlClash 数据库和系统代理设置均不修改。同步只更新节点，分流规则变动时需要重新导入。需要定期检测时，可以让 Windows 任务计划程序以当前用户运行上述命令。

## 排序与隐私

- 按节点名称筛选三国候选。检测时启动临时 Mihomo，每个节点使用带随机认证的回环地址端口。结束后退出，不额外常驻。
- 每条候选线路分别访问 [IPQuery](https://ipquery.io/developers/api) 和 [ident.me](https://ident.me/json)。服务可见出口 IP 和请求时间。脚本不把订阅链接、代理密码或节点名发给查询服务，不在报告或缓存中写入原始出口 IP。
- 一个来源的字段异常时，仍采用其他有效字段。若两个来源返回的国家冲突，或实测出口不在目标国家内，当轮排除该节点。
- 国家内按家宽、住宅、商业、移动、未知、机房排序。同类按风险加权分从低到高排列，VPN 加 15 分、代理加 20 分、Tor 加 70 分，多个标记累加。无风险数据不代表没有风险。
- “家宽”要求名称含家宽类标记并且检测为住宅。任一来源明确提示机房时优先采用机房判断。第三方数据库可能误判，检测结果不能证明是独享住宅 IP。
- 单个节点查不到国家时，最多沿用七天内同一节点的结果。没有缓存则放在名称所示国家的末尾。不足一半候选返回国家或没有确认的目标出口时保留原配置。
- 配置启用后，Mihomo 通过候选节点请求 Google 的 `https://www.gstatic.com/generate_204`。按需检查间隔 120 秒，超时 5 秒。检测会消耗流量。故障转移作用于后续连接，已建立的会话可能需要重连。

## 本地测试

```powershell
.\.venv\Scripts\python.exe -m unittest -v test_quality
.\.venv\Scripts\python.exe verify.py
```

单元测试覆盖缓存与模板选择、双源判断、排序及写入失败时的文件保护。测试使用模拟订阅、临时数据库和本机 HTTP 服务，无需私人配置或真实代理。没有独立内核时，单元测试会跳过依赖内核的用例。`verify.py` 需要已安装的指定内核，用于演练多个来源的节点排序、断线切换和恢复回切。
