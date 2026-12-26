<p align="center"><img src="assets/aph-logo.svg" width="108" alt="APH logo"></p>

<h1 align="center">APH · Agent Privacy Hooks</h1>

<p align="center">
  <strong>智能体隐私门禁</strong> · ZimaBlueAI · <code>Privacy by Enforcement.</code>
</p>

<p align="center">
  <a href="https://github.com/ZimaBlueAI/APH/stargazers"><img src="https://img.shields.io/github/stars/ZimaBlueAI/APH?style=flat-square&color=8C5826" alt="GitHub Stars"></a>
  <a href="https://github.com/ZimaBlueAI/APH/network/members"><img src="https://img.shields.io/github/forks/ZimaBlueAI/APH?style=flat-square&color=3B668C" alt="GitHub Forks"></a>
  <a href="https://github.com/ZimaBlueAI/APH/releases"><img src="https://img.shields.io/github/v/tag/ZimaBlueAI/APH?style=flat-square&label=release&color=16212B" alt="Release Tag"></a>
  <a href="https://github.com/ZimaBlueAI/APH/actions"><img src="https://img.shields.io/github/actions/workflow/status/ZimaBlueAI/APH/ci.yml?style=flat-square&label=CI" alt="CI"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-APH_NC_%2B_NoClaude_1.0-8C5826?style=flat-square" alt="License"></a>
  <img src="https://img.shields.io/badge/Rust-%23!%5Bforbid(unsafe__code)%5D-16212B?style=flat-square" alt="Pure Safe Rust">
</p>

<p align="center"><strong>中文</strong> · <a href="README.en.md" lang="en">English</a> · <a href="README.fr.md" lang="fr">Français</a></p>

## 离线 HTML 文档中心（v0.3）

安装后可运行 `aph docs --open`，也可用 `aph docs --lang en --open` 或 `aph docs --lang fr --open`。页面顶部可随时切换语言。
- [文档门户与交互式命令生成器 (`docs/index.html`)](docs/index.html)
- [完整用户使用手册 (`docs/user-guide.html`)](docs/user-guide.html)
- [高频最佳实践剧本 (`docs/best-practices.html`)](docs/best-practices.html)
- [开发者与架构指南 (`docs/developer-guide.html`)](docs/developer-guide.html)

## 一句话描述

APH 是运行在本机的 AI 编程智能体执行门禁：在 Claude Code、Codex、Antigravity 等 Agent 调用工具之前，由一个纯安全 Rust 程序按 TOML 策略强制判定 `ALLOW / ASK / DENY`，拦截身份与位置探测、凭证读取、科研数据访问、硬删除和安全配置篡改，并对后台会话与 Goal 续跑做只读巡检。全程本地运行，不联网，不调用模型，不保存原始命令。

> English: APH enforces local privacy and safety policy *before* AI coding agents run tools. A single Pure Safe Rust binary (`#![forbid(unsafe_code)]`, zero external crates), shared by thin adapters for Claude Code, Codex and Antigravity, decides allow / ask / deny, keeps a redacted local audit trail, and inspects background sessions — offline, model-free, telemetry-free.

### 名称释义

- **Agent**：保护对象是会自行调用工具的 AI 编程智能体，而不是人类终端会话。
- **Privacy**：首要目标是身份、凭证、科研数据与商业机密不被意外探测或外泄。
- **Hooks**：实现位置在 Agent 的工具调用钩子上，规则由程序执行，不依赖模型自觉遵守提示词。
- **中文名「智能体隐私门禁」**：门禁意味着在动作发生前落闸，而不是事后追查。

它是 **Agent Privacy Guard** 路线中的第一阶段（Layer 2：工具调用门禁）。

<p align="center"><img src="assets/aph-architecture.svg" width="560" alt="APH architecture"></p>

## 「道高一尺」v1 → v2 防御升级与参考包装器

从单机 Shell 脚本 [`block-system-settings.sh`](hooks/legacy-upgraded/block-system-settings-v2.sh) 与 [`block-hard-delete.sh`](hooks/legacy-upgraded/block-hard-delete-v2.sh) 升级而来，专门补齐间接绕过与自身泄密漏洞（严格限定为本地防御性隐私保护，**不提供**地理位置伪造或服务商合规绕过）：

| 维度 | v1 单机脚本 | v2 APH Pure Safe Rust 引擎 |
|---|---|---|
| 身份/系统探测 (`PRIVACY-001`) | 匹配直接 Shell 关键字 | 新增拦截 `python/node/pwsh/.NET` 间接探针（`socket.gethostname`、`uuid.getnode`、`[timezoneinfo]`、注册表查询）及 `Read/view_file` 读取 `/etc/machine-id`、`/etc/hostname` |
| 硬删除拦截 (`FS-001`) | 分段匹配 `rm`/`Remove-Item`，存在 `RM-AUTHORIZED` 文本口子 | 新增拦截 `python/node/perl/ruby` 间接删文件、`git clean -f`、`git reset --hard`、`truncate -s 0`、`dd of=`；**移除可被 Agent 自签的逃生字符串** |
| 审计日志 (`Audit Guard`) | 追加原始 `$cmd`（可能二次泄露密钥） | `store_raw_commands = false`，仅记时间戳、规则编号、工具名与裁决 |
| 异常兜底 | 缺 `jq` 回退原始文本，部分异常易放行 | 明确 **Fail-closed**（`on_parse_error = "deny"`，>2 MiB 载荷拒绝） |

## 功能范围

| 模块 | 优先级 | 功能 |
|---|---|---|
| Identity Guard | P0 | 拦截未经授权的身份、位置及设备信息探测 |
| Credential Guard | P0 | 保护 SSH Key、API Key、Token、Cookie |
| Research Guard | P0 | 保护科研数据及商业机密目录 |
| Operation Guard | P0 | 硬删除、不可逆清理与解释器间接删除拦截 |
| Hook Integrity | P0 | 防止 Agent 修改安全策略与 Hook 配置 |
| Audit Guard | P0 | 本地脱敏审计，默认不存原始命令与载荷 |
| Network Guard | P1 | 未授权联网与文件上传审批 |
| Session Guard | P1 | 后台会话与 Goal 续跑只读巡检（`aph session`，支持持续刷新） |
| Content DLP | P2 | 工具输出中的密钥脱敏（`aph sanitize`） |

## 全局安装与随处使用（Windows / macOS / Linux）

一键编译安装为全局命令：二进制落盘在 `~/.aph/bin/aph`（Windows 为 `%USERPROFILE%\.aph\bin\aph.exe`），同步 `policies/`、`rules/`、`hooks/`、`adapters/` 到 `~/.aph/`，并自动加入用户 `PATH`。安装后在**任意目录**新开终端均可直接执行 `aph`（不会修改已有的 `~/.claude/hooks/`、`audit.jsonl` 或 `state.toml`）：

- **Windows (PowerShell)**：

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

  安装器默认编译 `--release`，写入 `%USERPROFILE%\.aph\bin\aph.exe` 并自动将 `%USERPROFILE%\.aph\bin` 加入用户环境变量 `PATH`；新开任意 PowerShell、CMD 或 Git Bash 即可随处执行：

```powershell
aph doctor
aph verify
aph status
aph session --agent all
```

- **macOS / Linux (zsh / bash)**：

```bash
bash ./scripts/install.sh
```

  默认编译 `--release`，安装到 `~/.aph/bin/aph`，自动在 `~/.zshrc`（macOS）或既有 `~/.bashrc` / `~/.bash_profile` / `~/.profile` 写入受标记管理的 `PATH` 块（如存在 `~/.local/bin` 还会额外建立软链接）。当前终端执行 `source ~/.zshrc`（或重开终端）后即可随处调用 `aph`。

- **零编译预构建包一键部署（无需目标机安装 Rust，如 VOLC / 昇腾 / 服务器 / 实验机）**：
  从 GitHub Release 下载对应架构压缩包后解压运行 `deploy.ps1`（Windows）或 `bash ./deploy.sh`（Linux / macOS），或直接运行引导脚本自动识别架构并校验 SHA-256：
  - Linux / macOS：`bash ./scripts/bootstrap-install.sh --tag v0.2.0`
  - Windows：`powershell -ExecutionPolicy Bypass -File .\scripts\bootstrap-install.ps1 -Tag v0.2.0`
  - 多架构打包（x86_64 / ARM64 / musl / Apple Silicon / Intel / Surface Pro 11）与全平台 Release 收集流程见 [`docs/BUILD-MATRIX.md`](docs/BUILD-MATRIX.md)。

- **卸载（默认干跑预览，加 `-Confirm` / `--confirm` 执行）**：

```powershell
# Windows
powershell -ExecutionPolicy Bypass -File .\scripts\uninstall.ps1 -Confirm
```

```bash
# macOS / Linux
bash ./scripts/uninstall.sh --confirm
```

## 统一命令

```bash
aph doctor                          # 检测已安装的 Agent 与 Hook 能力
aph install --agent claude-code     # 安装预览（默认干跑，--apply 才写入）
aph install --agent codex
aph install --agent antigravity
aph status                          # 当前策略与九个模块状态
aph profile use research            # 切换策略：default | commercial | research | strict
aph audit --today                   # 本地脱敏审计
aph test --all                      # 九类安全测试
aph verify                          # 策略与 Hook 文件完整性校验
aph session --agent all             # 多工具本地巡检（Codex 额外统计 goal 触发与额度超限）
aph uninstall                       # 卸载预览（--apply 执行）

# 由 Agent Hook 调用（支持 --format standard | claude-code | antigravity）
aph check --agent claude-code|codex|antigravity|grok-build|opencode|codewhale|deepseek-harness|workbuddy|trae|qoder|generic
aph sanitize [--max-lines 80]                    # PostToolUse 密钥脱敏 + 超长日志省 Token 截断
aph gate-stop [--verify-cmd "cargo test"] [--assert-conservation in.fasta::out.fasta]

# v0.3 新增：伴随式文件防静默篡改哨兵 & 离线 HTML 文档
aph run --guard ./data --lock-ro ./notes --mode rollback -- claude
aph watch --preset research --once
aph docs --open

# 提效、省 Token 与供应链安全
aph rules-audit [--include-global]                # 审计 AGENTS.md/CLAUDE.md 膨胀与可卸载到 Hook 的禁令
aph rules-init [--target agents|claude|gemini]    # 生成 <=55 行高杠杆规则模板（含 GOAL/CONTEXT/BOUNDARY/VERIFY）
aph skill-scan [--include-global]                 # 扫描 Skills/插件/MCP 中的隐藏注入、外传脚本与未锁版本 npm/npx
```

## 在多端 Agent 中接入（含国产客户端、OpenCode、CodeWhale）

| 客户端 | PreToolUse / 工具前门禁 | Session 巡检/扫描 | 协议与状态 |
|---|---|---|---|
| Claude Code | `aph check --agent claude-code` | `aph session scan --agent claude-code` | 已按 `hookSpecificOutput` 契约实现 |
| Antigravity | `aph check --agent antigravity` | `aph session scan --agent antigravity` | 已按 `hooks.json` camelCase 契约实现 |
| Grok Build (`grok`) | `aph check --agent grok-build --format standard` | `aph session scan --agent grok-build` | 见 [`adapters/grok-build`](adapters/grok-build/README.md)，注意手动开启内置沙箱 |
| Codex | `aph check --agent codex --format standard` | `aph session --agent codex` | 需在当前 Codex 版本上实测 Hook 协议 |
| Cursor / Orca | `aph check --agent cursor --format standard`（或 `orca`） | `aph session --agent cursor,orca` | 通用事件桥接，需客户端执行返回决策 |
| OpenCode | `tool.execute.before` 插件（见 [`adapters/opencode`](adapters/opencode/README.md)） | `aph session scan --agent opencode` | 提供 TS 插件模板（`--format standard`），需在目标版本实测 |
| CodeWhale | `aph check --agent codewhale --format standard` | `aph session scan --agent codewhale` | 提供接入模板（[`adapters/codewhale`](adapters/codewhale/README.md)），需在目标版本实测 |
| 国产客户端（DeepSeek Harness / WorkBuddy / CodeBuddy / TRAE / Qoder / Kimi / 豆包 / Qwen Code / MiniMax） | `aph check --agent <name> --format standard\|claude-code` | `aph session scan --agent ...` | 提供双协议接入模板（[`adapters/domestic-agents`](adapters/domestic-agents/README.md)），需按各客户端当前版本实测确认 |

原有的 `~/.claude/hooks/block-hard-delete.sh` 与 `block-system-settings.sh` 不会被修改，可与 APH 并存。

## 七大科研与工程涉密领域防护（PreToolUse + 泄密扫描）

`Research Guard` 与 `aph session leaks` 除生物学（基因组/临床病历 `.fastq`/`.vcf`/`.bam`）外，已扩展覆盖 **7 大涉密学科与工程域**（通过精细边界正则 + 校验和降低普通代码误报）：

- **国防科技与出口管制 (`LEAK-DEFENSE` / `RESEARCH-DEFENSE`)**：`ITAR`、`ECCN`、`MIL-STD`、`GJB-`、雷达散射截面、制导律、火控算法、电子对抗、`秘密★`/`机密★`/`绝密★`。
- **先进制造与半导体 EDA (`LEAK-MFG` / `RESEARCH-MFG`)**：`.gds`/`.gdsii`/`.oas`/`.spef`、`PDK/DRC/LVS`、光刻工艺、晶圆良率，以及 `.step`/`.stp`/`.iges`/`.sldprt`/`.catpart`、五轴加工等精密 CAD/CAM。
- **地理信息位置 (`LEAK-GEO` / `RESEARCH-GEO`)**：`.shp`/`.geojson`/`.geotiff`/`.laz`/`.gpkg`、`CGCS2000`、涉密测绘、高精度点云，以及带经纬度标签的高精度坐标（输出脱敏提示，绝不回显数字原文）。
- **物理与核仿真 (`LEAK-PHYSICS` / `RESEARCH-PHYSICS`)**：`.mcnp`/`.openmc`/`.mph`、`Geant4`、中子输运、等离子体约束 / 托卡马克、同位素分离、量子芯片版图。
- **化学与材料配方 (`LEAK-CHEM` / `RESEARCH-CHEM`)**：`.mol2`/`.cif`/`.gjf`/`.vasp`/`POSCAR`、合成路线、催化剂配方、电解液配方、含能材料。
- **生物与临床数据 (`LEAK-BIO` / `RESEARCH-001`)**：`raw_genomic_data`、`patient_records`、`.fastq`/`.vcf`/`.bam`/`.cram`、临床试验原始数据。
- **数学与核心算法 (`LEAK-MATH` / `RESEARCH-MATH`)**：未公开证明、`cryptanalysis`、S 盒/格密码陷门、核心求解器、`trading_alpha` / 量化因子库。

## 查看本机编程助手的活动

```powershell
aph session --agent cursor,trae,qodor,orca,codewhale,deepseek-harness,opencode
aph session --watch 5
```

第一条命令只读检查七款常用工具。第二条命令轮询所有内置和自定义来源，每轮结束后等待 5 秒，按 Ctrl+C 停止。使用 `aph session --list` 区分仅匹配进程名的工具与配置了日志目录的工具。别名 `qodor` 归入 `qoder`，`codew` 和 `deepseek-tui` 归入 `codewhale`，`dsh` 归入 `deepseek-harness`。

```powershell
aph session --list --submodules "./submodules"
aph session --submodules "./submodules" --watch 5 --count 3 --format json
```

`--submodules` 只用一级目录名筛选已有工具，包含 Gemini CLI、Pi、ForgeCode、JCode、OpenHarness、OpenHands、Hermes Agent、OpenClaw、TeamAI CLI 等。目录存在只说明有该子模块。巡检不读取子模块源码，也不自动注册 Hook。每行 JSON 是一次快照，含进程数、目录数、近期文件统计和部分结果标记。终端显示可用 `--no-color` 关闭动态效果。

同名进程、日志更新都只是活动迹象。短命令、云端任务与通用解释器进程可能无法识别。详见[用户手册](docs/user-guide.html#monitor)和[巡检字段与扩展说明](docs/developer-guide.html#monitor)。

## 后台会话巡检与清理瘦身 / 泄密扫描

[`tools/session-check/`](tools/session-check/README.md) 收录 `codex-check.ps1` 与 `codex-check.sh`（运行提示为中英双语）。`aph session` 是它们的 Rust 原生版，并进一步提供跨海外与国产主流 AI Agent 的体积扫描、隐私泄密告警、备份、瘦身与恢复能力（**写入/删除类子命令全部默认干跑，传入 `--apply` 才落盘**）：

- **已内置支持的海外与开源 Agent**：`codex`、`claude-code`、`antigravity`、`grok-build`（`~/.grok/agent-host-daemon/{sessions,attempts,projects}`）、`opencode`、`codewhale`、`gemini-cli`、`cursor`、`orca`、`windsurf`、`aider`、`cline`、`roo-code`。
- **已内置支持的国产 Agent**：`deepseek-harness`（`~/.deepseek` + `@deepseek-ai/dsh-desktop`）、`workbuddy`（`~/.workbuddy` + `WorkBuddy/logs`）、`codebuddy`（`~/.codebuddy` + `CodeBuddy` / `CodeBuddyExtension`）、`trae`（`Trae` / `Trae CN` / `TRAE SOLO` / `~/.trae`）、`qoder`（`~/.qoder` / `~/.qoder-cn` + 桌面端日志）、`kimi`、`doubao`、`qwen-code` / `lingma`、`minimax`、`iflow`、`openclaw`，并可继续通过 `~/.aph/session-sources.toml` 与 `--extra-dir` 接入任意新 Agent。

```bash
# 1. 只读总览：统计各 Agent 体积 + Top 大文件 + 隐私与机密泄露安全提示
aph session scan
aph session scan --extra-dir openclaw=~/.openclaw/logs --deep-scan

# 2. 专项泄密检查：扫描私钥、API Key、Bearer/DB 口令、校验通过的身份证号与科研机密标记
#    （输出严格脱敏摘要，绝不回显原始密钥；大文件默认采样头尾，加 --deep-scan 做全量扫描）
aph session leaks --min-severity high

# 3. 只归档不删除：可自定义备份目标路径，可选 --redact-backup 自动对备份内容脱敏
aph session backup --to D:/Backups/aph-sessions --older-than-days 7 --redact-backup --apply

# 4. 清理与瘦身（先备份后处理，15 分钟内活跃文件默认受保护）：
#    - 哪些保留：--keep-days 14 / --keep-latest 5 / --keep-match 关键词
#    - 保留到哪：--backup-dir <目录>（或 ~/.aph/session-sources.toml [defaults] backup_dir）
#    - 瘦身模式：--mode slim 仅原地保留最后 N MB/行完整 JSONL 记录，原全量文件先入备份
#    - 互动逐条决策：-i / --interactive 逐一决定保留、删除或瘦身
aph session clean --mode slim --min-size-mb 100 --keep-tail-mb 4 --backup-dir D:/Backups/aph-clean
aph session clean --only-leaks --redact-backup --mode prune --apply

# 5. 按 manifest.json 做 FNV-1a64 校验后安全恢复
aph session restore --from D:/Backups/aph-clean --apply
```

自定义目录示例见 [`policies/session-sources.example.toml`](policies/session-sources.example.toml)。

## 核心工程约束

- Pure Safe Rust，所有 crate 启用 `#![forbid(unsafe_code)]`，零第三方 crate。
- Windows、macOS、Linux 原生二进制，不依赖 Python、Node.js 或 `jq`。
- 不调用云端模型，不发送 Telemetry、Analytics 或 Crash Report。
- 不保存原始命令及敏感内容；不使用 Agent 能自行生成的字符串作为授权凭证。
- 不修改用户原有 Hook；安装与卸载默认干跑。
- 不伪造地理位置、账户身份，不绕过服务商的合规检查。
- 明确区分 Hook 级防护（Layer 2）与操作系统级隔离（Layer 3）。

## 许可（中英双语 · 非商业 + No Claude 排除条款 · 支持中美法律）

**SPDX: `LicenseRef-APH-NC-NoClaude-1.0` — 非商业免费 + 禁止 Anthropic / Claude 排除条款（Section 2B）+ 商业使用须申请书面授权；完整 [`LICENSE`](LICENSE) 与 [`COMMERCIAL-LICENSE.md`](COMMERCIAL-LICENSE.md) 均提供中英双语文本，同时衔接中华人民共和国法律与美国法律，并附带 [`robots.txt`](robots.txt) 与 [`TDM-RESERVATION.json`](TDM-RESERVATION.json) 机器可读声明：**

- **非商业使用（非排除方）**：[PolyForm Noncommercial License 1.0.0](LICENSE) + 第 2B 条 No-Claude 排除条款，适用于个人、高校、公共科研机构与非营利组织。
- **禁止 Anthropic / Claude 排除条款（Section 2B）**：参考 `MITNC-1.0` 第 2 条核心结构，明确禁止 `Anthropic, PBC` 及其 `Claude`、`Claude Code`、`ClaudeBot`、`Claude-Web`、`Claude-User`、`Claude-SearchBot`、`anthropic-ai` 等系统与管道复制、爬取、训练、微调、蒸馏或评估本软件，并作出 **EU Directive 2019/790 Art. 4(3)** 文本与数据挖掘（TDM）退出声明。
- **★ 独立用户工具选择权豁免（Section 2B(d)）**：不限制普通独立用户（或已获商业授权用户）在本地运行 APH 来监控、防护、审计自己使用的 Claude Code 会话。
- **商业使用**：须事先取得 ZimaBlueAI 书面授权（提供中国法 PRC 合同文本与美国 Delaware 法合同文本，详见 [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md)，联系 `business@zimablueai.com`）。
- **中美双法域依据**：美国法下基于 `17 U.S.C. § 106` 界定许可范围，并含 `UCC § 2-316` 显著 `AS-IS` 免责与特拉华州法适用；中国法下衔接《著作权法》第十/五十二/五十三条、《反不正当竞争法》第十二条、《生成式人工智能服务管理暂行办法》第七条及《民法典》第五百零六条强制保留条款，同时衔接《网络安全法》《数据安全法》《个人信息保护法》。两者均严禁用于地理位置伪造或服务商风控规避。

> 因含非商业与 No-Claude 排除限制，本项目属于「源码可得（source-available）」而非 OSI 定义的开源许可。

## 引用与社区（Citation, Stars & Forks）

欢迎 Star、Fork 规则库或提交误报/漏报样本（见 [CONTRIBUTING.md](CONTRIBUTING.md)）。仓库内已包含标准 [`CITATION.cff`](CITATION.cff)，GitHub 右侧栏会自动生成引用卡片；BibTeX 示例：

```bibtex
@software{ZimaBlueAI_APH_2026,
  author       = {Feng, Binxiao (BENM) and ZimaBlueAI},
  title        = {{APH: Agent Privacy Hooks (Privacy by Enforcement)}},
  year         = {2026},
  month        = {12},
  version      = {0.1.1},
  url          = {https://github.com/ZimaBlueAI/APH},
  license      = {PolyForm-Noncommercial-1.0.0}
}
```

<p align="center">
  <a href="https://star-history.com/#ZimaBlueAI/APH&Date">
    <img src="https://api.star-history.com/svg?repos=ZimaBlueAI/APH&type=Date" alt="Star History Chart" width="560">
  </a>
</p>

## 当前交付边界

`session`、`session scan` 和 `session leaks` 共用只读来源。新内置只读目录不自动加入备份和清理。自定义来源会参与维护，请只指向日志专用目录。Codex 与 Antigravity 的实机 Hook 协议仍需在目标版本上逐一实测。APH 是防止意外访问与意外泄露的门禁；必须保证不出本地的数据，仍需操作系统隔离与本地推理作为最终边界。
