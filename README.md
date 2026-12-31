<p align="center">
  <a href="assets/aph-logo.svg"><img src="https://cdn.jsdelivr.net/gh/ZimaBlueAI/APH@f62c6a0cb8313bce49580c9d03a1ccca9ad3ad7d/assets/aph-banner.svg" width="100%" alt="APH · Agent Privacy Hooks"></a>
</p>

<p align="center">
  <strong>中文</strong> &nbsp;·&nbsp; <a href="README.en.md" lang="en">English</a> &nbsp;·&nbsp; <a href="README.fr.md" lang="fr">Français</a>
</p>

# APH · 智能体隐私门禁

**哪些编程助手还在运行？如果助手尝试读取 SSH 私钥，谁来拦截？** APH 可以在本机查看助手活动、按策略检查工具调用，并在指定目录发生变化时提醒你。一个 Rust 可执行文件，支持 Windows、macOS 和 Linux，无需调用语言模型。

<p align="center">
  <a href="#快速开始">快速开始</a> &nbsp;·&nbsp; <a href="#查看活动">巡检</a> &nbsp;·&nbsp; <a href="#接入客户端">接入</a> &nbsp;·&nbsp; <a href="#监视文件">文件</a> &nbsp;·&nbsp; <a href="#离线文档">文档</a>
</p>

<p align="center">
  <a href="assets/aph-architecture.svg"><img src="https://cdn.jsdelivr.net/gh/ZimaBlueAI/APH@f62c6a0cb8313bce49580c9d03a1ccca9ad3ad7d/assets/aph-architecture.svg" width="840" alt="进程和日志生成活动快照，工具调用交给策略判定，文件变化触发告警。"></a>
</p>

**只看活动，安装后直接运行 `aph session` 即可。** 如需拦截工具调用，客户端必须在执行前调用 `aph check`，并按返回结果放行、请求确认或拒绝。

## 60 秒按问题找命令

| 你遇到的问题 | 直接复制执行 | 作用 |
| --- | --- | --- |
| 关窗后 CLI 还在后台偷跑 | `aph launch codex` | 代管启动，退出后自动清理**本次新增的**残留子进程 |
| 怀疑有孤儿进程或硬件探测子进程 | `aph proc-guard` | 只读体检并列出异常 PID（`--reap` 预览清理） |
| 想看客户端连了哪些外网/遥测域名 | `aph net-watch` | 按 PID 显示出站 IP/端口与离线 DNS 缓存（不解密 TLS） |
| 怕更新后偷偷塞入高熵原生扫描模块 | `aph client-audit --init-baseline` | 建立二进制与熵值基线，更新后再跑 `aph client-audit` |
| 怕模型静默删掉科研数据或笔记 | `aph run --preset research --lock-ro ./notes -- claude` | OS 只读锁 + 影子库快照回滚 + 弹窗警告 |
| 怕客户端只读偷看 `~/.ssh` / 机密目录 | `aph sandbox plan --workspace . --offline` | 生成 `.wsb` / `bwrap` / Seatbelt 隔离与只读审计脚本 |
| 怕 Agent/IDE 探测本地 IP 与地理位置 | `aph launch cursor --privacy-shield --with-net-proxy --upstream socks5h://127.0.0.1:1080` | L1-L4 屏蔽：禁 WebRTC/DNS/时区泄露 + 回环白名单代理 + 定位与防火墙 Kill-Switch |
| 机密项目仅限指定 Agent、禁 Git 推送/外传 | `aph vault add <id> --path <dir> --allow-agent antigravity` | 白名单门禁、传输层 `lock-git`、防搬运/`init-ignore`/`audit-sessions`/`sandbox`/`grant`（v0.5） |
| 会话日志膨胀且可能藏有密钥 | `aph session leaks --min-severity high` | 只读脱敏扫泄密；`aph session clean --mode slim` 预览瘦身 |

## 快速开始

已安装 Rust 和 Cargo 的用户，在仓库根目录选择一条命令。安装脚本会把程序、配置和离线文档复制到 `~/.aph/`，并将 `~/.aph/bin` 加入用户的 `PATH`。

**Windows · PowerShell**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

**macOS / Linux**

```sh
bash ./scripts/install.sh
```

已有预编译包时，解压后运行 `.\deploy.ps1` 或 `bash ./deploy.sh` 即可。重新打开终端，检查环境和当前策略，再查看七款助手的活动。

```sh
aph doctor
aph status
aph session --agent cursor,trae,qodor,orca,codewhale,deepseek-harness,opencode
```

最后一条命令显示匹配的进程数和近期日志文件。没有记录时，先用 `aph session --list` 核对工具名和支持的来源。

## 查看活动

v0.3.0 内置 **79 款编程助手和命令行工具**。其中 49 款可以检查进程名和候选日志目录，另外 30 款只匹配进程名。清单表示 APH 支持的范围，实际安装和运行情况以本机为准。

```sh
aph session --list
aph session --watch 5
```

默认查看过去 48 小时内的文件活动。`--watch 5` 在每轮结束后等待 5 秒。交互终端会显示进度和倒计时，按 **Ctrl+C** 结束巡检，助手仍会继续运行。用 `--no-color` 或 `NO_COLOR` 关闭颜色和动态效果。

| 想看什么 | 运行命令 |
| --- | --- |
| 持续查看 Cursor、TRAE 和 Qoder | `aph session --agent cursor,trae,qoder --watch 5` |
| 查询 Orca 和 OpenCode 最近 2 小时的日志活动 | `aph session --agent orca,opencode --hours 2` |
| 检查 Codex 的 Goal 与额度事件 | `aph session --agent codex` |

`qodor` 对应 Qoder，`codew` 和 `deepseek-tui` 对应 CodeWhale，`dsh` 对应 DeepSeek Harness。同一工具的别名会合并。

### 按子模块筛选

把 `./submodules` 换成本地子模块的父目录。先查看匹配到的工具，再采集三轮快照。

```sh
aph session --list --submodules "./submodules"
aph session --submodules "./submodules" --watch 5 --count 3 --format json
```

APH 用一级子目录名匹配已有清单，例如 Gemini CLI、Pi、ForgeCode、OpenHands 和 Hermes Agent。巡检不会读取子模块源码，也不会自动注册 Hook。每行 JSON 是一轮结果。`partial: true` 表示数据不完整，不能据此断定助手没有活动。

同名进程和日志更新只能作为线索。短命令、通用解释器进程和远程任务可能漏报。只有 Codex 会额外解析近期日志尾部的 Goal 与额度事件。

## 接入客户端

先用一条模拟请求试试策略。下面的命令适用于 PowerShell 和 Bash，只把路径字符串交给 APH 判断，不会读取私钥。

```sh
echo '{"tool_name":"Read","tool_input":{"file_path":"~/.ssh/id_rsa"}}' | aph check --agent cursor --format standard
```

在随附策略下，返回的 `decision` 应为 `deny`，`rule_id` 为 `CRED-001`。改用 `./README.md` 可测试放行。运行 `aph audit --today` 查看本地裁决记录。

1. 用 `aph install --agent cursor` 预览接入说明。加 `--apply` 只写入安装记录，仍需在客户端配置 Hook。
2. 让客户端在工具执行前把事件 JSON 通过标准输入传给 APH。收到 `allow` 才直接执行，`ask` 等待用户确认，`deny` 取消调用。
3. 在目标客户端用模拟数据验证这三种结果，尤其要确认被拒绝的操作没有执行。不同版本的 Hook 协议可能有差异。

### 适配示例

[Claude Code](adapters/claude-code/README.md) · [Antigravity](adapters/antigravity/README.md) · [Codex](adapters/codex/README.md) · [Grok Build](adapters/grok-build/README.md) · [OpenCode](adapters/opencode/README.md) · [CodeWhale](adapters/codewhale/README.md) · [TRAE, Qoder, DeepSeek Harness](adapters/domestic-agents/README.md)

<details>
<summary>策略、输出脱敏与其他检查</summary>

用 `aph status` 查看当前策略，`aph profile use research` 切换到科研策略。可选配置有 `default`、`commercial`、`research` 和 `strict`。默认审计不记录原始命令或载荷。

| 时机 | 用法 |
| --- | --- |
| 调用前 | `aph check` 检查身份探测、凭证、敏感文件、不可逆操作、策略篡改和网络请求。 |
| 返回工具输出时 | `aph sanitize --max-lines 80` 从标准输入接收输出，脱敏并限制行数。 |
| 任务结束前 | `aph gate-stop --verify-cmd "cargo test"` 运行指定的验证命令。只使用可信命令。 |
| 检查本地配置 | `aph verify` 列出文件指纹，`aph test --all` 运行十类自检。 |
| 审阅项目规则与扩展 | `aph rules-audit` 检查规则文件，`aph skill-scan` 检查扩展中的可疑内容。 |

科研规则覆盖生物与临床、地理信息、先进制造、物理仿真、化学与材料、数学与算法、国防与出口管制等领域。详见[科研策略](policies/research.toml)和[默认策略](policies/default.toml)。

</details>

## 监视文件

把 `./data` 换成测试目录。下面两条命令任选一条。第一条单独监视目录，第二条在启动 Codex 的同时监视目录。

```sh
aph watch --guard ./data --mode alert
aph run --guard ./data --mode alert -- codex
```

`alert` 模式只报告检测到的变化。使用 `rollback` 前，请先在测试副本上确认有可用的基线和快照。对必须留在本机的数据，还需要操作系统级隔离和本地推理。

## 宿主机反监控、代管启动与隔离（v0.4）

针对客户端宿主自身越权探测、退出 CLI 后后台幽灵进程驻留以及遥测外连，v0.4 新增 5 个零第三方依赖的纯安全 Rust 子命令（不修改/注入客户端、不伪造设备或地理指纹、不解密 HTTPS TLS）：

```sh
aph launch --list                                  # 查看已发现可代管启动的 CLI 与桌面端
aph launch codex -- --help                         # 代管启动并监控探测/遥测，退出后清理本次新增残留进程
aph proc-guard                                     # 检测 AI 客户端拉起的探测子进程 (HOST-PROBE-001) 与滞留进程
aph net-watch --firewall-draft                     # 按 PID 监测出站/遥测连接（离线 DNS 缓存）或生成防火墙草案
aph client-audit --init-baseline                   # 建立客户端二进制/原生模块 FNV-1a64 与香农熵基线
aph sandbox plan --workspace . --offline           # 生成 .wsb / bwrap / Seatbelt 隔离配置
aph sandbox audit-setup --protect ~/.ssh           # 生成内核只读访问审计命令（Event 4663 / auditd / fs_usage）
aph sandbox audit-check --live                     # 检查 AI 客户端只读越权访问受保护文件记录 (READ-SNOOP-001)
aph notify-octarus --url http://127.0.0.1:8080 --rule READ-SNOOP-001 --severity p0 --dry-run
```

可选联动：为 `watch` / `run` / `proc-guard` / `net-watch` / `client-audit` / `launch` / `sandbox audit-check` 传入 `--notify-octarus http://127.0.0.1:<port>`（及可选 `--octarus-lease <ID>`），并通过环境变量 `OCTARUS_APH_BRIDGE_HMAC_SECRET`（≥32 字节）或 `OCTARUS_OPERATOR_ADMIN_TOKEN` 提供鉴权，即可在零第三方依赖下向本机 Octarus 回环桥推送脱敏 P0/P1 告警（不传输原始命令、文件路径、内容或密钥）。

诚实边界：`aph net-watch` 仅观察 IP/端口与本机 DNS 缓存，无法透视 HTTPS/TLS 加密包内字段；抓「只读偷看」需要启用系统级审计（`audit-setup`）并由管理员授权；彻底阻止读取敏感目录应使用 `aph sandbox` 提供的操作系统隔离。

## IP 与地理位置屏蔽（Privacy Shield · L1–L4）

针对 Agent 与 Electron/Code IDE 读取本机网卡 IP、局域网拓扑、系统定位服务、WebRTC/DNS 泄露与遥测/GeoIP 探测，APH 提供四层纯安全 Rust（零第三方依赖、不篡改客户端二进制、不解密 TLS）防护：

```sh
# L1: 扩充 PRIVACY-001 规则与脱敏输出（内网/公网 IP、MAC/BSSID、高精度 GPS）
echo 'ip=192.168.1.42 mac=aa:bb:cc:dd:ee:ff' | aph sanitize --redact-net-geo

# L2 + L4: 净化时区/环境、禁用 Electron WebRTC 非代理 UDP，并内嵌回环域名白名单代理
aph launch cursor --privacy-shield --with-net-proxy --upstream socks5h://127.0.0.1:1080

# L3: 只读体检 + 生成可逆 OS 定位锁定与按进程防直连 Kill-Switch 防火墙脚本
aph privacy audit
aph privacy harden --agent cursor --proxy-port 18080 --out aph-harden.ps1
aph privacy harden --revert --out aph-revert.ps1

# L4: 独立启动回环白名单代理 / 生成隔离沙箱配置
aph net-proxy --bind 127.0.0.1:18080 --upstream socks5h://127.0.0.1:1080 --require-upstream
aph sandbox plan --workspace . --privacy-shield --proxy-port 18080
```

> **TCP/IP 物理边界**：只要访问云端模型 API，服务端必然在传输层看到连接来源的公网 IP；要隐藏真实出口公网 IP，必须使用 `--upstream` 经由你自己的代理/VPN/WireGuard 出口（配合 `--require-upstream` 与 L3 Kill-Switch 防直连），或配合 `--offline-local-only` 仅使用本机模型。

## 机密项目保险库与 Hook 接线（v0.5）

仅运行 `aph vault add` 不会自动拦截未接入 Hook 的客户端。完整启用流程（以下均为通用占位符，真实配置仅存本机 `~/.aph/confidential-projects.toml`）：

```sh
# 1) 登记机密项目并指定允许的 Agent 白名单
aph vault add example_lab --path /path/to/project --keyword "codename-alpha" --allow-agent antigravity

# 2) 将 APH Hook 真实合并写入客户端配置（自动备份为 .aph.bak，不覆盖现有脚本）
aph install --agent codex --apply        # 写入 ~/.codex/hooks.json（SessionStart/UserPromptSubmit/PreToolUse）
aph install --agent claude-code --apply  # 写入 ~/.claude/settings.json（不改动 ~/.claude/hooks/*.sh）

# 3) Codex 0.180+ 必做：在 Codex 内运行 /hooks 审查并信任全部 3 条 APH 条目
#    注意：未信任的 Hook 即使在 --yolo 模式下也会被静默跳过；
#    若旧后台 app-server 守护进程未重载 hooks.json，请完全重启 Codex 后再执行 /hooks。

# 4) 核对接线状态，并按需加固 Git 传输层、防索引忽略与离线沙箱
aph vault status                         # 确认未授权客户端显示 hook_wiring : WIRED
aph vault lock-git example_lab --apply
aph vault init-ignore example_lab --apply
aph vault sandbox example_lab
aph vault watch                          # 可选：在独立终端异步弹出拦截提醒，不阻塞 Hook
```

> **提示**：同步 `aph check` 默认毫秒级返回 JSON（不直接弹出 GUI 对话框，防止宿主机等待弹窗导致 10s 超时 fail-open）；桌面弹窗统一由独立运行的 `aph vault watch` 订阅 `audit.jsonl` 触发。详情见 [用户手册 §10](docs/user-guide.html#vault) 与 [最佳实践 · 场景 9](docs/best-practices.html#vault-wiring)。

## 检查与维护会话日志

第一条命令统计文件大小并列出最大的五个文件，跳过敏感内容扫描。第二条检查潜在泄露，报告高危及以上的发现。

```sh
aph session scan --no-secrets --top 5
aph session leaks --min-severity high
```

<details>
<summary>预览备份、瘦身和恢复</summary>

以下是三个独立的预览示例。恢复时请指向已有备份。核对清单和路径后，给选定的命令加上 `--apply` 才会写入。

```sh
aph session backup --to ./aph-backup --redact-backup
aph session clean --mode slim --min-size-mb 100 --keep-tail-mb 4
aph session restore --from ./aph-backup
```

脱敏备份无法还原被替换的密钥。新增的内置只读来源不会自动进入备份或清理范围。`~/.aph/session-sources.toml` 中的自定义来源可能参与维护，请只指定日志专用目录。配置示例见 [session-sources.example.toml](policies/session-sources.example.toml)。

</details>

## 离线文档

```sh
aph docs --lang zh --open
```

命令会在浏览器中打开本机文档。首页可以生成命令，页面顶部可切换中、英、法三种语言。也可以下载仓库后直接打开 `docs/index.html`。

[命令生成器](docs/index.html) · [用户手册](docs/user-guide.html) · [最佳实践](docs/best-practices.html) · [开发者指南](docs/developer-guide.html) · [构建与打包](docs/BUILD-MATRIX.md)

## 开发与贡献

Rust 工作区禁止 `unsafe` 代码，不依赖第三方 crate。修改检测规则时，请同时测试应该命中和应该放行的情形。提交误报或漏报时仅使用模拟数据，详见[贡献指南](CONTRIBUTING.md)。

```sh
cargo test --workspace
cargo build --release --workspace
```

## 许可与引用

APH 采用源码可得许可 `LicenseRef-APH-NC-NoClaude-1.0`。符合许可条件的非商业用户可免费使用。[许可全文](LICENSE)第 2B 条规定了 Anthropic / Claude 排除条款，第 2B(d) 条保留独立用户在本机保护自己 Claude Code 会话的权利。商业使用须事先取得[书面授权](COMMERCIAL-LICENSE.md)，请联系 [business@zimablueai.com](mailto:business@zimablueai.com)。

[v0.4.0](https://github.com/ZimaBlueAI/APH/tree/v0.4.0) · [CI](https://github.com/ZimaBlueAI/APH/actions/workflows/ci.yml) · [CITATION.cff](CITATION.cff) · [robots.txt](robots.txt) · [TDM-RESERVATION.json](TDM-RESERVATION.json)
