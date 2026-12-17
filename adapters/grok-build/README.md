# APH Adapter for Grok Build (`grok`) & Cursor Agent Host

Grok Build（x.ai / Cursor 终端编程智能体）默认在 Linux Landlock / macOS Seatbelt 沙箱下运行，请注意在配置中确认启用沙箱（部分版本默认关闭）。

## 1. 接入工具调用与收尾门禁

- **PreToolUse / 工具调用前门禁**：
  ```bash
  aph check --agent grok-build --format standard
  ```
- **工具输出脱敏 + 省 Token 截断**：
  ```bash
  aph sanitize --max-lines 80 --keep-head 15 --keep-tail 30
  ```
- **会话与日志扫描 / 瘦身**：
  ```bash
  aph session scan --agent grok-build
  aph session leaks --agent grok-build
  ```
  `aph` 仅扫描 `~/.grok/agent-host-daemon/{sessions,attempts,projects}`，严格排除 `byok.json`、`.grokbot` 凭据文件及守护进程锁/数据库。

## 2. 技能包与规则瘦身配合

- 安装第三方 `.grok/skills` 或 `plugin-mcp` 前执行：`aph skill-scan --include-global`
- 精简 `.grok/rules` 与 `AGENTS.md` 冗余文本：`aph rules-audit --include-global`
