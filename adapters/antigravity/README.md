# Antigravity Adapter

按 Antigravity `hooks.json` 规范对齐（参考内置 `agy-customizations/docs/hooks.md`）：

| 事件 | APH 命令 | 输出契约 |
|---|---|---|
| `SessionStart` | `aph session --agent all --hours 24 --format antigravity` | `{"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}`，会话开头注入一条后台巡检摘要 |
| `PreToolUse` | `aph check --agent antigravity` | 严格 camelCase：`{"decision":"allow\|ask\|deny","reason":"..."}`，不输出未知字段 |
| `PostToolUse` | `aph sanitize` | `{}` 或 `{"overwriteResult":"..."}`，对工具输出中的密钥做替换 |

## 安装

1. 编译：`cargo build --release`，把 `target/release/aph`（Windows 为 `aph.exe`）放进 `PATH`。
2. 将本目录的 `hooks.json` 复制或合并到工作区 `.agents/hooks.json`；全局可用时放在 `~/.gemini/config/` 下对应位置。
3. 也可以执行 `aph install --agent antigravity` 查看干跑预览。

## 需要知道的边界

- 用户级和工作区级 `hooks.json` 在 Hook 进程崩溃、超时或输出非法 JSON 时会 **fail open**（只记日志、放行）。APH 自身在解析失败时输出显式 `deny`，但如果 `aph` 不在 `PATH` 中，宿主会放行。只有组织强制的 `PreToolUse` Hook 才是 fail-closed。
- `SessionStart` 在新会话开始时运行一次；巡检有 20 秒预算，`timeout` 设为 25 秒。
- 命令在 Windows 下经 `cmd /c` 执行，在 Unix 下经 `sh -c` 执行，工作目录为 `hooks.json` 所在目录。
