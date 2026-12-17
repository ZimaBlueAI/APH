# Claude Code Adapter

| 事件 | APH 命令 | 作用 |
|---|---|---|
| `PreToolUse` | `aph check --agent claude-code` | 输出 `hookSpecificOutput.permissionDecision`（`allow` / `ask` / `deny`） |
| `SessionStart` | `aph session --agent all --hours 24` | 会话开始时打印三端后台会话巡检摘要 |

`PreToolUse` 输出示例：

```json
{
  "hookSpecificOutput": {
    "hookEventName": "PreToolUse",
    "permissionDecision": "deny",
    "permissionDecisionReason": "[CRED-001] Access to SSH private keys is denied by APH policy"
  }
}
```

## 安装

1. `cargo build --release`，把 `aph` 放进 `PATH`。
2. 先备份 `~/.claude/settings.json`，再把 `settings.hooks.example.json` 中的条目**合并**进去。不要覆盖已有的 `block-hard-delete.sh` 与 `block-system-settings.sh`，两者可以与 APH 并存。
3. MCP 工具在 Claude Code 中以 `mcp__<server>__<tool>` 命名，示例 matcher 已覆盖。

## 边界

- `SessionStart` 的标准输出如何呈现（作为上下文注入或仅显示）取决于 Claude Code 版本，请在当前版本上确认后再依赖它。
- Claude Code 常以 `node` 进程运行，`aph session` 按进程名匹配 `claude`，可能漏计；以日志文件活动为主要参考。
