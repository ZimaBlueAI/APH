# APH Adapter Templates for Domestic AI Agents（国产智能体接入指引）

适用于以下原生支持在 `~/.aph` 与 APH CLI 中识别的国产 AI 编程客户端与 Work 智能体：

- **DeepSeek Harness**（`--agent deepseek-harness` / 别名 `deepseek`、`dsh`）
- **WorkBuddy**（`--agent workbuddy` / 别名 `wb`）
- **CodeBuddy**（`--agent codebuddy` / 别名 `cb`）
- **TRAE / TRAE SOLO / Trae CN**（`--agent trae` / 别名 `trae-solo`、`trae-cn`）
- **Qoder / Qoder CN**（`--agent qoder` / 别名 `qoder-cn`）
- **Kimi Work / Desktop**（`--agent kimi`）、**Doubao**（`--agent doubao`）、**Qwen Code / 灵码**（`--agent qwen-code`）、**MiniMax**（`--agent minimax`）

## 两种输出协议可选

1. **标准 APH JSON 契约（默认）**：
   ```bash
   aph check --agent <agent-name> --format standard
   ```
   输出：`{"decision":"allow|ask|deny","rule_id":"...","category":"...","reason":"...","audit_id":"..."}`

2. **Claude Code 兼容 Hook 协议（适用于兼容 `.claude/settings.json` Hook 格式的国产客户端）**：
   ```bash
   aph check --agent <agent-name> --format claude-code
   ```
   输出：拒绝/询问时返回 `hookSpecificOutput.permissionDecision`（与 `PreToolUse` 完全一致），放行时返回 `{}`。

参考配置模板见 [`hook-adapter.example.json`](hook-adapter.example.json)。

> 注意：不同客户端与 IDE 版本的扩展 Hook 协议仍在快速演进，请在目标客户端的真实版本上先做一次干跑实测，切勿未测试直接假设全工具拦截生效。
