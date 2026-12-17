# APH Adapter for CodeWhale

本目录提供 **CodeWhale**（`--agent codewhale` / 别名 `cw`）接入 APH 的配置模板。

## 说明与契约边界

- `aph check --agent codewhale --format standard` 接收标准 APH JSON（或自动解析常见字段 `tool`、`input`、`command`、`file_path`、`url`、`workspace`）并输出标准裁决 JSON。
- 如您使用的 CodeWhale 版本兼容 Claude Code 的 `hookSpecificOutput` 协议，可在命令中显式改为 `--format claude-code`。
- 实际启用前请在当前 CodeWhale 客户端版本上实测其 Hook 触发点、stdin 字段名与阻断退出码契约。
- `aph session scan|leaks|backup|clean` 会自动扫描 `~/.codewhale/sessions` 与 `~/.codewhale/tasks`，并严格跳过 `~/.codewhale/secrets`、`config.toml`、`settings.toml` 与 `skills/`。
