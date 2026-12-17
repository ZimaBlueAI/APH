# APH Adapter for OpenCode

OpenCode 支持通过 TypeScript Plugin 的 `tool.execute.before` 钩子在调用工具前同步拦截。

## 接入方式

将 [`aph-opencode-plugin.example.ts`](aph-opencode-plugin.example.ts) 复制到 `~/.config/opencode/plugin/aph-guard.ts`（或当前项目 `.opencode/plugin/aph-guard.ts`），确保已通过 `scripts/install.ps1` 或 `scripts/install.sh` 将 `aph` 加入 `PATH`。

- 支持工具名自动归一化：`bash` / `shell`、`read` / `view`、`write` / `edit`、`webfetch`。
- 裁决格式采用 `--format standard`（`{"decision":"allow|ask|deny","rule_id":"...","reason":"..."}`）。
- 若未安装 `aph`，示例插件会主动抛错阻断执行（Fail-closed）。
