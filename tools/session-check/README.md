# Session Check · 后台会话巡检

本目录收录文章《窗口关了，Token 还在烧》中的两份原生巡检脚本（运行提示已为中英双语），作为 APH **Session Guard（P1）** 的脚本版参考实现：

| 文件 | 平台 | 说明 |
|---|---|---|
| `codex-check.ps1` | Windows PowerShell 5.1+ | 只读尾部扫描 `~/.codex/sessions`，默认 2 MiB × 30 文件、20 秒协作预算；`-Stop` 需二次确认 |
| `codex-check.sh` | macOS / Linux Bash | Bash + find + tail + awk + pgrep，25 秒 watchdog；`--stop` 需二次确认 |

## 原生版：`aph session`

Rust 版按本机进程名和日志修改时间巡检。完整选项见[用户手册](../../docs/user-guide.html#monitor)。

```bash
aph session                        # 最近 48 小时，默认收起未检测到的工具
aph session --list                 # 区分进程名匹配和已配置日志来源
aph session --agent cursor,trae,qodor,orca,codewhale,dsh,opencode --watch 5
aph session --submodules "./submodules" --format json
aph session --agent codex          # 只看 Codex：额外统计 goal 触发次数与 usage_limit_exceeded
aph session --agent claude-code    # 只看 Claude Code：~/.claude/projects 下的会话日志活动
aph session --agent antigravity    # 只看 Antigravity：~/.gemini/antigravity/brain 下的会话日志活动
aph session --hours 168            # 扩大到 7 天
aph session --format antigravity   # 输出 Antigravity SessionStart 的 injectSteps JSON
```

## 边界

- 全部只读，不调用模型，不联网，`aph session` 不会结束任何进程。
- 仅 Codex 解析 goal 触发与额度超限标记；Claude Code 与 Antigravity 的会话格式不是稳定公开契约，只统计近期文件活动与进程，不推断任务状态。
- 日志活动不等于实时任务状态，也不覆盖云端任务与其他设备。请在客户端内核对活跃 Goal。
- 两份脚本：Windows 版尚未在真实 Windows 环境完整实测；Shell 版通过 Bash 语法检查，尚未在 macOS 实测。
