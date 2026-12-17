# Contributing to APH (Agent Privacy Hooks)

感谢对 **ZimaBlueAI/APH** 的关注与贡献。提交 Pull Request 或 Issue 前，请先确认以下几条工程边界：

1. **防御定位红线**：APH 仅接受本地隐私门禁、敏感数据防误触、防破坏性操作、输出脱敏与跨 Agent 协议适配等**防御性安全规则**。**不接受**任何用于伪造地理位置、绕过服务商合规/风控、破解或逃避账号封禁的代码或规则 PR。
2. **Pure Safe Rust 与零第三方依赖**：核心 crate（`aph-core`、`aph-policy`、`aph-detector`、`aph-audit`、`aph-cli`）保持 `#![forbid(unsafe_code)]` 且只依赖 Rust `std`。
3. **测试先行**：新增规则必须同时提交：
   - `tests/` 正例触发 fixture（应被拦截或问询）
   - `tests/false-positives/` 负例 fixture（正常开发如 `cargo test`、`git rm` 不得误伤）
   - 在本地运行 `cargo test --workspace` 与 `aph test --all` 全部通过。
4. **隐私与脱敏**：提交日志样本或 Issue 复现载荷前，请先彻底脱敏，勿包含真实 API Key、科研原始路径或主机身份。
