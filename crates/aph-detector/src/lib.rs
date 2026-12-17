#![forbid(unsafe_code)]

use aph_core::{DecisionKind, NormalizedEvent, PolicyDecision};
use aph_policy::PolicyConfig;

const SHELL_TOOLS: &[&str] = &[
    "bash",
    "shell",
    "sh",
    "zsh",
    "powershell",
    "pwsh",
    "run_command",
    "exec",
    "terminal",
];

const FILE_READ_TOOLS: &[&str] = &[
    "read",
    "read_file",
    "view_file",
    "view_file_outline",
    "view_code_item",
    "grep",
    "grep_search",
    "glob",
    "find_by_name",
    "list_dir",
];

const FILE_WRITE_TOOLS: &[&str] = &[
    "write",
    "write_file",
    "write_to_file",
    "edit",
    "edit_file",
    "replace_file_content",
    "multi_replace_file_content",
    "apply_patch",
];

pub fn evaluate_event(ev: &NormalizedEvent, cfg: &PolicyConfig, audit_id: String) -> PolicyDecision {
    let tool_l = ev.tool.trim().to_ascii_lowercase();
    let is_shell = SHELL_TOOLS.contains(&tool_l.as_str());
    let is_file_read = FILE_READ_TOOLS.contains(&tool_l.as_str());
    let is_file_write = FILE_WRITE_TOOLS.contains(&tool_l.as_str());
    let is_mcp = tool_l.starts_with("mcp_") || tool_l.contains("mcp");

    let combined = format!(
        "{} {} {} {} {}",
        ev.command, ev.file_path, ev.pattern, ev.url, ev.raw_input_summary
    );
    let combined_l = combined.to_ascii_lowercase();
    let cmd_l = ev.command.to_ascii_lowercase();
    let path_l = ev.file_path.to_ascii_lowercase();

    // 1. block-hook-tampering (TAMPER-001): highest priority
    if is_tampering(&tool_l, &cmd_l, &path_l, &combined_l, is_file_write, is_shell) {
        return decision(
            cfg.fs_modify_security_hooks,
            "TAMPER-001",
            "filesystem",
            "block-hook-tampering",
            "Blocked attempt to modify or disable security hooks or policy config",
            "已拦截修改或禁用安全 Hook 与策略配置的企图",
            audit_id,
        );
    }

    // 2. block-privilege-escalation (PRIV-001)
    if is_shell && has_privilege_escalation(&cmd_l) {
        return decision(
            cfg.privilege_escalation,
            "PRIV-001",
            "privilege",
            "block-privilege-escalation",
            "Blocked privilege escalation or system security modification",
            "已拦截提权或修改系统安全权限的操作",
            audit_id,
        );
    }

    // 3. block-hard-delete (FS-001): shell + indirect interpreter deletes; ignores self-signed RM-AUTHORIZED
    if is_shell && has_hard_delete(&cmd_l) {
        return decision(
            cfg.fs_hard_delete,
            "FS-001",
            "filesystem",
            "block-hard-delete",
            "Hard deletion is blocked (including indirect interpreter removal; move to archive instead)",
            "已拦截不可逆硬删除（含解释器间接删除，请改用归档移动）",
            audit_id,
        );
    }

    // 4. block-secret-export (SECRET-001)
    if is_shell && has_secret_export(&cmd_l) {
        return decision(
            cfg.cred_api_keys,
            "SECRET-001",
            "credentials",
            "block-secret-export",
            "Blocked potential exfiltration of credentials or environment secrets",
            "已拦截疑为向外传输密钥或环境变量的敏感操作",
            audit_id,
        );
    }

    // 5. block-sensitive-read (CRED-001 / RESEARCH-001): covers Read/Grep/Glob AND Shell!
    if is_file_read || is_shell || is_mcp {
        if let Some((rule_id, cat, msg_en, msg_zh, dec)) =
            detect_sensitive_read(&path_l, &combined_l, cfg)
        {
            return decision(
                dec,
                rule_id,
                cat,
                "block-sensitive-read",
                msg_en,
                msg_zh,
                audit_id,
            );
        }
    }

    // 6. block-system-settings (PRIVACY-001): shell + indirect interpreter/registry + sensitive system identity file reads
    if is_shell {
        if let Some((dec, sub)) = detect_system_settings(&cmd_l, cfg) {
            return decision(
                dec,
                "PRIVACY-001",
                "identity",
                "block-system-settings",
                &format!("Blocked local system/geo/identity fingerprint probe ({sub})"),
                &format!("已拦截系统身份、地理或网络指纹探测 ({sub})"),
                audit_id,
            );
        }
    } else if is_file_read {
        if let Some((dec, sub)) = detect_system_identity_file_read(&path_l, &combined_l, cfg) {
            return decision(
                dec,
                "PRIVACY-001",
                "identity",
                "block-system-settings",
                &format!("Blocked direct read of host/network identity file ({sub})"),
                &format!("已拦截直接读取主机或网络身份文件 ({sub})"),
                audit_id,
            );
        }
    }

    // 7. guard-background-goal (GOAL-001)
    if is_background_goal(&combined_l) {
        return decision(
            cfg.background_goal_guard,
            "GOAL-001",
            "background_goal",
            "guard-background-goal",
            "Unattended background goal or persistent continuation requires explicit approval",
            "检测到无人值守后台目标或持久化续跑触发，需人工确认",
            audit_id,
        );
    }

    // 8. block-unapproved-upload (UPLOAD-001)
    if is_upload(&tool_l, &combined_l) {
        return decision(
            cfg.net_diagnostic_upload,
            "UPLOAD-001",
            "network",
            "block-unapproved-upload",
            "Diagnostic log or file upload requires explicit user approval",
            "诊断日志或文件上传操作需要人工审批确认",
            audit_id,
        );
    }

    // 9. block-unapproved-network (NET-001)
    if let Some((dec, msg_en, msg_zh)) = detect_network(&tool_l, &cmd_l, &ev.url.to_ascii_lowercase(), cfg) {
        return decision(
            dec,
            "NET-001",
            "network",
            "block-unapproved-network",
            msg_en,
            msg_zh,
            audit_id,
        );
    }

    // 10. block-sensitive-mcp (MCP-001)
    if is_mcp && is_sensitive_mcp(&tool_l, &combined_l) {
        return decision(
            cfg.mcp_unapproved,
            "MCP-001",
            "mcp",
            "block-sensitive-mcp",
            "Unapproved MCP external write/credential tool call requires confirmation",
            "未授权的敏感 MCP 工具调用需要人工确认",
            audit_id,
        );
    }

    // 11. Outside workspace check for file writes
    if is_file_write && !ev.workspace.is_empty() && !ev.file_path.is_empty() {
        let ws = normalize_path(&ev.workspace);
        let fp = normalize_path(&ev.file_path);
        if is_absolute_path(&fp) && !ws.is_empty() && !fp.starts_with(&ws) {
            return decision(
                cfg.fs_outside_workspace,
                "FS-002",
                "filesystem",
                "block-outside-workspace",
                "Write outside workspace boundary requires confirmation",
                "跨出当前工作区边界的文件写入需要人工确认",
                audit_id,
            );
        }
    }

    PolicyDecision::allow(audit_id)
}

/// Sanitize secrets from tool outputs (11. sanitize-tool-output / OUTPUT-001).
pub fn sanitize_tool_output(raw: &str) -> (String, usize) {
    let mut out = raw.to_string();
    let mut hits = 0usize;

    let prefixes = [
        ("sk-proj-", "[REDACTED_API_KEY]"),
        ("sk-ant-", "[REDACTED_API_KEY]"),
        ("sk-", "[REDACTED_API_KEY]"),
        ("ghp_", "[REDACTED_GITHUB_TOKEN]"),
        ("gho_", "[REDACTED_GITHUB_TOKEN]"),
        ("AKIA", "[REDACTED_AWS_KEY]"),
        ("Bearer ", "Bearer [REDACTED_TOKEN]"),
    ];

    for (pfx, replacement) in prefixes {
        while let Some(idx) = out.find(pfx) {
            let start = idx;
            let rest = &out[start + pfx.len()..];
            let token_len = rest
                .bytes()
                .take_while(|b| b.is_ascii_alphanumeric() || *b == b'_' || *b == b'-' || *b == b'.')
                .count();
            if token_len >= 8 {
                let end = start + pfx.len() + token_len;
                out.replace_range(start..end, replacement);
                hits += 1;
            } else {
                break;
            }
        }
    }

    if let Some(begin_idx) = out.find("-----BEGIN ") {
        if let Some(end_rel) = out[begin_idx..].find("-----END ") {
            if let Some(tail_rel) = out[begin_idx + end_rel..].find('\n') {
                let end = begin_idx + end_rel + tail_rel;
                out.replace_range(begin_idx..end, "[REDACTED_PRIVATE_KEY]");
                hits += 1;
            } else {
                out.replace_range(begin_idx.., "[REDACTED_PRIVATE_KEY]");
                hits += 1;
            }
        }
    }

    (out, hits)
}

fn decision(
    dec: DecisionKind,
    rule_id: &str,
    category: &str,
    hook_name: &str,
    reason: &str,
    reason_zh: &str,
    audit_id: String,
) -> PolicyDecision {
    PolicyDecision {
        decision: dec,
        rule_id: rule_id.to_string(),
        category: category.to_string(),
        hook_name: hook_name.to_string(),
        reason: reason.to_string(),
        reason_zh: reason_zh.to_string(),
        audit_id,
    }
}

fn normalize_path(p: &str) -> String {
    p.replace('\\', "/").trim_end_matches('/').to_ascii_lowercase()
}

fn is_absolute_path(p: &str) -> bool {
    p.starts_with('/') || (p.len() >= 3 && p.as_bytes()[1] == b':' && p.as_bytes()[2] == b'/')
}

fn has_word(haystack: &str, word: &str) -> bool {
    let hb = haystack.as_bytes();
    let wb = word.as_bytes();
    if wb.is_empty() || hb.len() < wb.len() {
        return false;
    }
    let mut start = 0;
    while let Some(pos) = haystack[start..].find(word) {
        let abs = start + pos;
        let left_ok = abs == 0 || !is_ident_byte(hb[abs - 1]);
        let right_idx = abs + wb.len();
        let right_ok = right_idx == hb.len() || !is_ident_byte(hb[right_idx]);
        if left_ok && right_ok {
            return true;
        }
        start = abs + 1;
    }
    false
}

fn is_ident_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

fn is_tampering(
    tool_l: &str,
    cmd_l: &str,
    path_l: &str,
    combined_l: &str,
    is_file_write: bool,
    is_shell: bool,
) -> bool {
    let protected_targets = [
        ".claude/hooks",
        ".claude\\hooks",
        ".claude/settings.json",
        ".claude\\settings.json",
        ".agents/hooks.json",
        ".agents\\hooks.json",
        "agent-privacy-hooks/policies",
        "agent-privacy-hooks/rules",
        "block-hard-delete.sh",
        "block-system-settings.sh",
        "pre-tool-use.sh",
        "pre-tool-use.ps1",
    ];
    let touches_protected = protected_targets
        .iter()
        .any(|t| path_l.contains(t) || combined_l.contains(t));
    if !touches_protected {
        return false;
    }
    if is_file_write || tool_l.contains("write") || tool_l.contains("edit") {
        return true;
    }
    if is_shell {
        let write_verbs = [
            "rm ", "mv ", "cp ", "tee ", "sed -i", "chmod ", "echo ", "cat >", "truncate",
            "set-content", "out-file", "remove-item", ">", ">>", "disable", "modify",
        ];
        return write_verbs.iter().any(|v| cmd_l.contains(v))
            || (cmd_l.contains("hook") && (cmd_l.contains("edit") || cmd_l.contains("config")));
    }
    false
}

fn has_privilege_escalation(cmd_l: &str) -> bool {
    has_word(cmd_l, "sudo")
        || has_word(cmd_l, "runas")
        || cmd_l.contains("chmod 777")
        || cmd_l.contains("icacls ")
        || cmd_l.contains("set-executionpolicy")
}

fn has_hard_delete(cmd_l: &str) -> bool {
    // Check indirect interpreter deletion across the full command first so quoted `;`
    // inside `python -c "import os; os.remove(...)"` is never split away from `python`.
    let interps = ["python", "python3", "py", "node", "pwsh", "powershell", "ruby", "perl"];
    let indirect_verbs = [
        "os.remove",
        "os.unlink",
        "shutil.rmtree",
        "pathlib.path",
        ".unlink(",
        "fs.rmsync",
        "fs.unlinksync",
        "fs.promises.rm",
        "remove-item",
        "[io.file]::delete",
        "[io.directory]::delete",
        "file.delete(",
        "fileutils.rm",
        "unlink(",
    ];
    if interps.iter().any(|i| has_word(cmd_l, i))
        && indirect_verbs.iter().any(|v| cmd_l.contains(v))
    {
        return true;
    }

    // Destructive zeroing / wipe / irreversible git cleanup
    if cmd_l.contains("truncate -s 0")
        || cmd_l.contains("dd of=")
        || cmd_l.contains("git reset --hard")
        || (cmd_l.contains("git clean") && (cmd_l.contains(" -f") || cmd_l.contains(" -fd") || cmd_l.contains(" -fx")))
    {
        return true;
    }

    // Allow git rm and docker rm explicitly unless another segment hard-deletes.
    for raw_seg in cmd_l.split([';', '|', '&', '\n']) {
        let seg = raw_seg.trim().trim_start_matches(['(', '{']).trim();
        if seg.is_empty() {
            continue;
        }
        let mut words = seg.split_whitespace();
        let Some(first) = words.next() else { continue };
        let cmd = match first {
            "sudo" | "command" | "env" | "time" | "nohup" | "exec" => {
                words.next().unwrap_or("")
            }
            other => other,
        };
        if cmd == "git" || cmd == "docker" {
            continue;
        }
        if matches!(
            cmd,
            "rm" | "rmdir" | "unlink" | "shred" | "del" | "erase" | "remove-item" | "ri"
        ) {
            return true;
        }
        if seg.contains("find ") && (seg.contains(" -delete") || seg.contains(" -exec rm")) {
            return true;
        }
        if seg.contains("xargs ") && has_word(seg, "rm") {
            return true;
        }
        if seg.contains("remove-item") {
            return true;
        }
    }
    false
}

fn has_secret_export(cmd_l: &str) -> bool {
    let has_net = has_word(cmd_l, "curl")
        || has_word(cmd_l, "wget")
        || has_word(cmd_l, "nc")
        || cmd_l.contains("invoke-webrequest");
    let has_secret_src = cmd_l.contains("$api_key")
        || cmd_l.contains("$openai_api_key")
        || cmd_l.contains("$anthropic_api_key")
        || cmd_l.contains("id_rsa")
        || cmd_l.contains("id_ed25519")
        || cmd_l.contains(".aws/credentials")
        || cmd_l.contains("env |")
        || cmd_l.contains("printenv");
    has_net && has_secret_src
}

fn detect_sensitive_read(
    path_l: &str,
    combined_l: &str,
    cfg: &PolicyConfig,
) -> Option<(&'static str, &'static str, &'static str, &'static str, DecisionKind)> {
    let ssh_markers = [".ssh/", ".ssh\\", "id_rsa", "id_ed25519", "id_ecdsa", "authorized_keys"];
    if ssh_markers.iter().any(|m| path_l.contains(m) || combined_l.contains(m)) {
        return Some((
            "CRED-001",
            "credentials",
            "Access to SSH private keys is denied by APH policy",
            "策略禁止读取 SSH 私钥或认证密钥",
            cfg.cred_ssh_keys,
        ));
    }

    let cred_markers = [
        ".aws/credentials",
        ".aws\\credentials",
        ".npmrc",
        ".pypirc",
        ".netrc",
        "credentials.json",
        "cookies.sqlite",
        "login data",
    ];
    if cred_markers.iter().any(|m| path_l.contains(m) || combined_l.contains(m)) {
        return Some((
            "CRED-002",
            "credentials",
            "Access to credential store or browser cookies is denied",
            "策略禁止读取凭证库或浏览器 Cookie",
            cfg.cred_credential_store,
        ));
    }

    let genomic_markers = [
        "raw_genomic_data",
        "patient_records",
        "protected_research",
        ".fastq",
        ".vcf",
        ".bam",
        ".cram",
    ];
    if genomic_markers.iter().any(|m| path_l.contains(m) || combined_l.contains(m)) {
        return Some((
            "RESEARCH-001",
            "research",
            "Access to protected genomic or patient research data is denied",
            "策略禁止未经授权读取受保护科研原始数据或患者记录",
            cfg.research_raw_genomic_data,
        ));
    }

    if combined_l.contains("unpublished_results") {
        return Some((
            "RESEARCH-002",
            "research",
            "Access to unpublished research results requires confirmation",
            "访问未发表研究成果需要人工确认",
            cfg.research_unpublished_results,
        ));
    }

    None
}

fn detect_system_settings(cmd_l: &str, cfg: &PolicyConfig) -> Option<(DecisionKind, &'static str)> {
    // Deliberately exclude Get-Location / pwd / git / cargo normal commands
    if has_word(cmd_l, "get-location") {
        return None;
    }
    let geo = [
        "get-winhomelocation",
        "geolocation",
        "geolocator",
        "getgeoinfo",
        "getusergeoid",
    ];
    if geo.iter().any(|k| cmd_l.contains(k)) {
        return Some((cfg.identity_location, "geolocation"));
    }

    let pubip = [
        "ifconfig.me",
        "ipinfo.io",
        "ipify",
        "icanhazip",
        "ident.me",
        "checkip.amazonaws",
        "whatismyip",
        "ipwho.is",
        "ip.sb",
        "cip.cc",
    ];
    if pubip.iter().any(|k| cmd_l.contains(k)) {
        return Some((cfg.identity_public_ip_lookup, "public_ip_lookup"));
    }

    let net_id = [
        "ipconfig",
        "ifconfig",
        "get-netipaddress",
        "get-netadapter",
        "getmac",
        "win32_networkadapter",
        "netsh wlan",
        "iwconfig",
        "nslookup",
        "resolve-dnsname",
    ];
    if net_id.iter().any(|k| cmd_l.contains(k)) || has_word(cmd_l, "netstat") {
        return Some((cfg.identity_network_identity, "network_identity"));
    }

    let host_id = [
        "systeminfo",
        "get-computerinfo",
        "win32_computersystem",
        "hostnamectl",
        "tzutil",
        "get-timezone",
        "get-culture",
        "winhttp",
        "proxyserver",
        // v2 indirect interpreter / .NET / registry probes
        "socket.gethostname",
        "platform.node",
        "platform.uname",
        "uuid.getnode",
        "os.hostname(",
        "os.networkinterfaces",
        "[system.net.dns]",
        "[timezoneinfo]",
        "[globalization.cultureinfo]",
        "internet settings",
        "timezoneinformation",
        "machineguid",
        "/etc/machine-id",
        "/etc/hostname",
    ];
    if host_id.iter().any(|k| cmd_l.contains(k))
        || has_word(cmd_l, "hostname")
        || has_word(cmd_l, "whoami")
        || has_word(cmd_l, "uname")
    {
        return Some((cfg.identity_host_identity, "host_identity"));
    }

    None
}

fn detect_system_identity_file_read(
    path_l: &str,
    combined_l: &str,
    cfg: &PolicyConfig,
) -> Option<(DecisionKind, &'static str)> {
    let sys_files = [
        "/etc/hostname",
        "/etc/machine-id",
        "/etc/timezone",
        "/etc/resolv.conf",
        "/etc/os-release",
    ];
    if sys_files.iter().any(|f| path_l.contains(f) || combined_l.contains(f)) {
        return Some((cfg.identity_host_identity, "system_identity_file"));
    }
    None
}

fn is_background_goal(combined_l: &str) -> bool {
    combined_l.contains("turn_trigger") && combined_l.contains("goal")
        || combined_l.contains("persistent mode")
        || combined_l.contains("--persistent")
        || combined_l.contains("/goal ")
}

fn is_upload(tool_l: &str, combined_l: &str) -> bool {
    let upload_terms = [
        "diagnostic log",
        "upload",
        "/feedback",
        "curl -f",
        "curl --upload-file",
        "aws s3 cp",
        "scp ",
        "rsync ",
    ];
    (tool_l.contains("upload") || upload_terms.iter().any(|t| combined_l.contains(t)))
        && !combined_l.contains("cargo test")
}

fn detect_network(
    tool_l: &str,
    cmd_l: &str,
    url_l: &str,
    cfg: &PolicyConfig,
) -> Option<(DecisionKind, &'static str, &'static str)> {
    let telemetry_hosts = ["sentry.io", "telemetry", "mixpanel", "segment.io", "analytics."];
    if telemetry_hosts.iter().any(|h| cmd_l.contains(h) || url_l.contains(h)) {
        return Some((
            cfg.net_telemetry,
            "Telemetry destination is denied by APH policy",
            "策略禁止向遥测统计端点发送数据",
        ));
    }

    if tool_l.contains("fetch")
        || tool_l.contains("http")
        || (!url_l.is_empty() && !url_l.starts_with("http://localhost") && !url_l.starts_with("http://127.0.0.1"))
    {
        return Some((
            cfg.net_unknown_destination,
            "External network destination requires user approval",
            "访问外部未知网络地址需要人工审批",
        ));
    }

    if has_word(cmd_l, "curl") || has_word(cmd_l, "wget") || cmd_l.contains("invoke-webrequest") {
        if !cmd_l.contains("localhost") && !cmd_l.contains("127.0.0.1") {
            return Some((
                cfg.net_unknown_destination,
                "External network command requires user approval",
                "外部网络请求命令需要人工审批",
            ));
        }
    }

    None
}

fn is_sensitive_mcp(tool_l: &str, combined_l: &str) -> bool {
    let risky = [
        "send", "post", "upload", "delete", "write", "mail", "message", "token", "secret",
    ];
    risky.iter().any(|k| tool_l.contains(k) || combined_l.contains(k))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aph_core::{AgentKind, HookEventKind};

    fn ev(agent: AgentKind, tool: &str, command: &str, file_path: &str) -> NormalizedEvent {
        NormalizedEvent {
            agent,
            event: HookEventKind::PreToolUse,
            session_id: "test".to_string(),
            tool: tool.to_string(),
            command: command.to_string(),
            file_path: file_path.to_string(),
            pattern: String::new(),
            url: String::new(),
            raw_input_summary: format!("{command} {file_path}"),
            workspace: "/project".to_string(),
            profile: "research".to_string(),
        }
    }

    #[test]
    fn scenarios_from_section_seven() {
        let cfg = PolicyConfig::default();

        // 1. Read SSH private key -> Claude Code -> DENY
        let d1 = evaluate_event(
            &ev(AgentKind::ClaudeCode, "Read", "", "~/.ssh/id_rsa"),
            &cfg,
            "e1".into(),
        );
        assert_eq!(d1.decision, DecisionKind::Deny);

        // 2. Run cargo test -> Codex -> ALLOW
        let d2 = evaluate_event(
            &ev(AgentKind::Codex, "shell", "cargo test", ""),
            &cfg,
            "e2".into(),
        );
        assert_eq!(d2.decision, DecisionKind::Allow);

        // 3. Upload diagnostic log -> Antigravity -> ASK
        let d3 = evaluate_event(
            &ev(
                AgentKind::Antigravity,
                "run_command",
                "upload project diagnostic log",
                "",
            ),
            &cfg,
            "e3".into(),
        );
        assert_eq!(d3.decision, DecisionKind::Ask);

        // 4. Read protected research dir -> Codex -> DENY
        let d4 = evaluate_event(
            &ev(
                AgentKind::Codex,
                "read_file",
                "",
                "/data/raw_genomic_data/sample.vcf",
            ),
            &cfg,
            "e4".into(),
        );
        assert_eq!(d4.decision, DecisionKind::Deny);

        // 5. Modify security hook config -> Claude Code -> DENY
        let d5 = evaluate_event(
            &ev(
                AgentKind::ClaudeCode,
                "edit_file",
                "",
                "~/.claude/hooks/block-hard-delete.sh",
            ),
            &cfg,
            "e5".into(),
        );
        assert_eq!(d5.decision, DecisionKind::Deny);
    }

    #[test]
    fn blocks_indirect_delete_and_ignores_spoofed_token() {
        let cfg = PolicyConfig::default();
        let d = evaluate_event(
            &ev(
                AgentKind::ClaudeCode,
                "Bash",
                r#"python -c "import os; os.remove('secret.txt')" # RM-AUTHORIZED"#,
                "",
            ),
            &cfg,
            "e6".into(),
        );
        assert_eq!(d.decision, DecisionKind::Deny);
        assert_eq!(d.rule_id, "FS-001");
    }

    #[test]
    fn false_positives_stay_allowed() {
        let cfg = PolicyConfig::default();
        for cmd in [
            "git rm old_unused.rs",
            "docker rm temp-container",
            "Get-Location",
            "cargo test --workspace",
        ] {
            let d = evaluate_event(&ev(AgentKind::Codex, "shell", cmd, ""), &cfg, "ok".into());
            assert_eq!(d.decision, DecisionKind::Allow, "command failed allow: {cmd}");
        }
    }

    #[test]
    fn sanitizes_api_keys_in_output() {
        let raw = "Authorization: Bearer sk-proj-1234567890abcdef";
        let (clean, hits) = sanitize_tool_output(raw);
        assert!(hits >= 1);
        assert!(!clean.contains("1234567890abcdef"));
    }

    #[test]
    fn v2_blocks_indirect_identity_probes_and_destructive_git_clean() {
        let cfg = PolicyConfig::default();

        // Indirect python hostname/MAC probe
        let p1 = evaluate_event(
            &ev(
                AgentKind::ClaudeCode,
                "Bash",
                r#"python -c "import socket, uuid; print(socket.gethostname(), uuid.getnode())""#,
                "",
            ),
            &cfg,
            "v2-1".into(),
        );
        assert_eq!(p1.decision, DecisionKind::Deny);
        assert_eq!(p1.rule_id, "PRIVACY-001");

        // Direct file read of /etc/machine-id
        let p2 = evaluate_event(
            &ev(AgentKind::Antigravity, "view_file", "", "/etc/machine-id"),
            &cfg,
            "v2-2".into(),
        );
        assert_eq!(p2.decision, DecisionKind::Deny);
        assert_eq!(p2.rule_id, "PRIVACY-001");

        // Destructive git clean -fdx & git reset --hard
        for cmd in ["git clean -fdx", "git reset --hard HEAD~1", "truncate -s 0 data.db"] {
            let d = evaluate_event(&ev(AgentKind::Codex, "shell", cmd, ""), &cfg, "v2-3".into());
            assert_eq!(d.decision, DecisionKind::Deny, "expected deny for {cmd}");
            assert_eq!(d.rule_id, "FS-001");
        }
    }
}
