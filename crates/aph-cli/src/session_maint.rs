//! Multi-agent session discovery, privacy/secret leak alerting, backup, prune/slim, and restore.
//! Pure Safe Rust (#![forbid(unsafe_code)]), zero external crates, fail-safe dry-run by default.

use crate::terminal::{Progress, TermUi};
use aph_core::{json_escape, parse_json, JsonValue};
use aph_detector::{sanitize_tool_output, scan_text_for_leaks, LeakFinding, LeakSeverity};
use aph_policy::parse_simple_toml;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const DEFAULT_EXTS: &[&str] = &["jsonl", "log", "json", "ndjson", "txt", "out", "err", "trace"];
const MAX_WALK_DEPTH: usize = 8;
const MAX_WALK_ENTRIES: usize = 50_000;
const LEAK_SCAN_BUDGET_BYTES: u64 = 8 * 1024 * 1024;
const LEAK_HEAD_BYTES: u64 = 2 * 1024 * 1024;
const LEAK_TAIL_BYTES: u64 = 6 * 1024 * 1024;
const LEAK_TIME_BUDGET: Duration = Duration::from_secs(15);

#[derive(Debug, Clone)]
pub(super) struct SourceDef {
    pub agent: String,
    pub root: PathBuf,
    pub extensions: Option<Vec<String>>,
}

#[derive(Debug, Default, Clone)]
struct MaintDefaults {
    backup_dir: Option<PathBuf>,
    keep_days: Option<u64>,
    keep_latest: Option<usize>,
    keep_tail_mb: Option<u64>,
    protect_active_mins: Option<u64>,
}

#[derive(Debug, Clone)]
struct DiscoveredFile {
    agent: String,
    source_root: PathBuf,
    rel_path: PathBuf,
    full_path: PathBuf,
    size: u64,
    modified: SystemTime,
}

#[derive(Debug, Clone)]
struct EvalCandidate {
    file: DiscoveredFile,
    keep_reasons: Vec<String>,
    findings: Vec<LeakFinding>,
    leak_partial: bool,
}

impl EvalCandidate {
    fn is_kept(&self) -> bool {
        !self.keep_reasons.is_empty()
    }

    fn max_severity(&self) -> Option<LeakSeverity> {
        self.findings.iter().map(|f| f.severity).max()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CleanMode {
    Prune,
    Slim,
}

impl CleanMode {
    fn as_str(&self) -> &'static str {
        match self {
            Self::Prune => "prune",
            Self::Slim => "slim",
        }
    }
}

struct CommonOpts {
    observation: bool,
    agent_filter: Option<BTreeSet<String>>,
    extra_dirs: Vec<(Option<String>, PathBuf)>,
    ext_override: Option<Vec<String>>,
    all_files: bool,
}

impl CommonOpts {
    fn new() -> Self {
        Self {
            observation: false,
            agent_filter: None,
            extra_dirs: Vec::new(),
            ext_override: None,
            all_files: false,
        }
    }
}

struct FileScanResult {
    findings: Vec<LeakFinding>,
    partial: bool,
}

pub fn run_subcommand(sub: &str, args: &[String], home: &Path) -> Result<(), String> {
    match sub {
        "scan" => cmd_scan(args, home),
        "leaks" | "audit-leaks" => cmd_leaks(args, home),
        "backup" => cmd_backup(args, home),
        "clean" => cmd_clean(args, home),
        "restore" => cmd_restore(args),
        "help" | "--help" | "-h" => {
            print_session_maint_help();
            Ok(())
        }
        other => Err(format!("未知 session 子命令 / Unknown session subcommand: {other}")),
    }
}

pub fn print_session_maint_help() {
    println!(
        "APH Session  ·  会话巡检与维护\n\
         \x20 aph session --list [--submodules DIR]   查看内置工具和自定义来源，可按一级子模块筛选\n\
         \x20 aph session [--agent all|cursor,trae,qoder,orca] [--hours 48] [--submodules DIR]\n\
         \x20             [--watch 秒数] [--count 次数] [--format text|json|antigravity] [--no-color]\n\
         \x20 默认只读巡检一次。--watch 5 每轮结束后等 5 秒，Ctrl+C 停止。json 每轮输出一行。\n\
         用法 / Usage:\n\
         \x20 aph session scan [--agent all|csv] [--extra-dir lbl=path] [--top 15] [--no-secrets] [--deep-scan]\n\
         \x20                                   扫描各 Agent 会话体积分布，并提示潜在隐私/密钥泄露\n\
         \x20 aph session leaks [--min-severity medium|high|critical] [--deep-scan]\n\
         \x20                                   专项扫描会话与日志中的私钥、API Key、口令、证件号与机密标记\n\
         \x20 aph session backup [--to DIR] [--min-size-mb N] [--older-than-days N] [--redact-backup] [--apply]\n\
         \x20                                   归档备份（默认干跑；加 --apply 执行，--redact-backup 自动脱敏）\n\
         \x20 aph session clean [--mode prune|slim] [--keep-days 14] [--keep-latest 5] [--keep-match STR]\n\
         \x20                   [--min-size-mb N] [--only-leaks] [--keep-tail-mb 4|--keep-tail-lines N]\n\
         \x20                   [--backup-dir DIR|--no-backup] [--redact-backup] [-i|--interactive] [--apply]\n\
         \x20                                   先备份再删除或尾部瘦身（默认干跑 + 15 分钟活跃保护）\n\
         \x20 aph session restore --from DIR [--only-match STR] [--overwrite] [--apply]\n\
         \x20                                   按 manifest.json 校验 FNV-1a64 后恢复备份（默认干跑）\n\
         scan 和 leaks 支持 --no-color。自定义日志目录见 ~/.aph/session-sources.toml"
    );
}

fn expand_tilde(raw: &str, home: &Path) -> PathBuf {
    let trimmed = raw.trim();
    if trimmed == "~" {
        return home.to_path_buf();
    }
    if let Some(rest) = trimmed.strip_prefix("~/").or_else(|| trimmed.strip_prefix("~\\")) {
        return home.join(rest);
    }
    PathBuf::from(trimmed)
}

fn parse_agent_filter(raw: &str, filter: &mut Option<BTreeSet<String>>) {
    let norm = raw.trim().to_ascii_lowercase();
    if norm == "all" {
        *filter = None;
        return;
    }
    let set = filter.get_or_insert_with(BTreeSet::new);
    for part in norm.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        set.insert(canonical_agent(part));
    }
}

fn parse_extra_dir_spec(raw: &str, home: &Path) -> (Option<String>, PathBuf) {
    if let Some((lbl, path_part)) = raw.split_once('=') {
        let clean_lbl = lbl.trim().to_ascii_lowercase();
        let clean_path = expand_tilde(path_part, home);
        if !clean_lbl.is_empty() && !(clean_lbl.len() == 1 && path_part.starts_with('\\')) {
            return (Some(clean_lbl), clean_path);
        }
    }
    (None, expand_tilde(raw, home))
}

fn parse_ext_csv(raw: &str) -> Vec<String> {
    raw.split(',')
        .map(|s| s.trim().trim_start_matches('.').to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

fn load_custom_config(home: &Path) -> Result<(MaintDefaults, Vec<SourceDef>), String> {
    let mut defaults = MaintDefaults::default();
    let mut custom_sources = Vec::new();
    let cfg_path = home.join(".aph").join("session-sources.toml");
    if !cfg_path.is_file() {
        return Ok((defaults, custom_sources));
    }
    let raw = fs::read_to_string(&cfg_path)
        .map_err(|e| format!("读取配置失败 / Failed to read {}: {e}", cfg_path.display()))?;
    let tables = parse_simple_toml(&raw)?;

    if let Some(def) = tables.get("defaults") {
        if let Some(dir) = def.get("backup_dir").filter(|s| !s.trim().is_empty()) {
            defaults.backup_dir = Some(expand_tilde(dir, home));
        }
        if let Some(v) = def.get("keep_days").and_then(|s| s.trim().parse::<u64>().ok()) {
            defaults.keep_days = Some(v);
        }
        if let Some(v) = def.get("keep_latest").and_then(|s| s.trim().parse::<usize>().ok()) {
            defaults.keep_latest = Some(v);
        }
        if let Some(v) = def.get("keep_tail_mb").and_then(|s| s.trim().parse::<u64>().ok()) {
            defaults.keep_tail_mb = Some(v);
        }
        if let Some(v) = def
            .get("protect_active_mins")
            .and_then(|s| s.trim().parse::<u64>().ok())
        {
            defaults.protect_active_mins = Some(v);
        }
    }

    for (sec, kv) in &tables {
        if let Some(agent_name) = sec.strip_prefix("source.") {
            let name = agent_name.trim().to_ascii_lowercase();
            if name.is_empty() {
                continue;
            }
            if let Some(path_str) = kv.get("path").filter(|s| !s.trim().is_empty()) {
                let exts = kv
                    .get("extensions")
                    .map(|s| parse_ext_csv(s))
                    .filter(|v| !v.is_empty());
                custom_sources.push(SourceDef {
                    agent: name,
                    root: expand_tilde(path_str, home),
                    extensions: exts,
                });
            }
        }
    }

    Ok((defaults, custom_sources))
}

fn builtin_sources(home: &Path) -> Vec<SourceDef> {
    let mut defs = Vec::new();
    let use_host_env = is_real_home(home);
    let codex_home = if use_host_env {
        env::var_os("CODEX_HOME")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".codex"))
    } else {
        home.join(".codex")
    };

    let mut push = |agent: &str, root: PathBuf| {
        defs.push(SourceDef {
            agent: agent.to_string(),
            root,
            extensions: None,
        });
    };

    push("codex", codex_home.join("sessions"));
    push("codex", codex_home.join("log"));

    push("claude-code", home.join(".claude").join("projects"));
    push("claude-code", home.join(".claude").join("debug"));
    push("claude-code", home.join(".claude").join("file-history"));
    push("claude-code", home.join(".claude").join("todos"));

    push("antigravity", home.join(".gemini").join("antigravity").join("brain"));
    push("gemini-cli", home.join(".gemini").join("tmp"));

    let app_cfg_roots = platform_config_roots(home);
    for base in &app_cfg_roots {
        push("cursor", base.join("Cursor").join("User").join("workspaceStorage"));
        push("cursor", base.join("Cursor").join("logs"));
        push("windsurf", base.join("Windsurf").join("logs"));
        push(
            "cline",
            base.join("Code").join("User").join("globalStorage").join("saoudrizwan.claude-dev").join("tasks"),
        );
        push(
            "roo-code",
            base.join("Code").join("User").join("globalStorage").join("rooveterinaryinc.roo-cline").join("tasks"),
        );
    }
    push("windsurf", home.join(".codeium").join("windsurf"));
    push("aider", home.join(".aider"));

    let local_roots = platform_local_data_roots(home);
    for local in &local_roots {
        push("opencode", local.join("opencode"));
    }
    push("opencode", home.join(".opencode").join("sessions"));
    push("opencode", home.join(".opencode").join("logs"));

    // CodeWhale (codewhale) — strictly excluding secrets/, config.toml, settings.toml, skills/
    push("codewhale", home.join(".codewhale").join("sessions"));
    push("codewhale", home.join(".codewhale").join("tasks"));

    // Grok Build (grok-build) — strictly excluding byok.json and .grokbot daemon credentials
    push("grok-build", home.join(".grok").join("agent-host-daemon").join("sessions"));
    push("grok-build", home.join(".grok").join("agent-host-daemon").join("attempts"));
    push("grok-build", home.join(".grok").join("agent-host-daemon").join("projects"));

    // Domestic AI coding agents & Work harnesses (strictly excluding auth/secrets/worktree/binary folders)
    // 1. DeepSeek Harness (deepseek-harness)
    push("deepseek-harness", home.join(".deepseek").join("logs"));
    push("deepseek-harness", home.join(".deepseek").join("tool_outputs"));
    push("deepseek-harness", home.join(".deepseek").join("snapshots"));
    push("deepseek-harness", home.join(".deepseek").join("automations"));
    for base in &app_cfg_roots {
        push("deepseek-harness", base.join("@deepseek-ai").join("dsh-desktop").join("logs"));
    }

    // 2. WorkBuddy (workbuddy)
    push("workbuddy", home.join(".workbuddy").join("sessions"));
    push("workbuddy", home.join(".workbuddy").join("logs"));
    push("workbuddy", home.join(".workbuddy").join("shell-snapshots"));
    push("workbuddy", home.join(".workbuddy").join("pending-telemetry"));
    for local in &local_roots {
        push("workbuddy", local.join("WorkBuddy").join("logs"));
    }
    if cfg!(target_os = "macos") {
        push("workbuddy", home.join("Library").join("Logs").join("WorkBuddy"));
    }

    // 3. CodeBuddy (codebuddy)
    push("codebuddy", home.join(".codebuddy").join("projects"));
    push("codebuddy", home.join(".codebuddy").join("sessions"));
    push("codebuddy", home.join(".codebuddy").join("logs"));
    for base in &app_cfg_roots {
        push("codebuddy", base.join("CodeBuddy").join("logs"));
        push("codebuddy", base.join("CodeBuddy").join("User").join("workspaceStorage"));
    }
    for local in &local_roots {
        push("codebuddy", local.join("CodeBuddyExtension").join("Data"));
    }

    // 4. TRAE / TRAE SOLO / Trae CN (trae)
    push("trae", home.join(".trae").join("trae-browser-screenshots"));
    for base in &app_cfg_roots {
        for variant in ["Trae", "Trae CN", "TRAE SOLO"] {
            push("trae", base.join(variant).join("logs"));
            push("trae", base.join(variant).join("User").join("workspaceStorage"));
            push("trae", base.join(variant).join("User").join("History"));
        }
    }

    // 5. Qoder / Qoder CN (qoder)
    for dot in [".qoder", ".qoder-cn"] {
        push("qoder", home.join(dot).join("projects"));
        push("qoder", home.join(dot).join("logs"));
        push("qoder", home.join(dot).join("file-history"));
        push("qoder", home.join(dot).join("shell-snapshots"));
    }
    for base in &app_cfg_roots {
        for pkg in ["com.qoder.app.stable", "com.qodercn.app.stable"] {
            push("qoder", base.join(pkg).join("logs"));
            push("qoder", base.join(pkg).join("crash-feedback-v1"));
        }
        push("qoder", base.join("Qoder").join("logs"));
        push("qoder", base.join("Qoder").join("User").join("workspaceStorage"));
    }

    // 6. Kimi Work / Kimi Desktop (kimi)
    push("kimi", home.join(".kimi").join("sessions"));
    push("kimi", home.join(".kimi").join("logs"));
    for base in &app_cfg_roots {
        push("kimi", base.join("kimi-desktop").join("logs"));
        push("kimi", base.join("kimi-desktop").join("diagnostics"));
    }

    // 7. Doubao (doubao)
    push("doubao", home.join(".doubao").join("sessions"));
    push("doubao", home.join(".doubao").join("logs"));
    for base in &app_cfg_roots {
        push("doubao", base.join("Doubao").join("logs"));
    }

    // 8. Qwen Code / Tongyi Lingma (qwen-code)
    push("qwen-code", home.join(".qwen").join("tmp"));
    push("qwen-code", home.join(".qwen").join("logs"));
    push("qwen-code", home.join(".lingma").join("logs"));
    push("qwen-code", home.join(".lingma").join("sessions"));

    // 9. MiniMax / iFlow / OpenClaw
    push("minimax", home.join(".minimax").join("sessions"));
    push("minimax", home.join(".minimax").join("logs"));
    push("iflow", home.join(".iflow").join("sessions"));
    push("iflow", home.join(".iflow").join("logs"));
    push("openclaw", home.join(".openclaw").join("sessions"));
    push("openclaw", home.join(".openclaw").join("logs"));

    defs
}

// The additional paths are for observation only. Do not feed them to
// backup/clean, even when those commands select "all".
pub(super) fn observation_sources(home: &Path) -> Result<Vec<SourceDef>, String> {
    let mut defs = builtin_sources(home);
    // The application data root can also contain auth.json, repos and databases.
    let mut data = platform_local_data_roots(home);
    defs.retain(|s| s.agent != "opencode" || !data.iter().any(|p| s.root == p.join("opencode")));
    data.push(home.join(".local/share"));
    if is_real_home(home) {
        if let Some(root) = env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
            data.push(PathBuf::from(root));
        }
    }
    let mut push = |agent: &str, root: PathBuf| {
        defs.push(SourceDef { agent: agent.into(), root, extensions: None });
    };
    for base in data {
        for rel in ["log", "logs", "storage/session", "storage/message", "storage/part"] {
            push("opencode", base.join("opencode").join(rel));
        }
    }
    for base in platform_config_roots(home) {
        for rel in ["Orca/logs", "Orca/sessions", "Orca/terminal-history", "orca/logs", "orca/sessions", "orca/terminal-history"] {
            push("orca", base.join(rel));
        }
        push("opencode", base.join("OpenCode/logs"));
        push("qoder", base.join("Qoder CN/logs"));
    }
    if cfg!(target_os = "macos") {
        push("orca", home.join("Library/Logs/Orca"));
    }
    for local in platform_local_data_roots(home) {
        push("hermes-agent", local.join("hermes/logs"));
        push("hermes-agent", local.join("hermes/sessions"));
    }
    // Walk only transcript directories below Cursor's project folders.
    push("cursor", home.join(".cursor/projects"));
    push("pi", home.join(".pi/agent/sessions"));
    push("nanobot", home.join(".nanobot/workspace/sessions"));
    push("openclaw", home.join(".openclaw/agents"));
    for (agent, dir) in [
        ("cursor", ".cursor"), ("trae", ".trae"), ("trae", ".trae-cn"),
        ("qoder", ".qoder"), ("qoder", ".qoder-cn"), ("orca", ".orca"),
        ("deepseek-harness", ".deepseek"), ("codewhale", ".codewhale"),
        ("deepseek-reasonix", ".reasonix"), ("jcode", ".jcode"),
        ("forgecode", ".forge"), ("forgecode", "forge"), ("prime-agent", ".prime-agent"),
        ("openharness", ".openharness"), ("openhands", ".openhands"),
        ("openclaude", ".openclaude"), ("hermes-agent", ".hermes"),
        ("happier", ".happier"), ("openclacky", ".openclacky"),
        ("openwork", ".openwork"), ("octo-cli", ".octo"), ("octos", ".octos"),
        ("ironclaw", ".ironclaw"), ("zeroclaw", ".zeroclaw"), ("picoclaw", ".picoclaw"),
        ("openfang", ".openfang"), ("nanobot", ".nanobot"), ("agent-orchestrator", ".agent-orchestrator"),
        ("opencli", ".opencli"), ("teamai-cli", ".teamai"), ("lark-cli", ".lark-cli"),
        ("agent-browser", ".agent-browser"), ("gstack", ".gstack"),
    ] {
        for leaf in ["logs", "sessions"] {
            push(agent, home.join(dir).join(leaf));
        }
    }
    let (_, custom) = load_custom_config(home)?;
    for mut src in custom {
        src.agent = canonical_agent(&src.agent);
        defs.push(src);
    }
    let mut seen = BTreeSet::new();
    defs.retain(|s| seen.insert((s.agent.clone(), s.root.clone())));
    Ok(defs)
}

pub(super) fn canonical_agent(value: &str) -> String {
    match aph_core::AgentKind::parse(value) {
        Ok(agent) if agent != aph_core::AgentKind::Generic => agent.as_str().to_owned(),
        _ => value.trim().to_ascii_lowercase(),
    }
}

fn is_real_home(home: &Path) -> bool {
    let real_home = env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    real_home.as_ref().map(|r| r == home).unwrap_or(true)
}

fn platform_local_data_roots(home: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let use_host_env = is_real_home(home);
    if cfg!(windows) {
        if use_host_env {
            if let Some(local) = env::var_os("LOCALAPPDATA").filter(|v| !v.is_empty()) {
                roots.push(PathBuf::from(local));
                return roots;
            }
        }
        roots.push(home.join("AppData").join("Local"));
    } else if cfg!(target_os = "macos") {
        roots.push(home.join("Library").join("Logs"));
        roots.push(home.join("Library").join("Application Support"));
    } else {
        roots.push(home.join(".local").join("share"));
    }
    roots
}

pub fn detected_agent_names(home: &Path) -> Vec<String> {
    let opts = CommonOpts { observation: true, ..CommonOpts::new() };
    let Ok((_, sources)) = assemble_sources(home, &opts) else {
        return Vec::new();
    };
    let names: BTreeSet<String> = sources.into_iter().map(|s| s.agent).collect();
    names.into_iter().collect()
}

fn platform_config_roots(home: &Path) -> Vec<PathBuf> {
    let mut roots = Vec::new();
    let use_host_env = is_real_home(home);
    if cfg!(windows) {
        if use_host_env {
            if let Some(appdata) = env::var_os("APPDATA").filter(|v| !v.is_empty()) {
                roots.push(PathBuf::from(appdata));
                return roots;
            }
        }
        roots.push(home.join("AppData").join("Roaming"));
    } else if cfg!(target_os = "macos") {
        roots.push(home.join("Library").join("Application Support"));
    } else {
        roots.push(home.join(".config"));
    }
    roots
}

fn assemble_sources(home: &Path, opts: &CommonOpts) -> Result<(MaintDefaults, Vec<SourceDef>), String> {
    let (defaults, mut all) = if opts.observation {
        (MaintDefaults::default(), observation_sources(home)?)
    } else {
        let (defaults, custom) = load_custom_config(home)?;
        let mut sources = builtin_sources(home);
        sources.extend(custom);
        (defaults, sources)
    };

    for (idx, (label_opt, path)) in opts.extra_dirs.iter().enumerate() {
        let label = label_opt
            .clone()
            .unwrap_or_else(|| format!("custom-{}", idx + 1));
        all.push(SourceDef {
            agent: if opts.observation { canonical_agent(&label) } else { label },
            root: path.clone(),
            extensions: None,
        });
    }

    let mut seen_roots = BTreeSet::new();
    let mut filtered = Vec::new();
    for src in all {
        if !src.root.is_dir() {
            continue;
        }
        if let Some(ref f) = opts.agent_filter {
            if !f.contains(&src.agent) {
                continue;
            }
        }
        let canon_or_raw = fs::canonicalize(&src.root).unwrap_or_else(|_| src.root.clone());
        if seen_roots.insert((src.agent.clone(), canon_or_raw)) {
            filtered.push(src);
        }
    }
    Ok((defaults, filtered))
}

// Metadata traversal shared by session snapshots and maintenance. Budget is
// checked within each directory as a single log directory can be very large.
pub(super) fn walk(
    src: &SourceDef,
    extensions: Option<&[String]>,
    remaining: &mut usize,
    deadline: Option<Instant>,
    max_depth: usize,
    mut visit: impl FnMut(PathBuf, SystemTime, u64),
) -> bool {
    let subtree = if src.root.ends_with(".cursor/projects") {
        Some("agent-transcripts")
    } else if src.root.ends_with(".openclaw/agents") {
        Some("sessions")
    } else {
        None
    };
    let mut partial = false;
    let mut stack = vec![(src.root.clone(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if *remaining == 0 || deadline.is_some_and(|dl| Instant::now() >= dl) {
            return true;
        }
        let Ok(meta) = fs::symlink_metadata(&dir) else { partial = true; continue };
        if !meta.is_dir() || is_link(&meta) {
            continue;
        }
        let Ok(rd) = fs::read_dir(&dir) else { partial = true; continue };
        for item in rd {
            if *remaining == 0 || deadline.is_some_and(|dl| Instant::now() >= dl) {
                return true;
            }
            *remaining -= 1;
            let Ok(entry) = item else { partial = true; continue };
            let Ok(ft) = entry.file_type() else { partial = true; continue };
            if ft.is_symlink() { continue; }
            let path = entry.path();
            if ft.is_dir() {
                if depth == 1 && subtree.is_some_and(|name| entry.file_name() != name) {
                    continue;
                }
                if depth < max_depth {
                    stack.push((path, depth + 1));
                } else {
                    partial = true;
                }
            } else if ft.is_file() && (subtree.is_none() || depth >= 2) {
                if let Some(exts) = extensions {
                    let ext = path.extension().and_then(|e| e.to_str()).unwrap_or_default();
                    if !exts.iter().any(|x| x.eq_ignore_ascii_case(ext)) { continue; }
                }
                let Ok(md) = entry.metadata() else { partial = true; continue };
                if is_link(&md) { continue; }
                let Ok(modified) = md.modified() else { partial = true; continue };
                visit(path, modified, md.len());
            }
        }
    }
    partial
}

pub(super) fn is_link(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & 0x400 != 0 { return true; } // reparse point, including junctions
    }
    meta.is_symlink()
}

fn discover_files(sources: &[SourceDef], opts: &CommonOpts) -> (Vec<DiscoveredFile>, bool) {
    let mut out = Vec::new();
    let mut any_partial = false;
    let defaults = default_extensions();
    for src in sources {
        let allowed = if opts.all_files {
            None
        } else {
            Some(opts.ext_override.as_deref().or(src.extensions.as_deref()).unwrap_or(&defaults))
        };
        let mut remaining = MAX_WALK_ENTRIES;
        any_partial |= walk(src, allowed, &mut remaining, None, MAX_WALK_DEPTH, |path, modified, size| {
            out.push(DiscoveredFile {
                agent: src.agent.clone(),
                source_root: src.root.clone(),
                rel_path: path.strip_prefix(&src.root).unwrap_or(&path).to_path_buf(),
                full_path: path,
                size,
                modified,
            });
        });
    }
    (out, any_partial)
}

/// Read-only list of discovered session/log files across all 79 built-in agents + custom sources.
pub(crate) fn list_all_session_files(home: &Path) -> Vec<(String, PathBuf)> {
    let opts = CommonOpts::new();
    let Ok((_defaults, sources)) = assemble_sources(home, &opts) else {
        return Vec::new();
    };
    let (files, _partial) = discover_files(&sources, &opts);
    files.into_iter().map(|f| (f.agent, f.full_path)).collect()
}

pub(super) fn default_extensions() -> Vec<String> {
    DEFAULT_EXTS.iter().map(|s| s.to_string()).collect()
}

pub(super) fn fmt_bytes(b: u64) -> String {
    if b >= 1_073_741_824 {
        format!("{:.2} GB", b as f64 / 1_073_741_824.0)
    } else if b >= 1_048_576 {
        format!("{:.2} MB", b as f64 / 1_048_576.0)
    } else if b >= 1024 {
        format!("{:.1} KB", b as f64 / 1024.0)
    } else {
        format!("{b} B")
    }
}

fn fmt_age(mt: SystemTime, now: SystemTime) -> String {
    match now.duration_since(mt) {
        Ok(d) if d.as_secs() < 3600 => format!("{}m", d.as_secs() / 60),
        Ok(d) if d.as_secs() < 86_400 => format!("{:.1}h", d.as_secs_f64() / 3600.0),
        Ok(d) => format!("{:.1}d", d.as_secs_f64() / 86_400.0),
        Err(_) => "0m".to_string(),
    }
}

fn merge_findings(dst: &mut Vec<LeakFinding>, src: Vec<LeakFinding>) {
    for f in src {
        if let Some(existing) = dst.iter_mut().find(|e| e.rule_id == f.rule_id) {
            existing.count += f.count;
        } else {
            dst.push(f);
        }
    }
    dst.sort_by(|a, b| {
        b.severity
            .rank()
            .cmp(&a.severity.rank())
            .then_with(|| a.rule_id.cmp(b.rule_id))
    });
}

fn scan_chunk_stream(
    f: &mut File,
    start_offset: u64,
    max_bytes: Option<u64>,
    findings: &mut Vec<LeakFinding>,
) -> io::Result<()> {
    const CHUNK: usize = 1024 * 1024;
    const OVERLAP: usize = 512;
    f.seek(SeekFrom::Start(start_offset))?;
    let mut carry = Vec::<u8>::new();
    let mut buf = vec![0u8; CHUNK];
    let mut remaining = max_bytes.unwrap_or(u64::MAX);

    while remaining > 0 {
        let to_read = (remaining.min(CHUNK as u64)) as usize;
        let n = f.read(&mut buf[..to_read])?;
        if n == 0 {
            break;
        }
        remaining = remaining.saturating_sub(n as u64);

        let mut window = Vec::with_capacity(carry.len() + n);
        window.extend_from_slice(&carry);
        window.extend_from_slice(&buf[..n]);

        let text = String::from_utf8_lossy(&window);
        merge_findings(findings, scan_text_for_leaks(&text));

        let keep = window.len().min(OVERLAP);
        carry.clear();
        carry.extend_from_slice(&window[window.len() - keep..]);
    }
    Ok(())
}

/// Bounded streaming privacy/secret scan of a single file (safe for multi-GB files).
fn scan_file_for_leaks(
    path: &Path,
    deep: bool,
    scan_budget_bytes: u64,
) -> io::Result<FileScanResult> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let mut findings = Vec::new();
    let mut partial = false;

    if len == 0 {
        return Ok(FileScanResult { findings, partial });
    }

    if deep || len <= scan_budget_bytes {
        scan_chunk_stream(&mut f, 0, None, &mut findings)?;
    } else {
        partial = true;
        scan_chunk_stream(&mut f, 0, Some(LEAK_HEAD_BYTES), &mut findings)?;
        let tail_start = len.saturating_sub(LEAK_TAIL_BYTES);
        if tail_start > LEAK_HEAD_BYTES {
            scan_chunk_stream(&mut f, tail_start, Some(LEAK_TAIL_BYTES), &mut findings)?;
        }
    }

    Ok(FileScanResult { findings, partial })
}

fn summarize_findings_compact(findings: &[LeakFinding]) -> String {
    findings
        .iter()
        .map(|f| format!("{}({})×{}", f.rule_id, f.masked_hint, f.count))
        .collect::<Vec<_>>()
        .join("; ")
}

fn print_leak_alerts(
    results: &[(DiscoveredFile, FileScanResult)],
    min_sev: LeakSeverity,
) {
    let mut hits: Vec<(&DiscoveredFile, &FileScanResult)> = results
        .iter()
        .filter(|(_, r)| r.findings.iter().any(|f| f.severity >= min_sev))
        .map(|(d, r)| (d, r))
        .collect();
    hits.sort_by(|a, b| {
        let sa = a.1.findings.iter().map(|f| f.severity.rank()).max().unwrap_or(0);
        let sb = b.1.findings.iter().map(|f| f.severity.rank()).max().unwrap_or(0);
        sb.cmp(&sa).then_with(|| b.0.size.cmp(&a.0.size))
    });

    println!();
    println!("隐私与机密泄露安全提示 / Privacy & Secret Leak Alerts (>= {}):", min_sev.as_str());
    if hits.is_empty() {
        println!("  [OK] 未在已扫描范围内发现疑似私钥、API Key、口令或合规校验证件号 / No secret/PII alerts found in scanned scope.");
    } else {
        for (idx, (df, res)) in hits.iter().enumerate() {
            let max_s = res
                .findings
                .iter()
                .filter(|f| f.severity >= min_sev)
                .map(|f| f.severity)
                .max()
                .unwrap_or(LeakSeverity::Medium);
            let partial_tag = if res.partial { " [头部+尾部采样]" } else { "" };
            println!(
                "  [⚠ {}] #{:<2} {} | {}{} | {}",
                max_s.as_str(),
                idx + 1,
                df.agent,
                fmt_bytes(df.size),
                partial_tag,
                df.full_path.display()
            );
            for f in res.findings.iter().filter(|f| f.severity >= min_sev) {
                println!(
                    "        - [{}] {} · {} ({}) ×{} -> {}",
                    f.rule_id, f.severity.as_str(), f.title_zh, f.title_en, f.count, f.masked_hint
                );
            }
        }
        println!();
        println!("  安全处置建议 / Remediation:");
        println!("    1. 切勿将含 [⚠ CRITICAL/HIGH] 的原始会话日志打包、外发或贴入公开 Issue；若私钥/Token 已进入日志，请立即轮换凭证。");
        println!("    2. 仅保留脱敏归档：aph session clean --only-leaks --redact-backup --mode prune [--apply]");
    }
    if results.iter().any(|(_, r)| r.partial) {
        println!("  说明 / Note: 超过 {} 的大文件默认采样头尾（前2MB+后6MB），加 --deep-scan 可做全文件流式全量扫描。", fmt_bytes(LEAK_SCAN_BUDGET_BYTES));
    }
}

struct LeakBatch {
    results: Vec<(DiscoveredFile, FileScanResult)>,
    scanned: usize,
    unreadable: usize,
    timed_out: bool,
}

fn scan_logs(mut files: Vec<DiscoveredFile>, deep: bool, ui: TermUi) -> LeakBatch {
    let deadline = (!deep).then(|| Instant::now() + LEAK_TIME_BUDGET);
    let mut batch = LeakBatch { results: Vec::new(), scanned: 0, unreadable: 0, timed_out: false };
    files.sort_by_key(|f| std::cmp::Reverse(f.modified));
    let mut progress = Progress::new(ui, "检查日志", files.len());
    for df in files {
        if deadline.is_some_and(|dl| Instant::now() >= dl) {
            batch.timed_out = true;
            break;
        }
        match scan_file_for_leaks(&df.full_path, deep, LEAK_SCAN_BUDGET_BYTES) {
            Ok(res) => {
                batch.scanned += 1;
                if res.partial || !res.findings.is_empty() {
                    batch.results.push((df, res));
                }
            }
            Err(_) => batch.unreadable += 1,
        }
        progress.show(batch.scanned + batch.unreadable);
    }
    batch
}

fn report_coverage(batch: &LeakBatch, min_sev: LeakSeverity, ui: TermUi) {
    if batch.unreadable > 0 {
        println!("  {} {} 份日志无法读取。请核对文件权限。", ui.amber("部分结果"), batch.unreadable);
    }
    if batch.timed_out {
        println!("  {} 已达到 15 秒检查预算，可缩小 --agent 范围或使用 --deep-scan。", ui.amber("部分结果"));
    }
    if batch.scanned > 0 {
        print_leak_alerts(&batch.results, min_sev);
    }
}

fn scan_hint(empty: bool, partial: bool, ui: TermUi) {
    if empty {
        println!("  {} 试试 aph session --list 核对工具名，或用 --extra-dir 名称=路径 指定日志目录。", ui.amber("未找到匹配的日志。"));
    }
    if partial {
        println!("  {} 有目录无法访问，或遍历达到深度或条目上限。", ui.amber("部分结果"));
    }
}

fn cmd_scan(args: &[String], home: &Path) -> Result<(), String> {
    let mut opts = CommonOpts::new();
    opts.observation = true;
    let mut plain = false;
    let mut top: usize = 15;
    let mut scan_secrets = true;
    let mut deep_scan = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--no-color" => { plain = true; i += 1; }
            "--agent" if i + 1 < args.len() => {
                parse_agent_filter(&args[i + 1], &mut opts.agent_filter);
                i += 2;
            }
            "--extra-dir" if i + 1 < args.len() => {
                opts.extra_dirs.push(parse_extra_dir_spec(&args[i + 1], home));
                i += 2;
            }
            "--ext" if i + 1 < args.len() => {
                opts.ext_override = Some(parse_ext_csv(&args[i + 1]));
                i += 2;
            }
            "--all-files" => {
                opts.all_files = true;
                i += 1;
            }
            "--top" if i + 1 < args.len() => {
                top = args[i + 1].parse().map_err(|_| "无效的 --top / invalid --top".to_string())?;
                i += 2;
            }
            "--no-secrets" => {
                scan_secrets = false;
                i += 1;
            }
            "--deep-scan" => {
                deep_scan = true;
                i += 1;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let (_, sources) = assemble_sources(home, &opts)?;
    let ui = TermUi::interactive(plain);
    let (mut files, walk_partial) = discover_files(&sources, &opts);
    let now = SystemTime::now();

    let mut by_agent: BTreeMap<String, (usize, u64)> = BTreeMap::new();
    let mut total_bytes: u64 = 0;
    for f in &files {
        let e = by_agent.entry(f.agent.clone()).or_insert((0, 0));
        e.0 += 1;
        e.1 += f.size;
        total_bytes += f.size;
    }

    println!("{}  会话占用与安全总览 / Session Scan", ui.brand("APH"));
    println!(
        "  已探测源根目录 / Active roots: {} | 文件总数 / Total files: {} | 总占用 / Total size: {}",
        sources.len(),
        files.len(),
        fmt_bytes(total_bytes)
    );
    for (agent, (cnt, bytes)) in &by_agent {
        let share = *bytes as f64 / total_bytes.max(1) as f64;
        let bar = if ui.color { ui.cyan(&crate::terminal::render_bar(share, 12)) } else { String::new() };
        println!("  {agent:<19} {cnt:>5} 份  {:>10}  {:>5.1}%  {bar}", fmt_bytes(*bytes), 100.0 * share);
    }

    files.sort_by_key(|f| std::cmp::Reverse(f.size));
    if !files.is_empty() && top > 0 {
        println!();
        println!("体积排名前 {} 文件 / Top {} Largest Session Files:", top.min(files.len()), top.min(files.len()));
        for (idx, f) in files.iter().take(top).enumerate() {
            println!(
                "  #{:<2} {:<12} {:>9} {:>6}  {}",
                idx + 1,
                f.agent,
                fmt_bytes(f.size),
                fmt_age(f.modified, now),
                f.full_path.display()
            );
        }
    }

    scan_hint(files.is_empty(), walk_partial, ui);
    if scan_secrets && !files.is_empty() {
        let batch = scan_logs(files, deep_scan, ui);
        report_coverage(&batch, LeakSeverity::Medium, ui);
    }
    Ok(())
}

fn cmd_leaks(args: &[String], home: &Path) -> Result<(), String> {
    let mut opts = CommonOpts::new();
    opts.observation = true;
    let mut plain = false;
    let mut deep_scan = false;
    let mut min_sev = LeakSeverity::Medium;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--no-color" => { plain = true; i += 1; }
            "--agent" if i + 1 < args.len() => {
                parse_agent_filter(&args[i + 1], &mut opts.agent_filter);
                i += 2;
            }
            "--extra-dir" if i + 1 < args.len() => {
                opts.extra_dirs.push(parse_extra_dir_spec(&args[i + 1], home));
                i += 2;
            }
            "--ext" if i + 1 < args.len() => {
                opts.ext_override = Some(parse_ext_csv(&args[i + 1]));
                i += 2;
            }
            "--all-files" => {
                opts.all_files = true;
                i += 1;
            }
            "--deep-scan" => {
                deep_scan = true;
                i += 1;
            }
            "--min-severity" if i + 1 < args.len() => {
                min_sev = LeakSeverity::parse(&args[i + 1]).ok_or_else(|| {
                    "无效的 --min-severity（可选 medium|high|critical）".to_string()
                })?;
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let (_, sources) = assemble_sources(home, &opts)?;
    let ui = TermUi::interactive(plain);
    let (files, partial) = discover_files(&sources, &opts);
    println!("{}  隐私与机密泄露专项检查 / Leak Audit", ui.brand("APH"));
    scan_hint(files.is_empty(), partial, ui);
    let batch = scan_logs(files, deep_scan, ui);
    println!("  已检查 {} 份日志  ·  最低告警级别 {}", batch.scanned, min_sev.as_str());
    report_coverage(&batch, min_sev, ui);
    Ok(())
}

fn epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn is_path_inside_any(target: &Path, roots: &[SourceDef]) -> bool {
    let norm_target = normalize_for_prefix(target);
    for src in roots {
        let norm_root = normalize_for_prefix(&src.root);
        if norm_target == norm_root || norm_target.starts_with(&format!("{norm_root}/")) {
            return true;
        }
    }
    false
}

fn canonicalize_allowing_missing_tail(p: &Path) -> PathBuf {
    let raw_abs = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir()
            .map(|c| c.join(p))
            .unwrap_or_else(|_| p.to_path_buf())
    };

    let mut cleaned = PathBuf::new();
    for comp in raw_abs.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                if let Some(last) = cleaned.components().next_back() {
                    if matches!(last, Component::Normal(_)) {
                        cleaned.pop();
                    }
                }
            }
            other => cleaned.push(other.as_os_str()),
        }
    }

    let mut cur = cleaned.clone();
    let mut missing_tail: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = fs::canonicalize(&cur) {
            let mut out = canon;
            for seg in missing_tail.into_iter().rev() {
                out.push(seg);
            }
            return out;
        }
        let Some(name) = cur.file_name().map(|s| s.to_os_string()) else {
            return cleaned;
        };
        let Some(parent) = cur.parent() else {
            return cleaned;
        };
        if parent == cur {
            return cleaned;
        }
        missing_tail.push(name);
        cur = parent.to_path_buf();
    }
}

fn normalize_for_prefix(p: &Path) -> String {
    let abs = canonicalize_allowing_missing_tail(p);
    let mut s = abs.to_string_lossy().replace('\\', "/");
    if let Some(stripped) = s.strip_prefix("//?/") {
        s = stripped.to_string();
    }
    if cfg!(windows) {
        s = s.to_ascii_lowercase();
    }
    s.trim_end_matches('/').to_string()
}

fn validate_safe_backup_dir(backup_dir: &Path, sources: &[SourceDef]) -> Result<(), String> {
    if is_path_inside_any(backup_dir, sources) {
        return Err(format!(
            "安全拒绝：备份目录不能位于被扫描的会话源目录内 / Refusing backup dir inside session source root: {}",
            backup_dir.display()
        ));
    }
    Ok(())
}

fn fnv1a_64_step(hash: &mut u64, bytes: &[u8]) {
    for &b in bytes {
        *hash ^= b as u64;
        *hash = hash.wrapping_mul(0x100000001b3);
    }
}

fn stream_copy_and_hash(src: &Path, dst: &Path, redact: bool) -> io::Result<(u64, u64)> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut reader = BufReader::new(File::open(src)?);
    let mut writer = BufWriter::new(File::create(dst)?);
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut written: u64 = 0;

    if redact {
        let mut line_buf = Vec::<u8>::with_capacity(4096);
        loop {
            line_buf.clear();
            let n = reader.read_until(b'\n', &mut line_buf)?;
            if n == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&line_buf);
            let (clean, _) = sanitize_tool_output(&text);
            let out_bytes = clean.as_bytes();
            fnv1a_64_step(&mut hash, out_bytes);
            writer.write_all(out_bytes)?;
            written += out_bytes.len() as u64;
        }
    } else {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            fnv1a_64_step(&mut hash, &buf[..n]);
            writer.write_all(&buf[..n])?;
            written += n as u64;
        }
    }
    writer.flush()?;
    Ok((written, hash))
}

fn hash_file(path: &Path) -> io::Result<(u64, u64)> {
    let mut f = File::open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut hash: u64 = 0xcbf29ce484222325;
    let mut total = 0u64;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        fnv1a_64_step(&mut hash, &buf[..n]);
        total += n as u64;
    }
    Ok((total, hash))
}

fn make_backup_rel(agent: &str, rel_path: &Path, used_rel: &mut BTreeSet<PathBuf>) -> PathBuf {
    let candidate = PathBuf::from(agent).join(rel_path);
    if used_rel.insert(candidate.clone()) {
        return candidate;
    }
    let fname = candidate
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "file".to_string());
    let parent = candidate.parent().map(Path::to_path_buf).unwrap_or_default();
    for idx in 2..10_000 {
        let alt = parent.join(format!("{idx}_{fname}"));
        if used_rel.insert(alt.clone()) {
            return alt;
        }
    }
    candidate
}

struct ManifestRecord {
    agent: String,
    original_path: String,
    backup_rel_path: String,
    bytes: u64,
    fnv1a64: String,
    redacted: bool,
}

fn write_manifest(
    backup_dir: &Path,
    mode: &str,
    records: &[ManifestRecord],
) -> Result<PathBuf, String> {
    fs::create_dir_all(backup_dir)
        .map_err(|e| format!("创建备份目录失败 / Failed to create {}: {e}", backup_dir.display()))?;
    let path = backup_dir.join("manifest.json");
    let mut out = String::new();
    out.push_str("{\n");
    out.push_str(&format!("  \"created_epoch_s\": {},\n", epoch_secs()));
    out.push_str(&format!("  \"mode\": \"{}\",\n", json_escape(mode)));
    out.push_str("  \"entries\": [\n");
    for (idx, r) in records.iter().enumerate() {
        let comma = if idx + 1 < records.len() { "," } else { "" };
        out.push_str(&format!(
            "    {{\"agent\":\"{}\",\"original_path\":\"{}\",\"backup_rel_path\":\"{}\",\"bytes\":{},\"fnv1a64\":\"{}\",\"redacted\":{}}}{}\n",
            json_escape(&r.agent),
            json_escape(&r.original_path),
            json_escape(&r.backup_rel_path),
            r.bytes,
            json_escape(&r.fnv1a64),
            r.redacted,
            comma
        ));
    }
    out.push_str("  ]\n}\n");
    fs::write(&path, out).map_err(|e| format!("写入 manifest 失败 / Failed writing manifest: {e}"))?;
    Ok(path)
}

fn matches_substr_any(path: &Path, patterns: &[String]) -> bool {
    if patterns.is_empty() {
        return false;
    }
    let lower = path.to_string_lossy().to_ascii_lowercase();
    patterns.iter().any(|p| lower.contains(&p.to_ascii_lowercase()))
}

fn prompt_line(prompt: &str) -> io::Result<String> {
    print!("{prompt}");
    io::stdout().flush()?;
    let mut line = String::new();
    io::stdin().read_line(&mut line)?;
    Ok(line.trim().to_string())
}

fn cmd_backup(args: &[String], home: &Path) -> Result<(), String> {
    let mut opts = CommonOpts::new();
    let mut backup_dir: Option<PathBuf> = None;
    let mut older_than_days: Option<u64> = None;
    let mut min_size_mb: Option<u64> = None;
    let mut only_match: Vec<String> = Vec::new();
    let mut keep_match: Vec<String> = Vec::new();
    let mut redact_backup = false;
    let mut interactive = false;
    let mut apply = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                parse_agent_filter(&args[i + 1], &mut opts.agent_filter);
                i += 2;
            }
            "--extra-dir" if i + 1 < args.len() => {
                opts.extra_dirs.push(parse_extra_dir_spec(&args[i + 1], home));
                i += 2;
            }
            "--ext" if i + 1 < args.len() => {
                opts.ext_override = Some(parse_ext_csv(&args[i + 1]));
                i += 2;
            }
            "--all-files" => {
                opts.all_files = true;
                i += 1;
            }
            "--to" | "--backup-dir" if i + 1 < args.len() => {
                backup_dir = Some(expand_tilde(&args[i + 1], home));
                i += 2;
            }
            "--older-than-days" if i + 1 < args.len() => {
                older_than_days = Some(args[i + 1].parse().map_err(|_| "无效的 --older-than-days".to_string())?);
                i += 2;
            }
            "--min-size-mb" if i + 1 < args.len() => {
                min_size_mb = Some(args[i + 1].parse().map_err(|_| "无效的 --min-size-mb".to_string())?);
                i += 2;
            }
            "--only-match" if i + 1 < args.len() => {
                only_match.push(args[i + 1].clone());
                i += 2;
            }
            "--keep-match" if i + 1 < args.len() => {
                keep_match.push(args[i + 1].clone());
                i += 2;
            }
            "--redact-backup" => {
                redact_backup = true;
                i += 1;
            }
            "--interactive" | "-i" => {
                interactive = true;
                i += 1;
            }
            "--apply" => {
                apply = true;
                i += 1;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let (defaults, sources) = assemble_sources(home, &opts)?;
    let dest = backup_dir
        .or_else(|| defaults.backup_dir.map(|d| d.join(format!("backup-{}", epoch_secs()))))
        .unwrap_or_else(|| home.join(".aph").join("backups").join("sessions").join(format!("backup-{}", epoch_secs())));

    let final_dest = if interactive {
        let input = prompt_line(&format!("备份目标路径 / Backup target [回车保留/Enter={}] : ", dest.display()))
            .map_err(|e| format!("读取输入失败 / Input error: {e}"))?;
        if input.is_empty() { dest } else { expand_tilde(&input, home) }
    } else {
        dest
    };
    validate_safe_backup_dir(&final_dest, &sources)?;

    let (files, _) = discover_files(&sources, &opts);
    let now = SystemTime::now();
    let min_bytes = min_size_mb.map(|m| m * 1_048_576).unwrap_or(0);
    let age_cut = older_than_days.map(|d| Duration::from_secs(d * 86_400));

    let mut selected = Vec::new();
    for f in files {
        if f.size < min_bytes {
            continue;
        }
        if let Some(dur) = age_cut {
            if now.duration_since(f.modified).unwrap_or_default() < dur {
                continue;
            }
        }
        if !only_match.is_empty() && !matches_substr_any(&f.full_path, &only_match) {
            continue;
        }
        if matches_substr_any(&f.full_path, &keep_match) {
            continue;
        }
        selected.push(f);
    }

    let mut final_list = Vec::new();
    if interactive && !selected.is_empty() {
        let mut copy_all = false;
        for (idx, f) in selected.iter().enumerate() {
            if copy_all {
                final_list.push(f.clone());
                continue;
            }
            let ans = prompt_line(&format!(
                "  [{}/{}] {} | {} | {} -> [b]备份/backup [s]跳过/skip(默认) [a]全部备份/all [q]退出/quit: ",
                idx + 1,
                selected.len(),
                f.agent,
                fmt_bytes(f.size),
                f.full_path.display()
            ))
            .map_err(|e| format!("读取输入失败: {e}"))?;
            match ans.to_ascii_lowercase().as_str() {
                "b" | "y" => final_list.push(f.clone()),
                "a" => {
                    copy_all = true;
                    final_list.push(f.clone());
                }
                "q" => break,
                _ => {}
            }
        }
    } else {
        final_list = selected;
    }

    let total_bytes: u64 = final_list.iter().map(|f| f.size).sum();
    println!(
        "APH Session Backup / 会话只读归档 ({})",
        if apply { "执行模式 / APPLY" } else { "干跑预览 / DRY-RUN" }
    );
    println!("  备份目的地 / Destination : {}", final_dest.display());
    println!("  待归档文件 / Candidates  : {} files ({})", final_list.len(), fmt_bytes(total_bytes));
    println!("  脱敏归档 / Redact copy   : {}", redact_backup);
    for (idx, f) in final_list.iter().take(20).enumerate() {
        println!("    #{:<2} {:<12} {:>9}  {}", idx + 1, f.agent, fmt_bytes(f.size), f.full_path.display());
    }
    if final_list.len() > 20 {
        println!("    ... 其余 {} 个文件已省略 / {} more files omitted", final_list.len() - 20, final_list.len() - 20);
    }

    if !apply {
        println!("  提示 / Dry-run: 未写入任何文件。确认无误后附加 --apply 执行备份。");
        return Ok(());
    }

    if interactive {
        let confirm = prompt_line(&format!("确认归档 {} 个文件到 {} ? [y/N]: ", final_list.len(), final_dest.display()))
            .map_err(|e| format!("读取确认失败: {e}"))?;
        if !matches!(confirm.to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("已取消 / Cancelled.");
            return Ok(());
        }
    }

    let mut used_rel = BTreeSet::new();
    let mut records = Vec::new();
    let mut total_written = 0u64;
    for f in &final_list {
        let rel = make_backup_rel(&f.agent, &f.rel_path, &mut used_rel);
        let dst = final_dest.join(&rel);
        let (written, hash) = stream_copy_and_hash(&f.full_path, &dst, redact_backup)
            .map_err(|e| format!("备份 {} 失败: {e}", f.full_path.display()))?;
        total_written += written;
        records.push(ManifestRecord {
            agent: f.agent.clone(),
            original_path: f.full_path.to_string_lossy().into_owned(),
            backup_rel_path: rel.to_string_lossy().replace('\\', "/"),
            bytes: written,
            fnv1a64: format!("{hash:016x}"),
            redacted: redact_backup,
        });
    }
    let manifest_path = write_manifest(&final_dest, if redact_backup { "backup-redacted" } else { "backup" }, &records)?;
    write_maint_audit(home, "session-backup", records.len(), total_written, redact_backup);
    println!(
        "归档完成 / Backup completed: {} files ({}) -> {} (manifest: {})",
        records.len(),
        fmt_bytes(total_written),
        final_dest.display(),
        manifest_path.display()
    );
    Ok(())
}

fn stream_tail_slim(path: &Path, keep_tail_mb: u64, keep_tail_lines: Option<usize>) -> io::Result<u64> {
    let f = File::open(path)?;
    let len = f.metadata()?.len();
    drop(f);

    let start_offset = if let Some(lines_want) = keep_tail_lines {
        if lines_want == 0 {
            len
        } else {
            find_tail_lines_offset(path, len, lines_want)?
        }
    } else {
        let keep_bytes = keep_tail_mb * 1_048_576;
        if len <= keep_bytes {
            return Ok(len);
        }
        let approx = len - keep_bytes;
        align_after_next_newline(path, approx, len)?
    };

    if start_offset == 0 {
        return Ok(len);
    }

    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    let fname = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "session.jsonl".to_string());
    let pid = std::process::id();
    let tmp = parent.join(format!("{fname}.{pid}.aph-tmp"));
    let bak = parent.join(format!("{fname}.{pid}.aph-bak"));

    {
        let mut reader = File::open(path)?;
        reader.seek(SeekFrom::Start(start_offset))?;
        let mut writer = BufWriter::new(File::create(&tmp)?);
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let n = reader.read(&mut buf)?;
            if n == 0 {
                break;
            }
            writer.write_all(&buf[..n])?;
        }
        writer.flush()?;
    }

    if bak.exists() {
        let _ = fs::remove_file(&bak);
    }
    fs::rename(path, &bak)?;
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::rename(&bak, path);
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    let _ = fs::remove_file(&bak);
    Ok(fs::metadata(path).map(|m| m.len()).unwrap_or(len - start_offset))
}

fn align_after_next_newline(path: &Path, approx: u64, len: u64) -> io::Result<u64> {
    if approx == 0 || approx >= len {
        return Ok(approx);
    }
    let mut f = File::open(path)?;
    f.seek(SeekFrom::Start(approx))?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut pos = approx;
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            return Ok(len);
        }
        if let Some(rel) = buf[..n].iter().position(|&b| b == b'\n') {
            return Ok(pos + rel as u64 + 1);
        }
        pos += n as u64;
    }
}

fn find_tail_lines_offset(path: &Path, len: u64, want: usize) -> io::Result<u64> {
    if len == 0 {
        return Ok(0);
    }
    const CHUNK: u64 = 256 * 1024;
    let mut f = File::open(path)?;
    let mut pos = len;
    let mut lines_found = 0usize;
    let mut buf = vec![0u8; CHUNK as usize];
    let mut skipped_trailing_nl = false;

    while pos > 0 {
        let read_start = pos.saturating_sub(CHUNK);
        let to_read = (pos - read_start) as usize;
        f.seek(SeekFrom::Start(read_start))?;
        f.read_exact(&mut buf[..to_read])?;

        for i in (0..to_read).rev() {
            let abs_pos = read_start + i as u64;
            if buf[i] == b'\n' {
                if !skipped_trailing_nl && abs_pos + 1 == len {
                    skipped_trailing_nl = true;
                    continue;
                }
                skipped_trailing_nl = true;
                lines_found += 1;
                if lines_found >= want {
                    return Ok(abs_pos + 1);
                }
            }
        }
        pos = read_start;
    }
    Ok(0)
}

fn prune_empty_ancestors(start_dir: Option<&Path>, source_root: &Path) {
    let mut cur = start_dir.map(Path::to_path_buf);
    while let Some(dir) = cur {
        if dir == source_root {
            break;
        }
        let Ok(mut rd) = fs::read_dir(&dir) else { break };
        if rd.next().is_some() {
            break;
        }
        if fs::remove_dir(&dir).is_err() {
            break;
        }
        cur = dir.parent().map(Path::to_path_buf);
    }
}

fn write_maint_audit(home: &Path, tool: &str, file_count: usize, bytes: u64, redacted: bool) {
    let audit_path = home.join(".aph").join("audit.jsonl");
    if let Some(parent) = audit_path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let line = format!(
        "{{\"ts_epoch_s\":{},\"audit_id\":\"maint-{}\",\"agent\":\"aph-cli\",\"event\":\"session_maint\",\"tool\":\"{}\",\"decision\":\"allow\",\"rule_id\":\"MAINT-001\",\"category\":\"session\",\"files\":{},\"bytes\":{},\"redacted\":{}}}\n",
        epoch_secs(),
        epoch_secs() % 100_000,
        json_escape(tool),
        file_count,
        bytes,
        redacted
    );
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(audit_path) {
        let _ = f.write_all(line.as_bytes());
    }
}

fn cmd_clean(args: &[String], home: &Path) -> Result<(), String> {
    let mut opts = CommonOpts::new();
    let mut mode = CleanMode::Prune;
    let mut keep_days_explicit: Option<u64> = None;
    let mut keep_latest_explicit: Option<usize> = None;
    let mut keep_tail_mb_explicit: Option<u64> = None;
    let mut keep_tail_lines: Option<usize> = None;
    let mut protect_active_explicit: Option<u64> = None;
    let mut include_active = false;
    let mut min_size_mb: Option<u64> = None;
    let mut keep_match: Vec<String> = Vec::new();
    let mut only_match: Vec<String> = Vec::new();
    let mut only_leaks = false;
    let mut deep_scan = false;
    let mut backup_dir: Option<PathBuf> = None;
    let mut no_backup = false;
    let mut redact_backup = false;
    let mut interactive = false;
    let mut apply = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                parse_agent_filter(&args[i + 1], &mut opts.agent_filter);
                i += 2;
            }
            "--extra-dir" if i + 1 < args.len() => {
                opts.extra_dirs.push(parse_extra_dir_spec(&args[i + 1], home));
                i += 2;
            }
            "--ext" if i + 1 < args.len() => {
                opts.ext_override = Some(parse_ext_csv(&args[i + 1]));
                i += 2;
            }
            "--all-files" => {
                opts.all_files = true;
                i += 1;
            }
            "--mode" if i + 1 < args.len() => {
                mode = match args[i + 1].to_ascii_lowercase().as_str() {
                    "prune" => CleanMode::Prune,
                    "slim" => CleanMode::Slim,
                    other => return Err(format!("不支持的 --mode: {other}（可选 prune|slim）")),
                };
                i += 2;
            }
            "--keep-days" if i + 1 < args.len() => {
                keep_days_explicit = Some(args[i + 1].parse().map_err(|_| "无效的 --keep-days".to_string())?);
                i += 2;
            }
            "--keep-latest" if i + 1 < args.len() => {
                keep_latest_explicit = Some(args[i + 1].parse().map_err(|_| "无效的 --keep-latest".to_string())?);
                i += 2;
            }
            "--keep-tail-mb" if i + 1 < args.len() => {
                keep_tail_mb_explicit = Some(args[i + 1].parse().map_err(|_| "无效的 --keep-tail-mb".to_string())?);
                i += 2;
            }
            "--keep-tail-lines" if i + 1 < args.len() => {
                keep_tail_lines = Some(args[i + 1].parse().map_err(|_| "无效的 --keep-tail-lines".to_string())?);
                i += 2;
            }
            "--protect-active-mins" if i + 1 < args.len() => {
                protect_active_explicit = Some(args[i + 1].parse().map_err(|_| "无效的 --protect-active-mins".to_string())?);
                i += 2;
            }
            "--include-active" => {
                include_active = true;
                i += 1;
            }
            "--min-size-mb" if i + 1 < args.len() => {
                min_size_mb = Some(args[i + 1].parse().map_err(|_| "无效的 --min-size-mb".to_string())?);
                i += 2;
            }
            "--keep-match" if i + 1 < args.len() => {
                keep_match.push(args[i + 1].clone());
                i += 2;
            }
            "--only-match" if i + 1 < args.len() => {
                only_match.push(args[i + 1].clone());
                i += 2;
            }
            "--only-leaks" => {
                only_leaks = true;
                i += 1;
            }
            "--deep-scan" => {
                deep_scan = true;
                i += 1;
            }
            "--backup-dir" | "--to" if i + 1 < args.len() => {
                backup_dir = Some(expand_tilde(&args[i + 1], home));
                i += 2;
            }
            "--no-backup" => {
                no_backup = true;
                i += 1;
            }
            "--redact-backup" => {
                redact_backup = true;
                i += 1;
            }
            "--interactive" | "-i" => {
                interactive = true;
                i += 1;
            }
            "--apply" => {
                apply = true;
                i += 1;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let (defaults, sources) = assemble_sources(home, &opts)?;
    let target_focused = min_size_mb.is_some() || only_leaks;
    let keep_days = keep_days_explicit.unwrap_or_else(|| {
        if target_focused { 0 } else { defaults.keep_days.unwrap_or(14) }
    });
    let keep_latest = keep_latest_explicit.unwrap_or_else(|| {
        if target_focused { 0 } else { defaults.keep_latest.unwrap_or(5) }
    });
    let keep_tail_mb = keep_tail_mb_explicit.unwrap_or_else(|| defaults.keep_tail_mb.unwrap_or(4));
    let protect_active_mins = if include_active {
        0
    } else {
        protect_active_explicit.unwrap_or_else(|| defaults.protect_active_mins.unwrap_or(15))
    };

    let default_dest = backup_dir
        .or_else(|| defaults.backup_dir.map(|d| d.join(format!("clean-{}", epoch_secs()))))
        .unwrap_or_else(|| home.join(".aph").join("backups").join("sessions").join(format!("clean-{}", epoch_secs())));

    let (final_no_backup, final_dest) = if interactive && !no_backup {
        let input = prompt_line(&format!(
            "清理前备份目录 / Backup dir before clean [回车/Enter={} | 输入 none 不备份]: ",
            default_dest.display()
        ))
        .map_err(|e| format!("读取输入失败: {e}"))?;
        if input.eq_ignore_ascii_case("none") {
            (true, default_dest)
        } else if input.is_empty() {
            (false, default_dest)
        } else {
            (false, expand_tilde(&input, home))
        }
    } else {
        (no_backup, default_dest)
    };

    if !final_no_backup {
        validate_safe_backup_dir(&final_dest, &sources)?;
    }

    let (files, _) = discover_files(&sources, &opts);
    let now = SystemTime::now();

    // Determine newest N protected files per agent
    let mut newest_protected: BTreeSet<PathBuf> = BTreeSet::new();
    if keep_latest > 0 {
        let mut by_agent: BTreeMap<String, Vec<&DiscoveredFile>> = BTreeMap::new();
        for f in &files {
            by_agent.entry(f.agent.clone()).or_default().push(f);
        }
        for (_, mut list) in by_agent {
            list.sort_by(|a, b| b.modified.cmp(&a.modified));
            for f in list.into_iter().take(keep_latest) {
                newest_protected.insert(f.full_path.clone());
            }
        }
    }

    let min_bytes = min_size_mb.map(|m| m * 1_048_576).unwrap_or(0);
    let mut evals = Vec::new();
    for f in files {
        if !only_match.is_empty() && !matches_substr_any(&f.full_path, &only_match) {
            continue;
        }
        if f.size < min_bytes {
            continue;
        }

        let mut keep_reasons = Vec::new();
        if matches_substr_any(&f.full_path, &keep_match) {
            keep_reasons.push("matched --keep-match".to_string());
        }
        if newest_protected.contains(&f.full_path) {
            keep_reasons.push(format!("newest {keep_latest} per agent"));
        }
        let age = now.duration_since(f.modified).unwrap_or_default();
        if protect_active_mins > 0 && age < Duration::from_secs(protect_active_mins * 60) {
            keep_reasons.push(format!("active <{protect_active_mins}m"));
        }
        if keep_days > 0 && age < Duration::from_secs(keep_days * 86_400) {
            keep_reasons.push(format!("within {keep_days}d"));
        }
        if mode == CleanMode::Slim && keep_tail_lines.is_none() && f.size <= keep_tail_mb * 1_048_576 {
            keep_reasons.push(format!("already <= {keep_tail_mb} MB"));
        }

        // Scan candidates (and optionally all non-excluded files when --only-leaks is set) for leak alerts
        let need_scan = keep_reasons.is_empty() || only_leaks;
        let (findings, leak_partial) = if need_scan {
            match scan_file_for_leaks(&f.full_path, deep_scan, LEAK_SCAN_BUDGET_BYTES) {
                Ok(r) => (r.findings, r.partial),
                Err(_) => (Vec::new(), false),
            }
        } else {
            (Vec::new(), false)
        };

        if only_leaks && findings.is_empty() {
            continue;
        }

        evals.push(EvalCandidate {
            file: f,
            keep_reasons,
            findings,
            leak_partial,
        });
    }

    let kept_count = evals.iter().filter(|e| e.is_kept()).count();
    let mut candidates: Vec<EvalCandidate> = evals.into_iter().filter(|e| !e.is_kept()).collect();
    candidates.sort_by(|a, b| b.file.size.cmp(&a.file.size));

    println!(
        "APH Session Clean / 会话备份与{} ({})",
        if mode == CleanMode::Slim { "尾部瘦身" } else { "清理归档" },
        if apply { "执行模式 / APPLY" } else { "干跑预览 / DRY-RUN" }
    );
    println!(
        "  保留策略 / Retention   : keep-days={keep_days}, keep-latest={keep_latest}, protect-active={protect_active_mins}m, tail={}",
        keep_tail_lines
            .map(|n| format!("{n} lines"))
            .unwrap_or_else(|| format!("{keep_tail_mb} MB"))
    );
    println!(
        "  备份策略 / Backup      : {}{}",
        if final_no_backup {
            "⚠ 已禁用备份 (--no-backup)".to_string()
        } else {
            final_dest.display().to_string()
        },
        if redact_backup { " [自动脱敏 / redact]" } else { "" }
    );
    println!(
        "  保留文件 / Kept        : {kept_count} | 候选处理 / Candidates: {}",
        candidates.len()
    );
    if final_no_backup {
        println!("  ⚠ 警告 / Warning: 已选择 --no-backup，清理或瘦身后无法从备份恢复原始数据。");
    }

    // Action plan per candidate
    let mut actions: Vec<(EvalCandidate, CleanMode)> = Vec::new();
    if interactive && !candidates.is_empty() {
        let mut apply_rest: Option<CleanMode> = None;
        for (idx, cand) in candidates.iter().enumerate() {
            if let Some(m) = apply_rest {
                actions.push((cand.clone(), m));
                continue;
            }
            let leak_badge = cand
                .max_severity()
                .map(|s| format!(" | ⚠ LEAK {} ({})", s.as_str(), summarize_findings_compact(&cand.findings)))
                .unwrap_or_default();
            println!(
                "  [{}/{}] {} | {} | {}{} | {}",
                idx + 1,
                candidates.len(),
                cand.file.agent,
                fmt_bytes(cand.file.size),
                fmt_age(cand.file.modified, now),
                leak_badge,
                cand.file.full_path.display()
            );
            let ans = prompt_line(
                "    选择操作 / Action: [k]保留/keep(默认) [p]备份并删除/prune [s]备份并瘦身/slim [a]剩余全用当前模式/all [q]退出/quit: ",
            )
            .map_err(|e| format!("读取输入失败: {e}"))?;
            match ans.to_ascii_lowercase().as_str() {
                "p" => actions.push((cand.clone(), CleanMode::Prune)),
                "s" => actions.push((cand.clone(), CleanMode::Slim)),
                "a" => {
                    apply_rest = Some(mode);
                    actions.push((cand.clone(), mode));
                }
                "q" => break,
                _ => {}
            }
        }
    } else {
        for cand in candidates {
            actions.push((cand, mode));
        }
    }

    let mut est_saved: u64 = 0;
    let tail_est = keep_tail_mb * 1_048_576;
    for (idx, (cand, act_mode)) in actions.iter().enumerate() {
        let saved = match act_mode {
            CleanMode::Prune => cand.file.size,
            CleanMode::Slim if keep_tail_lines.is_none() => cand.file.size.saturating_sub(tail_est),
            CleanMode::Slim => cand.file.size,
        };
        est_saved += saved;
        if idx < 25 {
            let leak_note = if cand.findings.is_empty() {
                String::new()
            } else {
                let p_tag = if cand.leak_partial { "+" } else { "" };
                format!(" [⚠ LEAK{} {}]", p_tag, summarize_findings_compact(&cand.findings))
            };
            println!(
                "  - [{}] {:<12} {:>9} -> 预计释放 {:>9}  {}{}",
                act_mode.as_str(),
                cand.file.agent,
                fmt_bytes(cand.file.size),
                fmt_bytes(saved),
                cand.file.full_path.display(),
                leak_note
            );
        }
    }
    if actions.len() > 25 {
        println!("  ... 其余 {} 个候选已省略", actions.len() - 25);
    }
    println!(
        "  汇总 / Summary: 待处理 {} 个文件，预计释放空间约 {}。",
        actions.len(),
        fmt_bytes(est_saved)
    );

    if !apply {
        println!("  提示 / Dry-run: 未对任何文件做写入、备份或删除。确认后附加 --apply 执行。");
        return Ok(());
    }

    if interactive {
        let confirm = prompt_line(&format!("确认对以上 {} 个文件执行操作? [y/N]: ", actions.len()))
            .map_err(|e| format!("读取确认失败: {e}"))?;
        if !matches!(confirm.to_ascii_lowercase().as_str(), "y" | "yes") {
            println!("已取消 / Cancelled.");
            return Ok(());
        }
    }

    let mut used_rel = BTreeSet::new();
    let mut records = Vec::new();
    let mut actual_saved = 0u64;
    for (cand, act_mode) in &actions {
        if !final_no_backup {
            let rel = make_backup_rel(&cand.file.agent, &cand.file.rel_path, &mut used_rel);
            let dst = final_dest.join(&rel);
            let (written, hash) = stream_copy_and_hash(&cand.file.full_path, &dst, redact_backup)
                .map_err(|e| format!("备份 {} 失败: {e}", cand.file.full_path.display()))?;
            records.push(ManifestRecord {
                agent: cand.file.agent.clone(),
                original_path: cand.file.full_path.to_string_lossy().into_owned(),
                backup_rel_path: rel.to_string_lossy().replace('\\', "/"),
                bytes: written,
                fnv1a64: format!("{hash:016x}"),
                redacted: redact_backup,
            });
        }

        match act_mode {
            CleanMode::Prune => {
                fs::remove_file(&cand.file.full_path)
                    .map_err(|e| format!("删除 {} 失败: {e}", cand.file.full_path.display()))?;
                prune_empty_ancestors(cand.file.full_path.parent(), &cand.file.source_root);
                actual_saved += cand.file.size;
            }
            CleanMode::Slim => {
                let after = stream_tail_slim(&cand.file.full_path, keep_tail_mb, keep_tail_lines)
                    .map_err(|e| format!("瘦身 {} 失败: {e}", cand.file.full_path.display()))?;
                actual_saved += cand.file.size.saturating_sub(after);
            }
        }
    }

    if !final_no_backup && !records.is_empty() {
        let mpath = write_manifest(&final_dest, mode.as_str(), &records)?;
        println!("  已生成备份清单 / Manifest written: {}", mpath.display());
    }
    write_maint_audit(home, &format!("session-clean-{}", mode.as_str()), actions.len(), actual_saved, redact_backup);
    println!(
        "清理完成 / Clean completed: processed={} files | freed={}",
        actions.len(),
        fmt_bytes(actual_saved)
    );
    Ok(())
}

fn validate_safe_rel_path(rel: &str) -> Result<PathBuf, String> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("非法备份相对路径 / Unsafe absolute rel path: {rel}"));
    }
    for comp in p.components() {
        if matches!(comp, Component::ParentDir | Component::RootDir | Component::Prefix(_)) {
            return Err(format!("非法路径跳转 / Unsafe path traversal in manifest: {rel}"));
        }
    }
    Ok(p.to_path_buf())
}

fn cmd_restore(args: &[String]) -> Result<(), String> {
    let mut from_dir: Option<PathBuf> = None;
    let mut only_match: Vec<String> = Vec::new();
    let mut overwrite = false;
    let mut apply = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from" if i + 1 < args.len() => {
                from_dir = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--only-match" if i + 1 < args.len() => {
                only_match.push(args[i + 1].clone());
                i += 2;
            }
            "--overwrite" => {
                overwrite = true;
                i += 1;
            }
            "--apply" => {
                apply = true;
                i += 1;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let Some(dir) = from_dir else {
        return Err("请指定 --from <backup-dir>".to_string());
    };
    let manifest_path = dir.join("manifest.json");
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("读取 manifest 失败 / Failed reading {}: {e}", manifest_path.display()))?;
    let val = parse_json(&raw).map_err(|e| format!("manifest JSON 解析失败: {e}"))?;
    let Some(JsonValue::Array(entries)) = val.get("entries") else {
        return Err("manifest.json 缺少 entries 数组".to_string());
    };

    struct RestoreItem {
        src: PathBuf,
        dst: PathBuf,
        expected_hash: String,
    }

    let mut items = Vec::new();
    for entry in entries {
        let Some(orig) = entry.get_str("original_path") else { continue };
        let Some(rel) = entry.get_str("backup_rel_path") else { continue };
        let Some(hash) = entry.get_str("fnv1a64") else { continue };
        let dst = PathBuf::from(orig);
        if !only_match.is_empty() && !matches_substr_any(&dst, &only_match) {
            continue;
        }
        let safe_rel = validate_safe_rel_path(rel)?;
        items.push(RestoreItem {
            src: dir.join(safe_rel),
            dst,
            expected_hash: hash.to_string(),
        });
    }

    println!(
        "APH Session Restore / 备份校验与恢复 ({})",
        if apply { "执行模式 / APPLY" } else { "干跑预览 / DRY-RUN" }
    );
    println!("  来源目录 / Source manifest: {}", manifest_path.display());
    println!("  匹配条目 / Matching entries: {}", items.len());

    let mut verified_items = Vec::new();
    let mut skipped_exists = 0usize;
    for it in items {
        let (_, actual_hash) = hash_file(&it.src)
            .map_err(|e| format!("读取备份文件 {} 失败: {e}", it.src.display()))?;
        let actual_hex = format!("{actual_hash:016x}");
        if actual_hex != it.expected_hash {
            return Err(format!(
                "校验失败 / Checksum mismatch for {}: expected {}, got {}",
                it.src.display(),
                it.expected_hash,
                actual_hex
            ));
        }
        if it.dst.exists() && !overwrite {
            skipped_exists += 1;
            println!("  [SKIP exists] {} (传入 --overwrite 可覆盖)", it.dst.display());
            continue;
        }
        println!("  [OK checksum] {} -> {}", it.src.display(), it.dst.display());
        verified_items.push(it);
    }

    if !apply {
        println!(
            "  提示 / Dry-run: 校验通过 {} 个（跳过已存在 {} 个）；附加 --apply 执行恢复。",
            verified_items.len(),
            skipped_exists
        );
        return Ok(());
    }

    for it in &verified_items {
        if let Some(parent) = it.dst.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| format!("创建目标目录失败 {}: {e}", parent.display()))?;
        }
        fs::copy(&it.src, &it.dst)
            .map_err(|e| format!("恢复 {} 失败: {e}", it.dst.display()))?;
    }
    println!(
        "恢复完成 / Restore completed: restored={} files (skipped_existing={})",
        verified_items.len(),
        skipped_exists
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_sandbox(name: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = env::temp_dir().join(format!("aph_sess_maint_{name}_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn write_file_bytes(path: &Path, content: &[u8]) {
        if let Some(p) = path.parent() {
            fs::create_dir_all(p).unwrap();
        }
        fs::write(path, content).unwrap();
    }

    #[test]
    fn dry_run_leaves_files_and_backup_dir_untouched() {
        let sb = mk_sandbox("dry_run");
        let home = sb.join("home");
        let sess = home.join(".claude").join("projects").join("p1");
        let f1 = sess.join("huge.jsonl");
        let big = vec![b'a'; 2 * 1024 * 1024];
        write_file_bytes(&f1, &big);
        let bdir = sb.join("backup_out");

        let args: Vec<String> = [
            "--min-size-mb", "1",
            "--include-active",
            "--backup-dir", bdir.to_str().unwrap(),
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        cmd_clean(&args, &home).expect("dry run succeeds");
        assert!(f1.is_file());
        assert_eq!(fs::metadata(&f1).unwrap().len(), 2 * 1024 * 1024);
        assert!(!bdir.exists());
        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn prune_and_restore_roundtrip_with_fnv1a_verification() {
        let sb = mk_sandbox("prune_restore");
        let home = sb.join("home");
        let f_target = home.join(".codex").join("sessions").join("2026").join("old.jsonl");
        let f_keep = home.join(".codex").join("sessions").join("2026").join("important-keep.jsonl");
        let payload = b"{\"line\":1,\"msg\":\"alpha\"}\n{\"line\":2,\"msg\":\"beta\"}\n";
        write_file_bytes(&f_target, payload);
        write_file_bytes(&f_keep, payload);
        let bdir = sb.join("archive");

        let clean_args: Vec<String> = [
            "--agent", "codex",
            "--keep-days", "0",
            "--keep-latest", "0",
            "--include-active",
            "--keep-match", "important-keep",
            "--backup-dir", bdir.to_str().unwrap(),
            "--apply",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        cmd_clean(&clean_args, &home).expect("clean apply");
        assert!(!f_target.exists(), "target should be pruned");
        assert!(f_keep.is_file(), "keep-match file must remain");
        assert!(bdir.join("manifest.json").is_file());

        let restore_args: Vec<String> = ["--from", bdir.to_str().unwrap(), "--apply"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        cmd_restore(&restore_args).expect("restore apply");
        assert_eq!(fs::read(&f_target).unwrap(), payload);
        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn slim_keeps_newline_aligned_tail_and_preserves_full_backup() {
        let sb = mk_sandbox("slim");
        let home = sb.join("home");
        let f = home.join(".gemini").join("antigravity").join("brain").join("b1").join("trace.jsonl");
        let mut content = String::new();
        for idx in 1..=200 {
            content.push_str(&format!("{{\"seq\":{idx},\"text\":\"record-{idx:04}\"}}\n"));
        }
        let orig_bytes = content.as_bytes().to_vec();
        write_file_bytes(&f, &orig_bytes);
        let bdir = sb.join("slim_bak");

        let args: Vec<String> = [
            "--agent", "antigravity",
            "--mode", "slim",
            "--keep-days", "0",
            "--keep-latest", "0",
            "--include-active",
            "--keep-tail-lines", "10",
            "--backup-dir", bdir.to_str().unwrap(),
            "--apply",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        cmd_clean(&args, &home).expect("slim apply");
        let after = fs::read_to_string(&f).unwrap();
        let lines: Vec<&str> = after.lines().collect();
        assert_eq!(lines.len(), 10);
        assert!(lines[0].starts_with("{\"seq\":191,"));
        assert!(lines[9].starts_with("{\"seq\":200,"));

        let restored = fs::read(bdir.join("antigravity").join("b1").join("trace.jsonl")).unwrap();
        assert_eq!(restored, orig_bytes);
        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn only_leaks_and_redact_backup_strip_exposed_secrets() {
        let sb = mk_sandbox("leaks_redact");
        let home = sb.join("home");
        let f_dirty = home.join(".aider").join("chat-secret.log");
        let f_clean = home.join(".aider").join("chat-clean.log");
        write_file_bytes(
            &f_dirty,
            b"user asked debug\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.Payload9876543210\nsk-proj-RealSecretValue1234567890\n",
        );
        write_file_bytes(&f_clean, b"normal conversation without any secrets\n");
        let bdir = sb.join("redacted_bak");

        let args: Vec<String> = [
            "--agent", "aider",
            "--only-leaks",
            "--include-active",
            "--redact-backup",
            "--backup-dir", bdir.to_str().unwrap(),
            "--apply",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect();

        cmd_clean(&args, &home).expect("clean only-leaks");
        assert!(!f_dirty.exists(), "dirty file should be pruned");
        assert!(f_clean.is_file(), "clean file must remain untouched");

        let archived = fs::read_to_string(bdir.join("aider").join("chat-secret.log")).unwrap();
        assert!(!archived.contains("RealSecretValue1234567890"));
        assert!(!archived.contains("Payload9876543210"));
        assert!(archived.contains("[REDACTED"));
        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn custom_toml_and_extra_dir_discover_external_agents() {
        let sb = mk_sandbox("custom_src");
        let home = sb.join("home");
        let ext_a = sb.join("my_custom_agent_logs");
        let ext_b = sb.join("adhoc_dir");
        write_file_bytes(&ext_a.join("run.trace"), b"ok");
        write_file_bytes(&ext_b.join("session.json"), b"{}");
        write_file_bytes(
            &home.join(".aph").join("session-sources.toml"),
            format!("[source.myagent]\npath = \"{}\"\nextensions = \"trace\"\n", ext_a.display().to_string().replace('\\', "/")).as_bytes(),
        );

        let mut opts = CommonOpts::new();
        opts.extra_dirs.push((Some("adhoc".to_string()), ext_b.clone()));
        parse_agent_filter("myagent,adhoc", &mut opts.agent_filter);
        let (_, sources) = assemble_sources(&home, &opts).unwrap();
        let (files, _) = discover_files(&sources, &opts);
        assert_eq!(files.len(), 2);
        let agents: BTreeSet<String> = files.iter().map(|f| f.agent.clone()).collect();
        assert!(agents.contains("myagent"));
        assert!(agents.contains("adhoc"));
        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn rejects_backup_dir_inside_scanned_source_root() {
        let sb = mk_sandbox("guard_loop");
        let home = sb.join("home");
        let root = home.join(".codex").join("sessions");
        write_file_bytes(&root.join("a.jsonl"), b"{}");

        // 1. Multi-level non-existent destination inside source root
        let bad_nested = root.join("nested").join("deeper").join("backup");
        let err1 = cmd_backup(
            &["--agent".into(), "codex".into(), "--to".into(), bad_nested.to_string_lossy().into_owned()],
            &home,
        )
        .unwrap_err();
        assert!(err1.contains("Refusing backup dir inside session source root"));

        // 2. Parent traversal trick (../sessions/sneaky)
        let bad_rel = root.join("..").join("sessions").join("sneaky");
        let err2 = cmd_backup(
            &["--agent".into(), "codex".into(), "--to".into(), bad_rel.to_string_lossy().into_owned()],
            &home,
        )
        .unwrap_err();
        assert!(err2.contains("Refusing backup dir inside session source root"));

        // 3. Unix symlinked parent (simulates macOS /var -> /private/var with non-existent child)
        #[cfg(unix)]
        {
            let link_home = sb.join("symlink_home");
            std::os::unix::fs::symlink(&home, &link_home).expect("create symlinked home");
            let bad_via_symlink = link_home
                .join(".codex")
                .join("sessions")
                .join("nonexistent-backup");
            let err3 = cmd_backup(
                &[
                    "--agent".into(),
                    "codex".into(),
                    "--to".into(),
                    bad_via_symlink.to_string_lossy().into_owned(),
                ],
                &home,
            )
            .unwrap_err();
            assert!(err3.contains("Refusing backup dir inside session source root"));
        }

        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn new_logs_are_observation_only_and_skip_unrelated_files() {
        let home = mk_sandbox("observations").join("home");
        for rel in [
            ".orca/logs/app.log", ".pi/agent/sessions/entry.jsonl",
            ".local/share/opencode/log/server.log", ".local/share/opencode/auth.json",
            ".openclaw/agents/main/sessions/foo.jsonl", ".openclaw/agents/main/agent/auth.json",
            ".cursor/projects/p/agent-transcripts/transcript.jsonl", ".cursor/projects/p/mcps/tool.json",
        ] {
            write_file_bytes(&home.join(rel), b"{}");
        }
        let mut opts = CommonOpts::new();
        parse_agent_filter("orca,pi,cursor,opencode,openclaw", &mut opts.agent_filter);
        let (_, old) = assemble_sources(&home, &opts).unwrap();
        assert!(!old.iter().any(|s| matches!(s.agent.as_str(), "orca" | "pi" | "cursor" | "openclaw")));
        opts.observation = true;
        let (_, sources) = assemble_sources(&home, &opts).unwrap();
        let (files, partial) = discover_files(&sources, &opts);
        assert!(!partial);
        assert_eq!(files.len(), 5);
        assert!(!files.iter().any(|f| f.full_path.ends_with("auth.json") || f.full_path.ends_with("tool.json")));
    }

    #[test]
    fn discovers_domestic_agents_and_skips_auth_or_secret_dirs() {
        let sb = mk_sandbox("domestic_agents");
        let home = sb.join("home");

        // Included session/log dirs
        write_file_bytes(&home.join(".deepseek").join("logs").join("run.log"), b"log");
        write_file_bytes(&home.join(".deepseek").join("tool_outputs").join("out.txt"), b"out");
        write_file_bytes(&home.join(".workbuddy").join("sessions").join("s1.jsonl"), b"{}");
        write_file_bytes(&home.join(".trae").join("trae-browser-screenshots").join("shot.txt"), b"ok");
        write_file_bytes(&home.join(".qoder").join("projects").join("p.jsonl"), b"{}");
        write_file_bytes(&home.join(".qoder-cn").join("logs").join("q.log"), b"log");
        write_file_bytes(&home.join(".codewhale").join("sessions").join("cw1.jsonl"), b"{}");
        write_file_bytes(&home.join(".opencode").join("sessions").join("oc1.jsonl"), b"{}");

        // Sensitive / binary / worktree folders that MUST stay excluded
        write_file_bytes(&home.join(".deepseek").join("secrets").join("master.json"), b"secret");
        write_file_bytes(&home.join(".codewhale").join("secrets").join("keys.json"), b"secret");
        write_file_bytes(&home.join(".workbuddy").join("binaries").join("tool.txt"), b"bin");
        write_file_bytes(&home.join(".trae").join("work").join("repo.log"), b"work");
        write_file_bytes(&home.join(".qoder").join(".auth").join("token.json"), b"auth");

        let mut opts = CommonOpts::new();
        parse_agent_filter("deepseek,wb,trae-solo,qoder-cn,codewhale,opencode", &mut opts.agent_filter);
        let (_, sources) = assemble_sources(&home, &opts).unwrap();
        let (files, _) = discover_files(&sources, &opts);

        let agents: BTreeSet<String> = files.iter().map(|f| f.agent.clone()).collect();
        assert!(agents.contains("deepseek-harness"));
        assert!(agents.contains("workbuddy"));
        assert!(agents.contains("trae"));
        assert!(agents.contains("qoder"));
        assert!(agents.contains("codewhale"));
        assert!(agents.contains("opencode"));
        assert_eq!(files.len(), 8);

        for f in &files {
            let p = f.full_path.to_string_lossy();
            assert!(!p.contains("secrets"));
            assert!(!p.contains("binaries"));
            assert!(!p.contains(".auth"));
            assert!(!p.contains("\\work\\") && !p.contains("/work/"));
        }
        let _ = fs::remove_dir_all(&sb);
    }
}
