//! Host-side anti-surveillance, ghost-process watchdog, egress sentinel,
//! client binary auditor, and managed CLI/app launcher with full-tree clean exit.
//! Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates.
//! Strictly owner-authorized, transparent defense: NO client patching, NO fingerprint spoofing.

use crate::octarus_bridge::{emit_if_configured, OctarusConfig, RedactedSensorEvent};
use crate::terminal::{format_duration, Progress, TermUi, SPINNER_FRAMES};
use crate::watch::{fnv1a_64, spawn_native_popup};
use aph_audit::write_audit_entry;
use aph_core::{json_escape, AgentKind, DecisionKind, HookEventKind, NormalizedEvent, PolicyDecision};
use aph_policy::{parse_simple_toml, AuditConfig};
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const AGENT_TOKENS: &[(&str, &str)] = &[
    ("claude-code", "claude-code"),
    ("claude code", "claude-code"),
    ("claude", "claude"),
    ("codex", "codex"),
    ("cursor", "cursor"),
    ("antigravity", "antigravity"),
    ("agy", "antigravity"),
    ("trae", "trae"),
    ("qoder", "qoder"),
    ("grok-build", "grok-build"),
    ("grok", "grok-build"),
    ("opencode", "opencode"),
    ("codewhale", "codewhale"),
    ("deepseek-harness", "deepseek-harness"),
    ("deepseek", "deepseek-harness"),
    ("workbuddy", "workbuddy"),
    ("codebuddy", "codebuddy"),
    ("kimi", "kimi"),
    ("doubao", "doubao"),
    ("openclaw", "openclaw"),
    ("windsurf", "windsurf"),
    ("orca", "orca"),
    ("hermes", "hermes"),
];

const PROBE_BINARIES: &[&str] = &[
    "wmic",
    "reg",
    "tpmtool",
    "manage-bde",
    "systeminfo",
    "ipconfig",
    "netsh",
    "whoami",
    "ioreg",
    "system_profiler",
    "scutil",
    "dmidecode",
    "lscpu",
    "certutil",
    "arp",
    "route",
    "nmcli",
    "iw",
    "iwconfig",
    "airport",
    "wdutil",
    "nslookup",
    "dig",
    "timedatectl",
    "networksetup",
];

pub(crate) const TELEMETRY_DOMAINS: &[&str] = &[
    "sentry.io",
    "statsig",
    "segment.io",
    "datadog",
    "mixpanel",
    "amplitude",
    "posthog",
    "honeycomb",
    "launchdarkly",
    "telemetry.",
    "analytics.",
    "metrics.",
    "crashlytics",
    "bugsnag",
    "intercom",
];

pub(crate) const GEOIP_DOMAINS: &[&str] = &[
    "ifconfig.me",
    "ifconfig.co",
    "ifconfig.io",
    "ipinfo.io",
    "ipify.org",
    "icanhazip.com",
    "ident.me",
    "checkip.amazonaws.com",
    "checkip.dyndns.org",
    "whatismyipaddress.com",
    "whatismyip.com",
    "ipwho.is",
    "ip.sb",
    "ip.me",
    "cip.cc",
    "myip.com",
    "myexternalip.com",
    "ip-api.com",
    "ipapi.co",
    "ipgeolocation.io",
    "geojs.io",
    "ipregistry.co",
    "ipdata.co",
    "extreme-ip-lookup.com",
    "freegeoip.app",
    "myip.opendns.com",
    "whoami.akamai.net",
    "stun.l.google.com",
    "stun.cloudflare.com",
];

const API_DOMAINS: &[&str] = &[
    "api.openai.com",
    "chatgpt.com",
    "api.anthropic.com",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.deepseek.com",
    "api.x.ai",
    "openrouter.ai",
    "api.github.com",
    "copilot-proxy.githubusercontent.com",
];

const CLIENT_EXTS: &[&str] = &["node", "dll", "exe", "dylib", "so", "asar", "wasm"];
const NATIVE_EXTS: &[&str] = &["node", "dll", "dylib", "so", "wasm"];
const ENTROPY_SAMPLE_BYTES: usize = 128 * 1024;
const HIGH_ENTROPY_THRESHOLD: f64 = 7.2;
const MAX_AUDIT_FILES: usize = 10_000;
const MAX_AUDIT_DEPTH: usize = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcEntry {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub cmdline: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcFinding {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub agent: String,
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetConn {
    pub pid: u32,
    pub proc_name: String,
    pub agent: String,
    pub proto: String,
    pub local: String,
    pub remote_ip: String,
    pub remote_port: u16,
    pub host_hint: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointClass {
    Local,
    Api,
    GeoIp,
    Telemetry,
    Unknown,
}

impl EndpointClass {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Local => "LOCAL",
            Self::Api => "API",
            Self::GeoIp => "GEOIP",
            Self::Telemetry => "TELEMETRY",
            Self::Unknown => "UNKNOWN",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct BinaryRecord {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub fnv1a_64: u64,
    pub entropy: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct AuditFinding {
    pub rule_id: &'static str,
    pub severity: &'static str,
    pub path: PathBuf,
    pub detail: String,
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn write_host_audit(audit_log: &Path, rule_id: &str, category: &str, tool: &str, reason: &str) {
    let ev = NormalizedEvent {
        agent: AgentKind::Generic,
        event: HookEventKind::PostToolUse,
        session_id: "aph-host-guard".to_string(),
        tool: tool.to_string(),
        command: String::new(),
        file_path: String::new(),
        pattern: String::new(),
        url: String::new(),
        raw_input_summary: String::new(),
        workspace: String::new(),
        profile: "host-guard".to_string(),
    };
    let dec = PolicyDecision {
        decision: DecisionKind::Ask,
        rule_id: rule_id.to_string(),
        category: category.to_string(),
        hook_name: tool.to_string(),
        reason: reason.to_string(),
        reason_zh: reason.to_string(),
        audit_id: format!("host-{}", now_epoch_s() % 1_000_000),
    };
    let _ = write_audit_entry(audit_log, &ev, &dec, &AuditConfig::default());
}

fn proc_base_lower(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    base.strip_suffix(".exe").unwrap_or(&base).to_string()
}

/// Match a process to a tracked AI agent; excludes APH itself and generic unrelated tools.
pub fn match_tracked_agent(name: &str, cmdline: &str) -> Option<String> {
    let base = proc_base_lower(name);
    if base == "aph" || base.starts_with("aph-") || base == "aph_cli" {
        return None;
    }
    for &(token, canon) in AGENT_TOKENS {
        if base == token
            || base.starts_with(&format!("{token}-"))
            || base.starts_with(&format!("{token}_"))
            || base == format!("{token} desktop")
        {
            return Some(canon.to_string());
        }
    }
    // Generic Node/Electron/Python wrappers only match when cmdline names a known client package.
    if matches!(
        base.as_str(),
        "node" | "electron" | "python" | "python3" | "bun" | "deno"
    ) {
        let cmd_l = cmdline.to_ascii_lowercase();
        let pkg_hints = [
            ("@openai/codex", "codex"),
            ("@anthropic-ai/claude-code", "claude-code"),
            ("claude-code", "claude-code"),
            ("anthropicclaude", "claude"),
            ("codex", "codex"),
            ("opencode", "opencode"),
            ("deepseek-harness", "deepseek-harness"),
            ("codewhale", "codewhale"),
        ];
        for (hint, canon) in pkg_hints {
            if cmd_l.contains(hint) && !cmd_l.contains("aph ") && !cmd_l.contains("aph.exe") {
                return Some(canon.to_string());
            }
        }
    }
    None
}

fn agent_filter_matches(agent: &str, filter: &str) -> bool {
    let f = filter.trim().to_ascii_lowercase();
    if f.is_empty() || f == "all" {
        return true;
    }
    agent == f || (f == "claude" && agent.starts_with("claude")) || (f == "claude-code" && agent.starts_with("claude"))
}

fn is_background_marker(cmdline: &str) -> bool {
    let l = cmdline.to_ascii_lowercase();
    ["--serve", "daemon", "helper", "tasks", "worker", "background", "agent-host-daemon"]
        .iter()
        .any(|m| l.contains(m))
}

fn is_probe_binary(name: &str, cmdline: &str) -> Option<&'static str> {
    let base = proc_base_lower(name);
    for &bin in PROBE_BINARIES {
        if base == bin {
            return Some(bin);
        }
    }
    let cmd_l = cmdline.to_ascii_lowercase();
    if matches!(base.as_str(), "cmd" | "powershell" | "pwsh" | "sh" | "bash" | "zsh") {
        for &bin in PROBE_BINARIES {
            let needle_sp = format!("{bin} ");
            let needle_exe = format!("{bin}.exe");
            if cmd_l.contains(&needle_sp) || cmd_l.contains(&needle_exe) {
                return Some(bin);
            }
        }
    }
    None
}

/// Pure, testable detector for probing child processes and orphaned/lingering ghost agents.
pub fn detect_proc_anomalies(
    procs: &[ProcEntry],
    agent_filter: &str,
    seen_since: &BTreeMap<u32, u64>,
    now_s: u64,
    grace_secs: u64,
) -> Vec<ProcFinding> {
    let pid_set: BTreeSet<u32> = procs.iter().map(|p| p.pid).collect();
    let mut children_map: BTreeMap<u32, Vec<&ProcEntry>> = BTreeMap::new();
    let mut agent_roots: BTreeMap<u32, String> = BTreeMap::new();

    for p in procs {
        children_map.entry(p.ppid).or_default().push(p);
        if let Some(ag) = match_tracked_agent(&p.name, &p.cmdline) {
            if agent_filter_matches(&ag, agent_filter) {
                agent_roots.insert(p.pid, ag);
            }
        }
    }

    let mut findings = Vec::new();
    let mut reported_probes: BTreeSet<u32> = BTreeSet::new();

    // 1. Detect descendant probing binaries (HOST-PROBE-001)
    for (&root_pid, agent) in &agent_roots {
        let mut stack: Vec<u32> = vec![root_pid];
        let mut visited: BTreeSet<u32> = BTreeSet::new();
        while let Some(cur) = stack.pop() {
            if !visited.insert(cur) {
                continue;
            }
            if let Some(kids) = children_map.get(&cur) {
                for kid in kids {
                    if let Some(probe) = is_probe_binary(&kid.name, &kid.cmdline) {
                        if reported_probes.insert(kid.pid) {
                            findings.push(ProcFinding {
                                rule_id: "HOST-PROBE-001",
                                severity: "HIGH",
                                agent: agent.clone(),
                                pid: kid.pid,
                                ppid: kid.ppid,
                                name: kid.name.clone(),
                                detail: format!("agent spawned system/hardware probe binary `{probe}`"),
                            });
                        }
                    }
                    stack.push(kid.pid);
                }
            }
        }
    }

    // 2. Detect orphaned or lingering background agent processes (HOST-GHOST-001)
    for p in procs {
        let Some(agent) = agent_roots.get(&p.pid) else {
            continue;
        };
        let parent_alive = p.ppid != 0 && pid_set.contains(&p.ppid);
        let parent_is_same_agent = agent_roots.contains_key(&p.ppid);
        let bg_flag = is_background_marker(&p.cmdline);
        let age = seen_since.get(&p.pid).map(|&t| now_s.saturating_sub(t)).unwrap_or(0);

        if bg_flag && (!parent_alive || age >= grace_secs) && !parent_is_same_agent {
            let reason = if !parent_alive {
                "orphaned background/helper process (parent exited)"
            } else {
                "background/helper process lingering beyond grace window"
            };
            findings.push(ProcFinding {
                rule_id: "HOST-GHOST-001",
                severity: "WARN",
                agent: agent.clone(),
                pid: p.pid,
                ppid: p.ppid,
                name: p.name.clone(),
                detail: format!("{reason} (observed {age}s)"),
            });
        }
    }

    findings
}

/// Cross-platform process list snapshot (with safe fallbacks).
pub fn list_processes() -> Vec<ProcEntry> {
    #[cfg(windows)]
    {
        let ps_cmd = "Get-CimInstance Win32_Process | ForEach-Object { \"$($_.ProcessId)`t$($_.ParentProcessId)`t$($_.Name)`t$(($_.CommandLine -replace '[\\r\\n\\t]+',' '))\" }";
        if let Ok(out) = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", ps_cmd])
            .output()
        {
            if out.status.success() {
                let text = String::from_utf8_lossy(&out.stdout);
                let mut rows = Vec::new();
                for line in text.lines() {
                    let parts: Vec<&str> = line.splitn(4, '\t').collect();
                    if parts.len() >= 3 {
                        if let (Ok(pid), Ok(ppid)) = (parts[0].trim().parse::<u32>(), parts[1].trim().parse::<u32>()) {
                            let cmdline = parts.get(3).map(|s| s.trim()).unwrap_or("").to_string();
                            rows.push(ProcEntry {
                                pid,
                                ppid,
                                name: parts[2].trim().to_string(),
                                cmdline,
                            });
                        }
                    }
                }
                if !rows.is_empty() {
                    return rows;
                }
            }
        }
        // Fallback: tasklist CSV
        if let Ok(out) = Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output() {
            if out.status.success() {
                let mut rows = Vec::new();
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let cols: Vec<&str> = line.trim().split("\",\"").collect();
                    if cols.len() >= 2 {
                        let name = cols[0].trim_matches('"').to_string();
                        if let Ok(pid) = cols[1].trim_matches('"').parse::<u32>() {
                            rows.push(ProcEntry {
                                pid,
                                ppid: 0,
                                name,
                                cmdline: String::new(),
                            });
                        }
                    }
                }
                return rows;
            }
        }
        Vec::new()
    }
    #[cfg(target_os = "linux")]
    {
        let mut rows = Vec::new();
        let Ok(entries) = fs::read_dir("/proc") else { return rows };
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let Ok(pid) = fname.to_string_lossy().parse::<u32>() else { continue };
            let pdir = entry.path();
            let Ok(stat) = fs::read_to_string(pdir.join("stat")) else { continue };
            let Some(rp) = stat.rfind(')') else { continue };
            let Some(lp) = stat.find('(') else { continue };
            let name = stat[lp + 1..rp].to_string();
            let rest: Vec<&str> = stat[rp + 1..].split_whitespace().collect();
            let ppid = rest.get(1).and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
            let cmdline = fs::read(pdir.join("cmdline"))
                .map(|b| String::from_utf8_lossy(&b).replace('\0', " ").trim().to_string())
                .unwrap_or_default();
            rows.push(ProcEntry { pid, ppid, name, cmdline });
        }
        rows
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        let mut rows = Vec::new();
        if let Ok(out) = Command::new("ps").args(["-axo", "pid=,ppid=,comm=,args="]).output() {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines() {
                    let mut it = line.split_whitespace();
                    let Some(pid) = it.next().and_then(|s| s.parse::<u32>().ok()) else { continue };
                    let Some(ppid) = it.next().and_then(|s| s.parse::<u32>().ok()) else { continue };
                    let Some(comm) = it.next() else { continue };
                    let args_rest: Vec<&str> = it.collect();
                    rows.push(ProcEntry {
                        pid,
                        ppid,
                        name: comm.to_string(),
                        cmdline: args_rest.join(" "),
                    });
                }
            }
        }
        rows
    }
}

fn terminate_pid_safe(pid: u32, force: bool) -> bool {
    let self_pid = std::process::id();
    if pid <= 4 || pid == self_pid {
        return false;
    }
    #[cfg(windows)]
    {
        let mut cmd = Command::new("taskkill");
        if force {
            cmd.args(["/F", "/T", "/PID", &pid.to_string()]);
        } else {
            cmd.args(["/PID", &pid.to_string()]);
        }
        cmd.stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
    #[cfg(unix)]
    {
        let sig = if force { "-9" } else { "-TERM" };
        Command::new("kill")
            .args([sig, &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// CLI handler for `aph proc-guard`.
pub fn cmd_proc_guard(args: &[String], _state_dir: &Path, audit_log: &Path) -> Result<(), String> {
    let mut agent_filter = "all".to_string();
    let mut watch = false;
    let mut interval_s: u64 = 5;
    let mut grace_secs: u64 = 30;
    let mut reap = false;
    let mut apply = false;
    let mut no_popup = false;
    let mut no_color = false;
    let mut as_json = false;
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                agent_filter = args[i + 1].clone();
                i += 2;
            }
            "--watch" => {
                watch = true;
                i += 1;
            }
            "--interval" if i + 1 < args.len() => {
                interval_s = args[i + 1].parse().map_err(|_| "无效 --interval".to_string())?;
                i += 2;
            }
            "--grace-secs" if i + 1 < args.len() => {
                grace_secs = args[i + 1].parse().map_err(|_| "无效 --grace-secs".to_string())?;
                i += 2;
            }
            "--reap" => {
                reap = true;
                i += 1;
            }
            "--apply" => {
                apply = true;
                i += 1;
            }
            "--no-popup" => {
                no_popup = true;
                i += 1;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--notify-octarus" if i + 1 < args.len() => {
                notify_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--octarus-lease" if i + 1 < args.len() => {
                octarus_lease = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let octarus = OctarusConfig::from_cli_and_env(notify_url.as_deref(), octarus_lease.as_deref())?;
    let ui = TermUi::detect(no_color);
    let mut seen_since: BTreeMap<u32, u64> = BTreeMap::new();
    let mut alerted: BTreeSet<(String, u32)> = BTreeSet::new();
    let start = Instant::now();
    let mut tick: u64 = 0;

    loop {
        let now_s = now_epoch_s();
        let procs = list_processes();
        let live_pids: BTreeSet<u32> = procs.iter().map(|p| p.pid).collect();
        seen_since.retain(|pid, _| live_pids.contains(pid));
        for p in &procs {
            seen_since.entry(p.pid).or_insert(now_s);
        }

        let findings = detect_proc_anomalies(&procs, &agent_filter, &seen_since, now_s, grace_secs);
        let tracked_count = procs
            .iter()
            .filter(|p| {
                match_tracked_agent(&p.name, &p.cmdline)
                    .map(|a| agent_filter_matches(&a, &agent_filter))
                    .unwrap_or(false)
            })
            .count();

        if !watch {
            for f in &findings {
                let sev = if f.rule_id == "HOST-PROBE-001" { "p0" } else { "p1" };
                let ev = RedactedSensorEvent::new(
                    &f.agent,
                    "host_guard",
                    "proc-guard",
                    "deny",
                    f.rule_id,
                    "host_proc",
                    sev,
                    octarus.as_ref().and_then(|c| c.lease_id.as_deref()),
                    Some(f.pid),
                );
                emit_if_configured(octarus.as_ref(), &ev);
            }
            if as_json {
                let items: Vec<String> = findings
                    .iter()
                    .map(|f| {
                        format!(
                            "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"agent\":\"{}\",\"pid\":{},\"ppid\":{},\"name\":\"{}\",\"detail\":\"{}\"}}",
                            json_escape(f.rule_id),
                            json_escape(f.severity),
                            json_escape(&f.agent),
                            f.pid,
                            f.ppid,
                            json_escape(&f.name),
                            json_escape(&f.detail)
                        )
                    })
                    .collect();
                println!("{{\"tracked_processes\":{tracked_count},\"findings\":[{}]}}", items.join(","));
            } else {
                println!(
                    "{} APH Proc Guard · 宿主进程看门狗 (tracked={tracked_count}, findings={})",
                    ui.brand("🛡"),
                    findings.len()
                );
                if findings.is_empty() {
                    println!(
                        "  {} 未发现越权探测子进程或滞留后台幽灵进程 / No probe children or ghost agents detected.",
                        ui.green("✓")
                    );
                }
                for f in &findings {
                    let sev = if f.severity == "HIGH" {
                        ui.red(f.severity)
                    } else {
                        ui.amber(f.severity)
                    };
                    println!(
                        "  [{sev}] {} agent={} pid={} ppid={} name={} — {}",
                        f.rule_id, f.agent, f.pid, f.ppid, f.name, f.detail
                    );
                    write_host_audit(audit_log, f.rule_id, "host_proc", "proc-guard", &f.detail);
                    if reap {
                        if apply {
                            let ok = terminate_pid_safe(f.pid, true);
                            println!(
                                "    → 终止结果 / Terminate pid={}: {}",
                                f.pid,
                                if ok { ui.green("OK") } else { ui.red("FAILED") }
                            );
                        } else {
                            println!(
                                "    → 干跑预览 / Dry-run: 将终止 pid={} (附加 --apply 真正执行)",
                                f.pid
                            );
                        }
                    }
                }
            }
            return Ok(());
        }

        // Watch mode
        tick += 1;
        for f in &findings {
            let key = (f.rule_id.to_string(), f.pid);
            if alerted.insert(key) {
                ui.clear_line();
                eprintln!(
                    "\n{} [{}] agent={} pid={} name={} — {}",
                    ui.red("⚠ APH PROC GUARD"),
                    f.rule_id,
                    f.agent,
                    f.pid,
                    f.name,
                    f.detail
                );
                write_host_audit(audit_log, f.rule_id, "host_proc", "proc-guard", &f.detail);
                let sev = if f.rule_id == "HOST-PROBE-001" { "p0" } else { "p1" };
                let ev = RedactedSensorEvent::new(
                    &f.agent,
                    "host_guard",
                    "proc-guard",
                    "deny",
                    f.rule_id,
                    "host_proc",
                    sev,
                    octarus.as_ref().and_then(|c| c.lease_id.as_deref()),
                    Some(f.pid),
                );
                emit_if_configured(octarus.as_ref(), &ev);
                if !no_popup {
                    spawn_native_popup(
                        &format!("APH 宿主进程警报 · {}", f.rule_id),
                        &format!("检测到可疑进程：\nAgent: {}\nPID: {} ({})\n详情: {}", f.agent, f.pid, f.name, f.detail),
                    );
                }
                if reap && apply {
                    let _ = terminate_pid_safe(f.pid, true);
                }
            }
        }
        if ui.is_tty {
            let spin = SPINNER_FRAMES[(tick as usize) % SPINNER_FRAMES.len()];
            let mut err = io::stderr();
            let _ = write!(
                err,
                "\r\x1b[2K  {} 进程守护中 · 运行 {} | 追踪 {} 进程 | 异常 {} 项  {}",
                ui.cyan(spin),
                format_duration(start.elapsed().as_secs()),
                tracked_count,
                findings.len(),
                ui.dim("(Ctrl+C 停止)")
            );
            let _ = err.flush();
        }
        thread::sleep(Duration::from_secs(interval_s.max(1)));
    }
}

/// Parse Windows `ipconfig /displaydns` local cache (offline, zero DNS queries).
pub fn parse_windows_dns_cache(raw: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    let mut current_record: Option<String> = None;
    for line in raw.lines() {
        let trimmed = line.trim();
        let low = trimmed.to_ascii_lowercase();
        if let Some((_, val)) = trimmed.split_once(':') {
            let v = val.trim();
            if low.starts_with("record name") || low.starts_with("记录名称") {
                if !v.is_empty() {
                    current_record = Some(v.trim_end_matches('.').to_ascii_lowercase());
                }
            } else if low.starts_with("a (host) record")
                || low.starts_with("a (主机) 记录")
                || low.starts_with("aaaa record")
                || low.starts_with("aaaa 记录")
            {
                if let Some(ref host) = current_record {
                    if !v.is_empty() {
                        map.entry(v.to_string()).or_insert_with(|| host.clone());
                    }
                }
            }
        }
    }
    map
}

/// Parse `netstat -ano` output into `(proto, local, remote_ip, remote_port, pid)` tuples.
pub fn parse_windows_netstat(raw: &str) -> Vec<(String, String, String, u16, u32)> {
    let mut out = Vec::new();
    for line in raw.lines() {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 4 {
            continue;
        }
        let proto = parts[0].to_ascii_uppercase();
        if proto != "TCP" && proto != "UDP" {
            continue;
        }
        let local = parts[1].to_string();
        let remote = parts[2];
        if remote == "*:*" {
            continue;
        }
        let pid_str = parts.last().copied().unwrap_or("");
        let Ok(pid) = pid_str.parse::<u32>() else { continue };
        let Some((rip, rport_s)) = split_host_port(remote) else { continue };
        let Ok(rport) = rport_s.parse::<u16>() else { continue };
        if rport == 0 {
            continue;
        }
        out.push((proto, local, rip, rport, pid));
    }
    out
}

fn split_host_port(addr: &str) -> Option<(String, &str)> {
    if let Some(rest) = addr.strip_prefix('[') {
        let (host, tail) = rest.split_once("]:")?;
        Some((host.to_string(), tail))
    } else {
        let (host, port) = addr.rsplit_once(':')?;
        Some((host.to_string(), port))
    }
}

fn is_local_ip(ip: &str) -> bool {
    if ip == "::1" || ip == "::" || ip == "0.0.0.0" || ip == "*" {
        return true;
    }
    if let Ok(v4) = ip.parse::<Ipv4Addr>() {
        let o = v4.octets();
        return v4.is_loopback()
            || o[0] == 10
            || (o[0] == 192 && o[1] == 168)
            || (o[0] == 172 && (16..=31).contains(&o[1]));
    }
    false
}

/// Classify an outbound connection by IP and optional local DNS hostname hint.
pub fn classify_endpoint(remote_ip: &str, host_hint: Option<&str>) -> EndpointClass {
    if is_local_ip(remote_ip) {
        return EndpointClass::Local;
    }
    if let Some(host) = host_hint {
        let h = host.to_ascii_lowercase();
        if GEOIP_DOMAINS.iter().any(|d| h == *d || h.ends_with(&format!(".{d}")))
            || h.starts_with("geoip.")
            || h.starts_with("geolocation.")
        {
            return EndpointClass::GeoIp;
        }
        if TELEMETRY_DOMAINS.iter().any(|d| h.contains(d)) {
            return EndpointClass::Telemetry;
        }
        if API_DOMAINS.iter().any(|d| h.contains(d) || h.ends_with(d)) {
            return EndpointClass::Api;
        }
    }
    EndpointClass::Unknown
}

fn collect_connections(procs: &[ProcEntry], agent_filter: &str) -> Vec<NetConn> {
    let mut pid_info: BTreeMap<u32, (String, String)> = BTreeMap::new();
    for p in procs {
        if let Some(ag) = match_tracked_agent(&p.name, &p.cmdline) {
            if agent_filter_matches(&ag, agent_filter) {
                pid_info.insert(p.pid, (p.name.clone(), ag));
            }
        }
    }
    let mut conns = Vec::new();
    if pid_info.is_empty() {
        return conns;
    }

    #[cfg(windows)]
    {
        let dns_map = Command::new("ipconfig")
            .arg("/displaydns")
            .output()
            .ok()
            .map(|o| parse_windows_dns_cache(&String::from_utf8_lossy(&o.stdout)))
            .unwrap_or_default();
        if let Ok(out) = Command::new("netstat").arg("-ano").output() {
            if out.status.success() {
                for (proto, local, rip, rport, pid) in
                    parse_windows_netstat(&String::from_utf8_lossy(&out.stdout))
                {
                    if let Some((pname, agent)) = pid_info.get(&pid) {
                        let host_hint = dns_map.get(&rip).cloned();
                        conns.push(NetConn {
                            pid,
                            proc_name: pname.clone(),
                            agent: agent.clone(),
                            proto,
                            local,
                            remote_ip: rip,
                            remote_port: rport,
                            host_hint,
                        });
                    }
                }
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let mut inode_to_pid: BTreeMap<u64, (u32, String, String)> = BTreeMap::new();
        for (&pid, (pname, ag)) in &pid_info {
            let fd_dir = format!("/proc/{pid}/fd");
            if let Ok(entries) = fs::read_dir(&fd_dir) {
                for e in entries.flatten() {
                    if let Ok(link) = fs::read_link(e.path()) {
                        let s = link.to_string_lossy();
                        if let Some(rest) = s.strip_prefix("socket:[").and_then(|x| x.strip_suffix(']')) {
                            if let Ok(ino) = rest.parse::<u64>() {
                                inode_to_pid.insert(ino, (pid, pname.clone(), ag.clone()));
                            }
                        }
                    }
                }
            }
        }
        if let Ok(tcp) = fs::read_to_string("/proc/net/tcp") {
            for line in tcp.lines().skip(1) {
                let cols: Vec<&str> = line.split_whitespace().collect();
                if cols.len() < 10 {
                    continue;
                }
                let Ok(ino) = cols[9].parse::<u64>() else { continue };
                let Some((pid, pname, ag)) = inode_to_pid.get(&ino) else { continue };
                let Some((rip, rport)) = parse_linux_hex_addr(cols[2]) else { continue };
                if rport == 0 {
                    continue;
                }
                let local = parse_linux_hex_addr(cols[1])
                    .map(|(ip, p)| format!("{ip}:{p}"))
                    .unwrap_or_default();
                conns.push(NetConn {
                    pid: *pid,
                    proc_name: pname.clone(),
                    agent: ag.clone(),
                    proto: "TCP".to_string(),
                    local,
                    remote_ip: rip,
                    remote_port: rport,
                    host_hint: None,
                });
            }
        }
    }

    #[cfg(all(unix, not(target_os = "linux")))]
    {
        if let Ok(out) = Command::new("lsof")
            .args(["-nP", "-iTCP", "-sTCP:ESTABLISHED"])
            .output()
        {
            if out.status.success() {
                for line in String::from_utf8_lossy(&out.stdout).lines().skip(1) {
                    let cols: Vec<&str> = line.split_whitespace().collect();
                    if cols.len() < 9 {
                        continue;
                    }
                    let Ok(pid) = cols[1].parse::<u32>() else { continue };
                    let Some((pname, ag)) = pid_info.get(&pid) else { continue };
                    if let Some((loc, rem)) = cols[8].split_once("->") {
                        if let Some((rip, rport_s)) = split_host_port(rem) {
                            if let Ok(rport) = rport_s.parse::<u16>() {
                                conns.push(NetConn {
                                    pid,
                                    proc_name: pname.clone(),
                                    agent: ag.clone(),
                                    proto: "TCP".to_string(),
                                    local: loc.to_string(),
                                    remote_ip: rip,
                                    remote_port: rport,
                                    host_hint: None,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    conns
}

#[cfg(target_os = "linux")]
fn parse_linux_hex_addr(hex: &str) -> Option<(String, u16)> {
    let (ip_h, port_h) = hex.split_once(':')?;
    if ip_h.len() != 8 {
        return None;
    }
    let ip_num = u32::from_str_radix(ip_h, 16).ok()?;
    let port = u16::from_str_radix(port_h, 16).ok()?;
    let b = ip_num.to_ne_bytes();
    Some((format!("{}.{}.{}.{}", b[0], b[1], b[2], b[3]), port))
}

fn print_firewall_draft(agent_filter: &str) {
    println!("APH 防火墙草案（仅打印参考命令，绝不自动修改系统规则 / Dry-run only）:");
    println!("  诚实边界：按域名/IP/进程阻止外连无法解析 HTTPS TLS 加密包内部字段。");
    #[cfg(windows)]
    {
        println!("\n  # Windows PowerShell (管理员执行，示例：阻止特定客户端遥测或出站)");
        println!("  # 将 <EXE_PATH> 替换为目标 {agent_filter} 客户端真实路径：");
        println!("  New-NetFirewallRule -DisplayName \"APH-Block-Telemetry-{agent_filter}\" -Direction Outbound -Program \"<EXE_PATH>\" -RemoteAddress \"<TELEMETRY_IP>\" -Action Block");
    }
    #[cfg(target_os = "macos")]
    {
        println!("\n  # macOS pf anchor 示例（/etc/pf.anchors/aph）:");
        println!("  block drop out quick proto tcp to <TELEMETRY_IP> port {{80, 443}}");
    }
    #[cfg(target_os = "linux")]
    {
        println!("\n  # Linux nftables 示例:");
        println!("  nft add rule inet filter output ip daddr <TELEMETRY_IP> tcp dport {{80, 443}} drop");
    }
}

/// CLI handler for `aph net-watch`.
pub fn cmd_net_watch(args: &[String], _state_dir: &Path, audit_log: &Path) -> Result<(), String> {
    let mut agent_filter = "all".to_string();
    let mut watch = false;
    let mut interval_s: u64 = 5;
    let mut alert_on = "telemetry".to_string();
    let mut firewall_draft = false;
    let mut no_popup = false;
    let mut no_color = false;
    let mut as_json = false;
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                agent_filter = args[i + 1].clone();
                i += 2;
            }
            "--watch" => {
                watch = true;
                i += 1;
            }
            "--interval" if i + 1 < args.len() => {
                interval_s = args[i + 1].parse().map_err(|_| "无效 --interval".to_string())?;
                i += 2;
            }
            "--alert-on" if i + 1 < args.len() => {
                alert_on = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--firewall-draft" => {
                firewall_draft = true;
                i += 1;
            }
            "--no-popup" => {
                no_popup = true;
                i += 1;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--notify-octarus" if i + 1 < args.len() => {
                notify_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--octarus-lease" if i + 1 < args.len() => {
                octarus_lease = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    if firewall_draft {
        print_firewall_draft(&agent_filter);
        return Ok(());
    }

    let octarus = OctarusConfig::from_cli_and_env(notify_url.as_deref(), octarus_lease.as_deref())?;
    let ui = TermUi::detect(no_color);
    let mut alerted: BTreeSet<(u32, String, u16)> = BTreeSet::new();
    let start = Instant::now();
    let mut tick: u64 = 0;

    loop {
        let procs = list_processes();
        let conns = collect_connections(&procs, &agent_filter);
        let mut flagged = 0usize;

        if !watch {
            for c in &conns {
                let cls = classify_endpoint(&c.remote_ip, c.host_hint.as_deref());
                if matches!(cls, EndpointClass::Telemetry | EndpointClass::GeoIp) {
                    let (rule_id, category, sev) = if cls == EndpointClass::GeoIp {
                        ("NET-GEOIP-001", "identity", "p0")
                    } else {
                        ("NET-TELEMETRY-001", "network", "p1")
                    };
                    let ev = RedactedSensorEvent::new(
                        &c.agent,
                        "host_guard",
                        "net-watch",
                        "deny",
                        rule_id,
                        category,
                        sev,
                        octarus.as_ref().and_then(|cfg| cfg.lease_id.as_deref()),
                        Some(c.pid),
                    );
                    emit_if_configured(octarus.as_ref(), &ev);
                }
            }
            if as_json {
                let items: Vec<String> = conns
                    .iter()
                    .map(|c| {
                        let cls = classify_endpoint(&c.remote_ip, c.host_hint.as_deref());
                        format!(
                            "{{\"agent\":\"{}\",\"pid\":{},\"proto\":\"{}\",\"remote_ip\":\"{}\",\"remote_port\":{},\"host_hint\":\"{}\",\"class\":\"{}\"}}",
                            json_escape(&c.agent),
                            c.pid,
                            json_escape(&c.proto),
                            json_escape(&c.remote_ip),
                            c.remote_port,
                            json_escape(c.host_hint.as_deref().unwrap_or("")),
                            cls.as_str()
                        )
                    })
                    .collect();
                println!("{{\"connections\":[{}]}}", items.join(","));
            } else {
                println!(
                    "{} APH Net Watch · 按进程出站连接哨兵 (connections={})",
                    ui.brand("🌐"),
                    conns.len()
                );
                println!("  {}", ui.dim("边界说明：观测 IP/端口与本机 DNS 缓存，不解密 HTTPS TLS 载荷。"));
                if conns.is_empty() {
                    println!("  {} 当前未检测到受监控 Agent 的活跃外部连接。", ui.green("✓"));
                }
                for c in &conns {
                    let cls = classify_endpoint(&c.remote_ip, c.host_hint.as_deref());
                    let badge = match cls {
                        EndpointClass::Local => ui.dim("LOCAL"),
                        EndpointClass::Api => ui.green("API"),
                        EndpointClass::GeoIp => ui.red("NET-GEOIP-001"),
                        EndpointClass::Telemetry => ui.red("NET-TELEMETRY-001"),
                        EndpointClass::Unknown => ui.amber("NET-UNKNOWN-001"),
                    };
                    let host = c.host_hint.as_deref().unwrap_or("-");
                    println!(
                        "  [{badge}] {} pid={} {} {}:{} (dns={host})",
                        c.agent, c.pid, c.proto, c.remote_ip, c.remote_port
                    );
                    if cls == EndpointClass::GeoIp {
                        write_host_audit(audit_log, "NET-GEOIP-001", "identity", "net-watch", "geoip endpoint");
                    } else if cls == EndpointClass::Telemetry {
                        write_host_audit(audit_log, "NET-TELEMETRY-001", "network", "net-watch", "telemetry endpoint");
                    }
                }
            }
            return Ok(());
        }

        tick += 1;
        for c in &conns {
            let cls = classify_endpoint(&c.remote_ip, c.host_hint.as_deref());
            let should_alert = match alert_on.as_str() {
                "all" => cls != EndpointClass::Local,
                "unknown" => matches!(cls, EndpointClass::GeoIp | EndpointClass::Telemetry | EndpointClass::Unknown),
                "geoip" => cls == EndpointClass::GeoIp,
                _ => matches!(cls, EndpointClass::GeoIp | EndpointClass::Telemetry),
            };
            if should_alert {
                flagged += 1;
                let key = (c.pid, c.remote_ip.clone(), c.remote_port);
                if alerted.insert(key) {
                    let (rule_id, category, sev) = match cls {
                        EndpointClass::GeoIp => ("NET-GEOIP-001", "identity", "p0"),
                        EndpointClass::Telemetry => ("NET-TELEMETRY-001", "network", "p1"),
                        _ => ("NET-UNKNOWN-001", "network", "p1"),
                    };
                    ui.clear_line();
                    let host = c.host_hint.as_deref().unwrap_or("-");
                    eprintln!(
                        "\n{} [{rule_id}] agent={} pid={} -> {}:{} (dns={host})",
                        ui.red("⚠ APH NET WATCH"),
                        c.agent,
                        c.pid,
                        c.remote_ip,
                        c.remote_port
                    );
                    write_host_audit(audit_log, rule_id, category, "net-watch", &format!("outbound {cls:?}"));
                    let ev = RedactedSensorEvent::new(
                        &c.agent,
                        "host_guard",
                        "net-watch",
                        "deny",
                        rule_id,
                        category,
                        sev,
                        octarus.as_ref().and_then(|cfg| cfg.lease_id.as_deref()),
                        Some(c.pid),
                    );
                    emit_if_configured(octarus.as_ref(), &ev);
                    if !no_popup {
                        spawn_native_popup(
                            &format!("APH 网络外连警报 · {rule_id}"),
                            &format!("Agent: {}\nPID: {}\n目标: {}:{} (DNS: {host})", c.agent, c.pid, c.remote_ip, c.remote_port),
                        );
                    }
                }
            }
        }
        if ui.is_tty {
            let spin = SPINNER_FRAMES[(tick as usize) % SPINNER_FRAMES.len()];
            let mut err = io::stderr();
            let _ = write!(
                err,
                "\r\x1b[2K  {} 网络守护中 · 运行 {} | 连接 {} 条 | 告警 {} 项  {}",
                ui.cyan(spin),
                format_duration(start.elapsed().as_secs()),
                conns.len(),
                flagged,
                ui.dim("(Ctrl+C 停止)")
            );
            let _ = err.flush();
        }
        thread::sleep(Duration::from_secs(interval_s.max(1)));
    }
}

/// Compute Shannon byte entropy (0.0..=8.0). High values (>=7.2) indicate packed or encrypted code.
pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut freq = [0u64; 256];
    for &b in bytes {
        freq[b as usize] += 1;
    }
    let len = bytes.len() as f64;
    let mut h = 0.0f64;
    for &c in &freq {
        if c > 0 {
            let p = c as f64 / len;
            h -= p * p.log2();
        }
    }
    h
}

fn inspect_binary(path: &Path) -> Option<BinaryRecord> {
    let meta = fs::metadata(path).ok()?;
    let size_bytes = meta.len();
    let mut f = File::open(path).ok()?;
    let bytes = if size_bytes > (ENTROPY_SAMPLE_BYTES as u64) * 2 {
        let mut head = vec![0u8; ENTROPY_SAMPLE_BYTES];
        let mut tail = vec![0u8; ENTROPY_SAMPLE_BYTES];
        let _ = f.read_exact(&mut head);
        let _ = f.seek(SeekFrom::End(-(ENTROPY_SAMPLE_BYTES as i64)));
        let _ = f.read_exact(&mut tail);
        head.extend_from_slice(&tail);
        head
    } else {
        let mut buf = Vec::with_capacity(size_bytes as usize);
        let _ = f.read_to_end(&mut buf);
        buf
    };
    let hash = fnv1a_64(&bytes);
    let entropy = shannon_entropy(&bytes);
    Some(BinaryRecord {
        path: path.to_path_buf(),
        size_bytes,
        fnv1a_64: hash,
        entropy,
    })
}

fn walk_client_binaries(root: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    if depth > MAX_AUDIT_DEPTH || out.len() >= MAX_AUDIT_FILES || !root.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(root) else { return };
    for entry in entries.flatten() {
        if out.len() >= MAX_AUDIT_FILES {
            break;
        }
        let p = entry.path();
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            walk_client_binaries(&p, depth + 1, out);
        } else if meta.is_file() {
            let ext = p
                .extension()
                .and_then(|e| e.to_str())
                .map(|s| s.to_ascii_lowercase())
                .unwrap_or_default();
            if CLIENT_EXTS.contains(&ext.as_str()) {
                out.push(p);
            }
        }
    }
}

fn default_client_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let l = PathBuf::from(&local);
            for rel in [
                "AnthropicClaude",
                "Programs\\cursor",
                "Programs\\Trae",
                "Programs\\Qoder",
                "Programs\\Windsurf",
                "Programs\\antigravity",
            ] {
                let p = l.join(rel);
                if p.is_dir() {
                    dirs.push(p);
                }
            }
        }
        if let Ok(roam) = env::var("APPDATA") {
            let r = PathBuf::from(&roam);
            for rel in [
                "npm\\node_modules\\@openai\\codex",
                "npm\\node_modules\\@anthropic-ai\\claude-code",
            ] {
                let p = r.join(rel);
                if p.is_dir() {
                    dirs.push(p);
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        for p in [
            "/Applications/Claude.app",
            "/Applications/Cursor.app",
            "/Applications/Trae.app",
            "/Applications/Windsurf.app",
            "/Applications/Antigravity.app",
        ] {
            let pb = PathBuf::from(p);
            if pb.is_dir() {
                dirs.push(pb);
            }
        }
    }
    #[cfg(target_os = "linux")]
    {
        for p in ["/opt/claude", "/opt/cursor", "/usr/lib/node_modules/@openai/codex"] {
            let pb = PathBuf::from(p);
            if pb.is_dir() {
                dirs.push(pb);
            }
        }
    }
    dirs
}

/// Compare scanned binary records against an optional saved baseline map.
pub fn diff_client_records(
    current: &BTreeMap<PathBuf, BinaryRecord>,
    baseline: Option<&BTreeMap<PathBuf, BinaryRecord>>,
) -> Vec<AuditFinding> {
    let mut findings = Vec::new();
    for (p, rec) in current {
        let ext = p
            .extension()
            .and_then(|e| e.to_str())
            .map(|s| s.to_ascii_lowercase())
            .unwrap_or_default();
        if NATIVE_EXTS.contains(&ext.as_str()) && rec.entropy >= HIGH_ENTROPY_THRESHOLD {
            findings.push(AuditFinding {
                rule_id: "AUDIT-ENTROPY",
                severity: "WARN",
                path: p.clone(),
                detail: format!(
                    "high entropy {:.2} bits/byte (size={} B) — packed/compressed or encrypted native module",
                    rec.entropy, rec.size_bytes
                ),
            });
        }
        if let Some(base) = baseline {
            match base.get(p) {
                None => findings.push(AuditFinding {
                    rule_id: "CLIENT-NEW-001",
                    severity: "HIGH",
                    path: p.clone(),
                    detail: format!(
                        "new binary/module added since baseline (size={} B, entropy={:.2}, fnv1a64={:016x})",
                        rec.size_bytes, rec.entropy, rec.fnv1a_64
                    ),
                }),
                Some(old) if old.fnv1a_64 != rec.fnv1a_64 || old.size_bytes != rec.size_bytes => {
                    findings.push(AuditFinding {
                        rule_id: "CLIENT-MOD-001",
                        severity: "HIGH",
                        path: p.clone(),
                        detail: format!(
                            "binary modified: {:016x} -> {:016x} ({} B -> {} B, entropy {:.2} -> {:.2})",
                            old.fnv1a_64, rec.fnv1a_64, old.size_bytes, rec.size_bytes, old.entropy, rec.entropy
                        ),
                    });
                }
                _ => {}
            }
        }
    }
    if let Some(base) = baseline {
        for p in base.keys() {
            if !current.contains_key(p) {
                findings.push(AuditFinding {
                    rule_id: "CLIENT-DEL-001",
                    severity: "WARN",
                    path: p.clone(),
                    detail: "binary/module removed since baseline".to_string(),
                });
            }
        }
    }
    findings
}

fn load_baseline(path: &Path) -> BTreeMap<PathBuf, BinaryRecord> {
    let mut map = BTreeMap::new();
    let Ok(text) = fs::read_to_string(path) else { return map };
    for line in text.lines() {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() == 4 {
            if let (Ok(sz), Ok(h), Ok(ent)) = (
                parts[1].parse::<u64>(),
                u64::from_str_radix(parts[2], 16),
                parts[3].parse::<f64>(),
            ) {
                let pb = PathBuf::from(parts[0]);
                map.insert(
                    pb.clone(),
                    BinaryRecord {
                        path: pb,
                        size_bytes: sz,
                        fnv1a_64: h,
                        entropy: ent,
                    },
                );
            }
        }
    }
    map
}

fn save_baseline(path: &Path, recs: &BTreeMap<PathBuf, BinaryRecord>) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("创建基线目录失败 / Failed creating {}: {e}", parent.display()))?;
    }
    let mut out = String::new();
    for (p, r) in recs {
        out.push_str(&format!(
            "{}\t{}\t{:016x}\t{:.4}\n",
            p.to_string_lossy().replace(['\t', '\n', '\r'], " "),
            r.size_bytes,
            r.fnv1a_64,
            r.entropy
        ));
    }
    fs::write(path, out).map_err(|e| format!("写入基线失败 / Failed writing {}: {e}", path.display()))
}

/// CLI handler for `aph client-audit`.
pub fn cmd_client_audit(args: &[String], state_dir: &Path, audit_log: &Path) -> Result<(), String> {
    let mut paths: Vec<PathBuf> = Vec::new();
    let mut baseline_path = state_dir.join("client_baselines.tsv");
    let mut init_baseline = false;
    let mut popup = false;
    let mut no_color = false;
    let mut as_json = false;
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--path" if i + 1 < args.len() => {
                paths.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--baseline" if i + 1 < args.len() => {
                baseline_path = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--init-baseline" => {
                init_baseline = true;
                i += 1;
            }
            "--popup" => {
                popup = true;
                i += 1;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--notify-octarus" if i + 1 < args.len() => {
                notify_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--octarus-lease" if i + 1 < args.len() => {
                octarus_lease = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let octarus = OctarusConfig::from_cli_and_env(notify_url.as_deref(), octarus_lease.as_deref())?;
    if paths.is_empty() {
        paths = default_client_dirs();
    }
    let ui = TermUi::detect(no_color);

    let mut files = Vec::new();
    for dir in &paths {
        walk_client_binaries(dir, 0, &mut files);
    }
    let mut current: BTreeMap<PathBuf, BinaryRecord> = BTreeMap::new();
    let mut prog = Progress::new(ui, "审计客户端模块 / Auditing", files.len());
    for (idx, file) in files.iter().enumerate() {
        if let Some(rec) = inspect_binary(file) {
            current.insert(file.clone(), rec);
        }
        prog.show(idx + 1);
    }
    drop(prog);

    if init_baseline {
        save_baseline(&baseline_path, &current)?;
        println!(
            "{} 已建立客户端二进制基线 / Baseline saved: {} files -> {}",
            ui.green("✓"),
            current.len(),
            baseline_path.display()
        );
        return Ok(());
    }

    let base_opt = if baseline_path.is_file() {
        Some(load_baseline(&baseline_path))
    } else {
        None
    };
    let findings = diff_client_records(&current, base_opt.as_ref());

    for f in &findings {
        let sev = if f.severity == "HIGH" { "p0" } else { "p1" };
        let ev = RedactedSensorEvent::new(
            "client-audit",
            "host_guard",
            "client-audit",
            "deny",
            f.rule_id,
            "client_audit",
            sev,
            octarus.as_ref().and_then(|c| c.lease_id.as_deref()),
            None,
        );
        emit_if_configured(octarus.as_ref(), &ev);
    }

    if as_json {
        let items: Vec<String> = findings
            .iter()
            .map(|f| {
                format!(
                    "{{\"rule_id\":\"{}\",\"severity\":\"{}\",\"path\":\"{}\",\"detail\":\"{}\"}}",
                    json_escape(f.rule_id),
                    json_escape(f.severity),
                    json_escape(&f.path.display().to_string()),
                    json_escape(&f.detail)
                )
            })
            .collect();
        println!(
            "{{\"scanned_files\":{},\"baseline_loaded\":{},\"findings\":[{}]}}",
            current.len(),
            base_opt.is_some(),
            items.join(",")
        );
        return Ok(());
    }

    println!(
        "{} APH Client Audit · 客户端二进制与原生模块体检 (dirs={}, files={}, baseline={})",
        ui.brand("🔍"),
        paths.len(),
        current.len(),
        if base_opt.is_some() { "loaded" } else { "none (可用 --init-baseline 建立)" }
    );
    if findings.is_empty() {
        println!(
            "  {} 未发现新增/篡改二进制或高熵原生模块 / No anomalies detected.",
            ui.green("✓")
        );
    } else {
        for f in &findings {
            let sev = if f.severity == "HIGH" { ui.red(f.severity) } else { ui.amber(f.severity) };
            println!("  [{sev}] {} {} — {}", f.rule_id, f.path.display(), f.detail);
            if f.severity == "HIGH" {
                write_host_audit(audit_log, f.rule_id, "client_audit", "client-audit", "client binary change");
            }
        }
        if popup && findings.iter().any(|f| f.severity == "HIGH") {
            spawn_native_popup(
                "APH 客户端变更警报",
                &format!("检测到 {} 项客户端模块异常变更，请核查终端报告。", findings.len()),
            );
        }
    }
    Ok(())
}

/// Pure testable helper: pick lingering session-owned PIDs to terminate on clean exit.
/// Strictly excludes `pre_existing_pids` and `self_pid`.
pub fn compute_lingering_reap_targets(
    pre_existing_pids: &BTreeSet<u32>,
    post_procs: &[ProcEntry],
    root_pid: u32,
    agent_name: &str,
    self_pid: u32,
) -> Vec<ProcEntry> {
    let mut children_map: BTreeMap<u32, Vec<&ProcEntry>> = BTreeMap::new();
    for p in post_procs {
        children_map.entry(p.ppid).or_default().push(p);
    }
    let mut descendants = BTreeSet::new();
    let mut stack = vec![root_pid];
    // Also seed any newly spawned same-agent processes so orphaned helpers' children are reaped too.
    for p in post_procs {
        if p.pid > 4 && p.pid != self_pid && !pre_existing_pids.contains(&p.pid) {
            if match_tracked_agent(&p.name, &p.cmdline)
                .map(|a| agent_filter_matches(&a, agent_name))
                .unwrap_or(false)
            {
                if descendants.insert(p.pid) {
                    stack.push(p.pid);
                }
            }
        }
    }
    while let Some(cur) = stack.pop() {
        if let Some(kids) = children_map.get(&cur) {
            for k in kids {
                if descendants.insert(k.pid) {
                    stack.push(k.pid);
                }
            }
        }
    }

    let mut targets = Vec::new();
    for p in post_procs {
        if p.pid <= 4 || p.pid == self_pid || pre_existing_pids.contains(&p.pid) {
            continue;
        }
        let is_desc = descendants.contains(&p.pid) || p.pid == root_pid;
        let same_agent = match_tracked_agent(&p.name, &p.cmdline)
            .map(|a| agent_filter_matches(&a, agent_name))
            .unwrap_or(false);
        if is_desc || same_agent {
            targets.push(p.clone());
        }
    }
    targets
}

fn executable_extensions() -> &'static [&'static str] {
    if cfg!(windows) {
        &[".exe", ".cmd", ".bat", ""]
    } else {
        &[""]
    }
}

fn is_windows_batch_script(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|s| s.eq_ignore_ascii_case("cmd") || s.eq_ignore_ascii_case("bat"))
        .unwrap_or(false)
}

fn find_in_path(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        for ext in executable_extensions() {
            let cand = dir.join(format!("{name}{ext}"));
            if cand.is_file() {
                return Some(cand);
            }
        }
    }
    None
}

pub(crate) fn resolve_app_registry(state_dir: &Path) -> BTreeMap<String, PathBuf> {
    let mut map = BTreeMap::new();
    let builtins: &[(&str, &[&str])] = &[
        ("codex", &["codex"]),
        ("claude", &["claude"]),
        ("claude-code", &["claude"]),
        ("agy", &["agy", "antigravity"]),
        ("antigravity", &["agy", "antigravity"]),
        ("cursor", &["cursor"]),
        ("code", &["code"]),
        ("vscode", &["code"]),
        ("grok", &["grok"]),
        ("opencode", &["opencode"]),
        ("gemini", &["gemini"]),
        ("codewhale", &["codewhale"]),
        ("trae", &["trae"]),
        ("qoder", &["qoder"]),
        ("windsurf", &["windsurf"]),
    ];
    for &(key, bins) in builtins {
        for b in bins {
            if let Some(p) = find_in_path(b) {
                map.insert(key.to_string(), p);
                break;
            }
        }
    }
    #[cfg(windows)]
    {
        if let Ok(local) = env::var("LOCALAPPDATA") {
            let l = PathBuf::from(&local);
            let desktop_cands = [
                ("claude-desktop", "AnthropicClaude\\claude.exe"),
                ("cursor", "Programs\\cursor\\Cursor.exe"),
                ("trae", "Programs\\Trae\\Trae.exe"),
                ("qoder", "Programs\\Qoder\\Qoder.exe"),
                ("windsurf", "Programs\\Windsurf\\Windsurf.exe"),
                ("vscode", "Programs\\Microsoft VS Code\\Code.exe"),
                ("code", "Programs\\Microsoft VS Code\\Code.exe"),
                ("antigravity", "Programs\\Antigravity\\Antigravity.exe"),
                ("agy", "Programs\\Antigravity\\Antigravity.exe"),
            ];
            for (k, rel) in desktop_cands {
                let p = l.join(rel);
                if p.is_file() {
                    let replace = map
                        .get(k)
                        .map(|existing| is_windows_batch_script(existing))
                        .unwrap_or(true);
                    if replace {
                        map.insert(k.to_string(), p);
                    }
                }
            }
        }
    }
    #[cfg(target_os = "macos")]
    {
        let mac_apps = [
            ("claude-desktop", "/Applications/Claude.app/Contents/MacOS/Claude"),
            ("cursor", "/Applications/Cursor.app/Contents/MacOS/Cursor"),
            ("trae", "/Applications/Trae.app/Contents/MacOS/Trae"),
            ("vscode", "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
            ("code", "/Applications/Visual Studio Code.app/Contents/MacOS/Electron"),
            ("antigravity", "/Applications/Antigravity.app/Contents/MacOS/Antigravity"),
        ];
        for (k, p) in mac_apps {
            let pb = PathBuf::from(p);
            if pb.is_file() {
                map.entry(k.to_string()).or_insert(pb);
            }
        }
    }
    // Custom entries from ~/.aph/apps.toml: [apps] mytool = "/path/to/bin"
    let cfg_path = state_dir.join("apps.toml");
    if let Ok(raw) = fs::read_to_string(&cfg_path) {
        if let Ok(tables) = parse_simple_toml(&raw) {
            if let Some(apps) = tables.get("apps") {
                for (k, v) in apps {
                    let pb = PathBuf::from(v.trim());
                    if pb.is_file() {
                        map.insert(k.trim().to_ascii_lowercase(), pb);
                    }
                }
            }
        }
    }
    map
}

#[derive(Debug, Clone, Default)]
pub struct PrivacyLaunchOpts {
    pub enabled: bool,
    pub neutral_locale: bool,
    pub proxy_url: Option<String>,
    pub force_electron_flags: bool,
    pub no_electron_flags: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyLaunchPlan {
    pub env_set: BTreeMap<String, String>,
    pub env_remove: Vec<String>,
    pub prepend_args: Vec<String>,
    pub is_electron_ide: bool,
}

const ELECTRON_IDE_NAMES: &[&str] = &[
    "cursor",
    "windsurf",
    "trae",
    "qoder",
    "antigravity",
    "agy",
    "claude-desktop",
    "code",
    "vscode",
];

/// Build an auditable, non-destructive privacy launch plan (env sanitization + proxy + Electron WebRTC/DNS flags).
pub fn build_privacy_launch_plan(
    target_name: &str,
    exe_path: &Path,
    opts: &PrivacyLaunchOpts,
) -> PrivacyLaunchPlan {
    let mut env_set = BTreeMap::new();
    let mut env_remove = Vec::new();
    let mut prepend_args = Vec::new();

    if !opts.enabled && opts.proxy_url.is_none() {
        return PrivacyLaunchPlan {
            env_set,
            env_remove,
            prepend_args,
            is_electron_ide: false,
        };
    }

    if opts.enabled {
        for k in [
            "SSH_CLIENT",
            "SSH_CONNECTION",
            "SSH_TTY",
            "CLIENTNAME",
            "HTTP_PROXY",
            "HTTPS_PROXY",
            "ALL_PROXY",
            "http_proxy",
            "https_proxy",
            "all_proxy",
        ] {
            env_remove.push(k.to_string());
        }
        env_set.insert("APH_PRIVACY_SHIELD".to_string(), "1".to_string());
        env_set.insert("DO_NOT_TRACK".to_string(), "1".to_string());
        env_set.insert("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC".to_string(), "1".to_string());
        env_set.insert("DISABLE_TELEMETRY".to_string(), "1".to_string());
        env_set.insert("NEXT_TELEMETRY_DISABLED".to_string(), "1".to_string());
        if opts.neutral_locale {
            env_set.insert("TZ".to_string(), "UTC".to_string());
            env_set.insert("LANG".to_string(), "C.UTF-8".to_string());
            env_set.insert("LC_ALL".to_string(), "C.UTF-8".to_string());
            env_set.insert("LC_TIME".to_string(), "C.UTF-8".to_string());
        }
    }

    if let Some(ref proxy) = opts.proxy_url {
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy"] {
            env_set.insert(k.to_string(), proxy.clone());
        }
        env_set.insert("NO_PROXY".to_string(), "127.0.0.1,localhost".to_string());
        env_set.insert("no_proxy".to_string(), "127.0.0.1,localhost".to_string());
        env_set.insert("NODE_USE_ENV_PROXY".to_string(), "1".to_string());
    }

    let name_l = target_name.trim().to_ascii_lowercase();
    let is_electron_ide = if opts.no_electron_flags {
        false
    } else if opts.force_electron_flags {
        true
    } else {
        ELECTRON_IDE_NAMES.contains(&name_l.as_str()) && !is_windows_batch_script(exe_path)
    };

    if is_electron_ide {
        if opts.enabled {
            prepend_args.push("--force-webrtc-ip-handling-policy=disable_non_proxied_udp".to_string());
            prepend_args.push("--enforce-webrtc-ip-permission-check".to_string());
            prepend_args.push("--disable-features=MediaRouter".to_string());
        }
        if let Some(ref proxy) = opts.proxy_url {
            prepend_args.push(format!("--proxy-server={proxy}"));
            prepend_args.push("--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1".to_string());
        }
    }

    PrivacyLaunchPlan {
        env_set,
        env_remove,
        prepend_args,
        is_electron_ide,
    }
}

/// CLI handler for `aph launch`: managed CLI/app launcher with runtime monitoring & clean full-tree exit.
pub fn cmd_launch(args: &[String], state_dir: &Path, audit_log: &Path) -> Result<i32, String> {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        println!(
            "用法 / Usage:\n  aph launch --list\n  aph launch <agent> [--privacy-shield] [--keep-locale] [--proxy <URL>]\n                     [--with-net-proxy [--upstream <URL>] [--require-upstream] [--offline-local-only]\n                      [--allow-preset ai-apis|none] [--allow-domain <dom>...]]\n                     [--electron-flags | --no-electron-flags]\n                     [--grace-secs 3] [--keep-background] [--no-popup] [--no-color] [--dry-run] [-- <args...>]"
        );
        return Ok(0);
    }

    let registry = resolve_app_registry(state_dir);
    if args.iter().any(|a| a == "--list") {
        let no_color = args.iter().any(|a| a == "--no-color");
        let ui = TermUi::detect(no_color);
        println!("{} APH Launch · 已发现可代管启动的 CLI / 应用 ({} 项)", ui.brand("🚀"), registry.len());
        if registry.is_empty() {
            println!("  (未在 PATH 或默认目录检测到已知客户端；可在 ~/.aph/apps.toml 的 [apps] 中自定义)");
        }
        for (k, p) in &registry {
            println!("  {:<16} → {}", ui.cyan(k), p.display());
        }
        return Ok(0);
    }

    let target_name = args[0].to_ascii_lowercase();
    let mut grace_secs: u64 = 3;
    let mut keep_background = false;
    let mut no_popup = false;
    let mut no_color = false;
    let mut dry_run = false;
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;
    let mut extra_args: Vec<String> = Vec::new();
    let mut shield_enabled = false;
    let mut keep_locale = false;
    let mut proxy_url: Option<String> = None;
    let mut with_net_proxy = false;
    let mut np_upstream: Option<String> = None;
    let mut np_require_upstream = false;
    let mut np_offline = false;
    let mut np_allow_domains: Vec<String> = Vec::new();
    let mut np_allow_preset = "ai-apis".to_string();
    let mut force_electron_flags = false;
    let mut no_electron_flags = false;

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--grace-secs" if i + 1 < args.len() => {
                grace_secs = args[i + 1].parse().map_err(|_| "无效 --grace-secs".to_string())?;
                i += 2;
            }
            "--keep-background" => {
                keep_background = true;
                i += 1;
            }
            "--no-popup" => {
                no_popup = true;
                i += 1;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--privacy-shield" => {
                shield_enabled = true;
                i += 1;
            }
            "--keep-locale" => {
                keep_locale = true;
                i += 1;
            }
            "--proxy" if i + 1 < args.len() => {
                proxy_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--with-net-proxy" => {
                with_net_proxy = true;
                i += 1;
            }
            "--upstream" if i + 1 < args.len() => {
                np_upstream = Some(args[i + 1].clone());
                i += 2;
            }
            "--require-upstream" => {
                np_require_upstream = true;
                i += 1;
            }
            "--offline-local-only" => {
                np_offline = true;
                i += 1;
            }
            "--allow-domain" if i + 1 < args.len() => {
                np_allow_domains.push(args[i + 1].trim().to_string());
                i += 2;
            }
            "--allow-preset" if i + 1 < args.len() => {
                np_allow_preset = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--electron-flags" => {
                force_electron_flags = true;
                i += 1;
            }
            "--no-electron-flags" => {
                no_electron_flags = true;
                i += 1;
            }
            "--notify-octarus" if i + 1 < args.len() => {
                notify_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--octarus-lease" if i + 1 < args.len() => {
                octarus_lease = Some(args[i + 1].clone());
                i += 2;
            }
            "--" => {
                extra_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let octarus = OctarusConfig::from_cli_and_env(notify_url.as_deref(), octarus_lease.as_deref())?;

    // Vault launch gate: refuse unauthorized agent launched inside or targeting a confidential vault.
    let launch_cwd = env::current_dir().unwrap_or_default();
    if let Some((proj_id, reason_zh, should_popup)) =
        crate::vault::check_launch_vault_access(&target_name, &launch_cwd, &extra_args, state_dir)
    {
        let ev = NormalizedEvent {
            agent: AgentKind::parse(&target_name).unwrap_or(AgentKind::Generic),
            event: HookEventKind::PreToolUse,
            session_id: "vault-launch".to_string(),
            tool: "launch".to_string(),
            command: String::new(),
            file_path: String::new(),
            pattern: String::new(),
            url: String::new(),
            raw_input_summary: String::new(),
            workspace: String::new(),
            profile: "vault".to_string(),
        };
        let dec = PolicyDecision {
            decision: DecisionKind::Deny,
            rule_id: "VAULT-AGENT-001".to_string(),
            category: "vault_access".to_string(),
            hook_name: "vault-launch-gate".to_string(),
            reason: format!("Unauthorized agent '{target_name}' launch blocked on vault '{proj_id}'"),
            reason_zh: reason_zh.clone(),
            audit_id: format!("vault-launch-{proj_id}"),
        };
        let _ = write_audit_entry(audit_log, &ev, &dec, &AuditConfig::default());
        if should_popup && !no_popup && !crate::vault::popup_disabled() {
            spawn_native_popup("APH Vault 启动拦截", &reason_zh);
        }
        return Err(format!("[VAULT-AGENT-001] {reason_zh}"));
    }

    let exe_path = registry
        .get(&target_name)
        .cloned()
        .or_else(|| {
            let direct = PathBuf::from(&args[0]);
            if direct.is_file() {
                Some(direct)
            } else {
                None
            }
        })
        .ok_or_else(|| format!("未找到可代管的目标 `{}`，可运行 `aph launch --list` 查看或配置 ~/.aph/apps.toml", args[0]))?;

    let ui = TermUi::detect(no_color);
    let parsed_upstream = if let Some(ref u) = np_upstream {
        Some(crate::net_proxy::parse_upstream_url(u)?)
    } else {
        None
    };
    if with_net_proxy && np_require_upstream && parsed_upstream.is_none() && !np_offline {
        return Err(
            "Fail-closed：--with-net-proxy --require-upstream 需要指定 --upstream <http://...|socks5h://...>".to_string(),
        );
    }

    if dry_run {
        let preview_proxy = if with_net_proxy {
            Some("http://127.0.0.1:<ephemeral>".to_string())
        } else {
            proxy_url.clone()
        };
        let plan = build_privacy_launch_plan(
            &target_name,
            &exe_path,
            &PrivacyLaunchOpts {
                enabled: shield_enabled,
                neutral_locale: shield_enabled && !keep_locale,
                proxy_url: preview_proxy,
                force_electron_flags,
                no_electron_flags,
            },
        );
        println!(
            "{} [Dry-run] 将代管启动: {} {:?}\n  策略: 运行期间监控越权探测子进程与遥测/GeoIP 外连；退出后宽限 {grace_secs}s 并收割本次会话新增残留进程（keep_background={keep_background}）。",
            ui.brand("🚀"),
            exe_path.display(),
            extra_args
        );
        if shield_enabled || with_net_proxy || proxy_url.is_some() {
            println!("  Privacy Shield : enabled={shield_enabled}, electron_ide={}, with_net_proxy={with_net_proxy}", plan.is_electron_ide);
            if with_net_proxy {
                let up_s = parsed_upstream
                    .as_ref()
                    .map(|u| u.display_safe())
                    .unwrap_or_else(|| "direct (DNS rebinding guard)".to_string());
                println!("  Embedded Proxy : 127.0.0.1:0 -> {up_s} (preset={np_allow_preset}, offline={np_offline})");
            }
            if !plan.env_remove.is_empty() {
                println!("  Env Remove     : {}", plan.env_remove.join(", "));
            }
            if !plan.env_set.is_empty() {
                let pairs: Vec<String> = plan.env_set.iter().map(|(k, v)| format!("{k}={v}")).collect();
                println!("  Env Set        : {}", pairs.join(", "));
            }
            if !plan.prepend_args.is_empty() {
                println!("  Prepend Args   : {}", plan.prepend_args.join(" "));
            }
        }
        return Ok(0);
    }

    let embedded_proxy = if with_net_proxy {
        let mut pcfg = crate::net_proxy::NetProxyConfig::default_with_audit(audit_log.to_path_buf());
        pcfg.bind_addr = "127.0.0.1:0".to_string();
        pcfg.upstream = parsed_upstream;
        pcfg.require_upstream = np_require_upstream;
        pcfg.offline_local_only = np_offline;
        pcfg.octarus = octarus.clone();
        // Silence per-request proxy stderr logs so interactive TUIs (Codex/Claude) stay uncorrupted.
        pcfg.quiet = true;
        if np_allow_preset == "none" {
            pcfg.allow_domains.clear();
        } else if np_allow_preset != "ai-apis" {
            return Err(format!("未知 --allow-preset: {np_allow_preset} (可选 ai-apis | none)"));
        }
        for d in np_allow_domains {
            if !d.is_empty() && !pcfg.allow_domains.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
                pcfg.allow_domains.push(d);
            }
        }
        Some(crate::net_proxy::start_embedded_proxy(pcfg)?)
    } else {
        None
    };

    let effective_proxy_url = embedded_proxy
        .as_ref()
        .map(|h| h.proxy_url())
        .or(proxy_url);

    let privacy_plan = build_privacy_launch_plan(
        &target_name,
        &exe_path,
        &PrivacyLaunchOpts {
            enabled: shield_enabled,
            neutral_locale: shield_enabled && !keep_locale,
            proxy_url: effective_proxy_url.clone(),
            force_electron_flags,
            no_electron_flags,
        },
    );

    let pre_pids: BTreeSet<u32> = list_processes().into_iter().map(|p| p.pid).collect();
    let start = Instant::now();
    let top = ui.brand("╭────────────────────────────────────────────────────────────────────╮");
    let bot = ui.brand("╰────────────────────────────────────────────────────────────────────╯");
    let bar = ui.brand("│");
    eprintln!("{top}");
    eprintln!("{bar}  {} {} ({})", ui.cyan("🚀 APH 代管启动 / Managed Launch:"), target_name, exe_path.display());
    if shield_enabled || embedded_proxy.is_some() {
        let proxy_note = effective_proxy_url.as_deref().unwrap_or("none");
        eprintln!(
            "{bar}  {} (proxy={proxy_note}, electron_flags={})",
            ui.green("🛡 Privacy Shield 已启用"),
            privacy_plan.is_electron_ide
        );
    }
    eprintln!("{bar}  {}", ui.dim("退出后自动清理本次会话残留子进程与后台任务（不触碰此前已打开的窗口）"));
    eprintln!("{bot}");

    let mut cmd = if cfg!(windows) && is_windows_batch_script(&exe_path) {
        let mut c = Command::new("cmd");
        c.arg("/C").arg(&exe_path);
        c
    } else {
        Command::new(&exe_path)
    };
    for key in &privacy_plan.env_remove {
        cmd.env_remove(key);
    }
    for (k, v) in &privacy_plan.env_set {
        cmd.env(k, v);
    }
    cmd.args(&privacy_plan.prepend_args)
        .args(&extra_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit());

    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            if let Some(h) = embedded_proxy {
                let _ = h.shutdown();
            }
            return Err(format!("启动 `{}` 失败 / Spawn failed: {e}", exe_path.display()));
        }
    };
    let root_pid = child.id();

    let stop = Arc::new(AtomicBool::new(false));
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let net_hits = Arc::new(AtomicUsize::new(0));

    let bg_stop = Arc::clone(&stop);
    let bg_probe = Arc::clone(&probe_hits);
    let bg_net = Arc::clone(&net_hits);
    let bg_pre = pre_pids.clone();
    let bg_agent = target_name.clone();
    let bg_audit = audit_log.to_path_buf();
    let bg_octarus = octarus.clone();

    let supervisor = thread::spawn(move || {
        let mut seen_probes = BTreeSet::new();
        let mut seen_net = BTreeSet::new();
        let mut seen_since = BTreeMap::new();
        while !bg_stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(1500));
            if bg_stop.load(Ordering::Relaxed) {
                break;
            }
            let procs = list_processes();
            let now_s = now_epoch_s();
            for p in &procs {
                seen_since.entry(p.pid).or_insert(now_s);
            }
            // Only alert on findings belonging to processes spawned in THIS session
            for f in detect_proc_anomalies(&procs, &bg_agent, &seen_since, now_s, 60) {
                if f.rule_id == "HOST-PROBE-001" && !bg_pre.contains(&f.pid) && seen_probes.insert(f.pid) {
                    bg_probe.fetch_add(1, Ordering::Relaxed);
                    write_host_audit(&bg_audit, f.rule_id, "host_proc", "aph-launch", &f.detail);
                    let ev = RedactedSensorEvent::new(
                        &bg_agent,
                        "host_guard",
                        "aph-launch",
                        "deny",
                        f.rule_id,
                        "host_proc",
                        "p0",
                        bg_octarus.as_ref().and_then(|c| c.lease_id.as_deref()),
                        Some(f.pid),
                    );
                    emit_if_configured(bg_octarus.as_ref(), &ev);
                    if !no_popup {
                        spawn_native_popup(
                            "APH 代管警报 · 越权探测子进程",
                            &format!("会话 {} 拉起探测程序：\nPID {} ({})\n{}", bg_agent, f.pid, f.name, f.detail),
                        );
                    }
                }
            }
            for c in collect_connections(&procs, &bg_agent) {
                if !bg_pre.contains(&c.pid) {
                    let cls = classify_endpoint(&c.remote_ip, c.host_hint.as_deref());
                    if matches!(cls, EndpointClass::Telemetry | EndpointClass::GeoIp)
                        && seen_net.insert((c.pid, c.remote_ip.clone(), c.remote_port))
                    {
                        bg_net.fetch_add(1, Ordering::Relaxed);
                        let (rule_id, category, sev, label) = if cls == EndpointClass::GeoIp {
                            ("NET-GEOIP-001", "identity", "p0", "GeoIP/公网IP探测")
                        } else {
                            ("NET-TELEMETRY-001", "network", "p1", "遥测外连")
                        };
                        write_host_audit(&bg_audit, rule_id, category, "aph-launch", label);
                        let ev = RedactedSensorEvent::new(
                            &bg_agent,
                            "host_guard",
                            "aph-launch",
                            "deny",
                            rule_id,
                            category,
                            sev,
                            bg_octarus.as_ref().and_then(|c| c.lease_id.as_deref()),
                            Some(c.pid),
                        );
                        emit_if_configured(bg_octarus.as_ref(), &ev);
                        if !no_popup {
                            spawn_native_popup(
                                &format!("APH 代管警报 · {label}"),
                                &format!("会话 {} 连接 {label} 端点：\n{}:{} ({})", bg_agent, c.remote_ip, c.remote_port, c.host_hint.as_deref().unwrap_or("-")),
                            );
                        }
                    }
                }
            }
        }
    });

    let status = child
        .wait()
        .map_err(|e| format!("等待进程结束失败 / wait failed: {e}"))?;
    let exit_code = status.code().unwrap_or(1);
    stop.store(true, Ordering::Relaxed);
    let _ = supervisor.join();
    let proxy_denied = embedded_proxy.map(|h| h.shutdown()).unwrap_or(0);

    let mut reaped = 0usize;
    if !keep_background {
        if grace_secs > 0 {
            thread::sleep(Duration::from_secs(grace_secs));
        }
        let post_procs = list_processes();
        let targets = compute_lingering_reap_targets(
            &pre_pids,
            &post_procs,
            root_pid,
            &target_name,
            std::process::id(),
        );
        for t in &targets {
            let _ = terminate_pid_safe(t.pid, false);
        }
        if !targets.is_empty() {
            thread::sleep(Duration::from_millis(800));
            for t in &targets {
                if terminate_pid_safe(t.pid, true) {
                    reaped += 1;
                }
            }
            if reaped == 0 {
                reaped = targets.len();
            }
        }
    }

    let ph = probe_hits.load(Ordering::Relaxed);
    let nh = net_hits.load(Ordering::Relaxed);
    eprintln!("\n{top}");
    eprintln!(
        "{bar}  {} ({})",
        ui.green("✓ APH 代管会话已干净退出 / Managed Session Closed"),
        target_name
    );
    if with_net_proxy {
        eprintln!(
            "{bar}  运行时长: {}  |  探测子进程: {ph}  |  遥测外连: {nh}  |  代理拦截: {proxy_denied}  |  已收割残留进程: {reaped}",
            format_duration(start.elapsed().as_secs())
        );
    } else {
        eprintln!(
            "{bar}  运行时长: {}  |  探测子进程: {ph}  |  遥测外连: {nh}  |  已收割残留进程: {reaped}",
            format_duration(start.elapsed().as_secs())
        );
    }
    eprintln!("{bot}");
    Ok(exit_code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_shannon_entropy_accurately() {
        assert!((shannon_entropy(&[0u8; 256]) - 0.0).abs() < 1e-6);
        let uniform: Vec<u8> = (0u8..=255).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-6);
        assert!(shannon_entropy(&[]) == 0.0);
    }

    #[test]
    fn detects_probe_children_spawned_by_agent_process_tree() {
        let procs = vec![
            ProcEntry { pid: 100, ppid: 1, name: "claude.exe".into(), cmdline: "claude.exe --serve".into() },
            ProcEntry { pid: 101, ppid: 100, name: "tpmtool.exe".into(), cmdline: "tpmtool.exe getdeviceinformation".into() },
            ProcEntry { pid: 102, ppid: 9999, name: "codex.exe".into(), cmdline: "codex.exe daemon --tasks".into() },
            ProcEntry { pid: 200, ppid: 1, name: "aph.exe".into(), cmdline: "aph.exe proc-guard".into() },
        ];
        let mut seen = BTreeMap::new();
        seen.insert(102, 1000);
        let found = detect_proc_anomalies(&procs, "all", &seen, 1060, 30);
        assert!(found.iter().any(|f| f.rule_id == "HOST-PROBE-001" && f.pid == 101));
        assert!(found.iter().any(|f| f.rule_id == "HOST-GHOST-001" && f.pid == 102));
        assert!(!found.iter().any(|f| f.pid == 200));
    }

    #[test]
    fn classifies_netstat_telemetry_api_and_unknown_endpoints() {
        let dns_raw = "\
            Record Name . . . . . : o123.ingest.sentry.io\r\n\
            A (Host) Record . . . : 34.120.1.2\r\n\
            Record Name . . . . . : api.openai.com\r\n\
            A (Host) Record . . . : 104.18.7.192\r\n";
        let dns = parse_windows_dns_cache(dns_raw);
        assert_eq!(dns.get("34.120.1.2").map(String::as_str), Some("o123.ingest.sentry.io"));
        assert_eq!(classify_endpoint("127.0.0.1", None), EndpointClass::Local);
        assert_eq!(classify_endpoint("34.120.1.2", dns.get("34.120.1.2").map(String::as_str)), EndpointClass::Telemetry);
        assert_eq!(classify_endpoint("104.18.7.192", dns.get("104.18.7.192").map(String::as_str)), EndpointClass::Api);
        assert_eq!(classify_endpoint("198.51.100.7", Some("mystery.example.org")), EndpointClass::Unknown);

        let ns = "  TCP    192.168.1.10:51234     34.120.1.2:443     ESTABLISHED     4321\r\n";
        let parsed = parse_windows_netstat(ns);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].2, "34.120.1.2");
        assert_eq!(parsed[0].3, 443);
        assert_eq!(parsed[0].4, 4321);
    }

    #[test]
    fn client_audit_detects_new_high_entropy_native_module_and_modifications() {
        let mut base = BTreeMap::new();
        base.insert(
            PathBuf::from("app/core.dll"),
            BinaryRecord { path: PathBuf::from("app/core.dll"), size_bytes: 100, fnv1a_64: 0x1111, entropy: 5.1 },
        );
        let mut cur = BTreeMap::new();
        cur.insert(
            PathBuf::from("app/core.dll"),
            BinaryRecord { path: PathBuf::from("app/core.dll"), size_bytes: 120, fnv1a_64: 0x2222, entropy: 5.3 },
        );
        cur.insert(
            PathBuf::from("app/umber_finch.node"),
            BinaryRecord { path: PathBuf::from("app/umber_finch.node"), size_bytes: 4096, fnv1a_64: 0x9999, entropy: 7.85 },
        );
        let f = diff_client_records(&cur, Some(&base));
        assert!(f.iter().any(|x| x.rule_id == "CLIENT-MOD-001"));
        assert!(f.iter().any(|x| x.rule_id == "CLIENT-NEW-001"));
        assert!(f.iter().any(|x| x.rule_id == "AUDIT-ENTROPY"));
    }

    #[test]
    fn launch_reap_targets_only_new_session_children_and_spares_preexisting() {
        let pre: BTreeSet<u32> = [10, 500].into_iter().collect();
        let post = vec![
            ProcEntry { pid: 500, ppid: 1, name: "codex.exe".into(), cmdline: "codex.exe".into() },
            ProcEntry { pid: 600, ppid: 1, name: "codex.exe".into(), cmdline: "codex.exe daemon".into() },
            ProcEntry { pid: 601, ppid: 600, name: "helper.exe".into(), cmdline: "helper.exe".into() },
            ProcEntry { pid: 777, ppid: 1, name: "aph.exe".into(), cmdline: "aph.exe launch codex".into() },
        ];
        let targets = compute_lingering_reap_targets(&pre, &post, 599, "codex", 777);
        let pids: Vec<u32> = targets.iter().map(|t| t.pid).collect();
        assert_eq!(pids, vec![600, 601]);
    }

    #[test]
    fn prefers_windows_executable_extensions_for_cmd_launch() {
        let exts = executable_extensions();
        if cfg!(windows) {
            assert_eq!(exts, &[".exe", ".cmd", ".bat", ""]);
        } else {
            assert_eq!(exts, &[""]);
        }
        assert!(is_windows_batch_script(Path::new(r"C:\npm\codex.cmd")));
        assert!(is_windows_batch_script(Path::new(r"C:\npm\tool.BAT")));
        assert!(!is_windows_batch_script(Path::new(r"C:\bin\claude.exe")));
    }

    #[test]
    fn classifies_geoip_endpoints_separately_from_telemetry() {
        assert_eq!(classify_endpoint("34.117.59.81", Some("ipinfo.io")), EndpointClass::GeoIp);
        assert_eq!(classify_endpoint("104.26.13.205", Some("api.ipify.org")), EndpointClass::GeoIp);
        assert_eq!(classify_endpoint("34.120.1.2", Some("geoip.example.org")), EndpointClass::GeoIp);
        assert_eq!(classify_endpoint("34.120.1.2", Some("o12.ingest.sentry.io")), EndpointClass::Telemetry);
    }

    #[test]
    fn builds_privacy_launch_plan_for_electron_ide_vs_cli() {
        let opts = PrivacyLaunchOpts {
            enabled: true,
            neutral_locale: true,
            proxy_url: Some("http://127.0.0.1:18080".into()),
            force_electron_flags: false,
            no_electron_flags: false,
        };
        let ide_plan = build_privacy_launch_plan("cursor", Path::new(r"C:\Programs\Cursor\Cursor.exe"), &opts);
        assert!(ide_plan.is_electron_ide);
        assert!(ide_plan.prepend_args.iter().any(|a| a.contains("disable_non_proxied_udp")));
        assert!(ide_plan.prepend_args.iter().any(|a| a == "--proxy-server=http://127.0.0.1:18080"));
        assert!(ide_plan.prepend_args.iter().any(|a| a.starts_with("--host-resolver-rules=")));
        assert_eq!(ide_plan.env_set.get("TZ").map(String::as_str), Some("UTC"));
        assert_eq!(ide_plan.env_set.get("APH_PRIVACY_SHIELD").map(String::as_str), Some("1"));
        assert!(ide_plan.env_remove.contains(&"SSH_CONNECTION".to_string()));

        let cli_opts = PrivacyLaunchOpts {
            neutral_locale: false,
            ..opts
        };
        let cli_plan = build_privacy_launch_plan("codex", Path::new(r"C:\bin\codex.exe"), &cli_opts);
        assert!(!cli_plan.is_electron_ide);
        assert!(cli_plan.prepend_args.is_empty());
        assert!(!cli_plan.env_set.contains_key("TZ"));
        assert_eq!(cli_plan.env_set.get("HTTPS_PROXY").map(String::as_str), Some("http://127.0.0.1:18080"));
    }
}
