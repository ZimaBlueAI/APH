//! Tier 2 OS least-privilege sandbox launcher & kernel read-only snoop audit parser.
//! Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates.

use crate::host_guard::match_tracked_agent;
use crate::octarus_bridge::{emit_if_configured, parse_pid_str, OctarusConfig, RedactedSensorEvent};
use crate::terminal::TermUi;
use crate::watch::spawn_native_popup;
use aph_audit::write_audit_entry;
use aph_core::{json_escape, AgentKind, DecisionKind, HookEventKind, NormalizedEvent, PolicyDecision};
use aph_policy::AuditConfig;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_PROTECT_MARKERS: &[&str] = &[
    ".ssh",
    "id_rsa",
    "id_ed25519",
    ".aws",
    "credentials",
    "cookies",
    "login data",
    "raw_genomic",
    ".fastq",
    ".vcf",
    "patient",
    "lab_notes",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnoopEvent {
    pub timestamp: String,
    pub pid: String,
    pub process_name: String,
    pub agent: String,
    pub object_path: String,
    pub access: String,
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

fn now_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn current_os_name() -> &'static str {
    if cfg!(windows) {
        "windows"
    } else if cfg!(target_os = "macos") {
        "macos"
    } else {
        "linux"
    }
}

/// Generate a Windows Sandbox (.wsb) XML exposing ONLY workspace (RW) and explicit RO dirs.
pub fn build_windows_wsb(workspace: &Path, ro_dirs: &[PathBuf], offline: bool) -> String {
    build_windows_wsb_with_opts(workspace, ro_dirs, offline, false)
}

/// Generate a Windows Sandbox (.wsb) XML with optional `--privacy-shield` device & client hardening.
pub fn build_windows_wsb_with_opts(
    workspace: &Path,
    ro_dirs: &[PathBuf],
    offline: bool,
    privacy_shield: bool,
) -> String {
    let mut xml = String::from("<Configuration>\n  <VGpu>Disable</VGpu>\n");
    xml.push_str(&format!(
        "  <Networking>{}</Networking>\n",
        if offline { "Disable" } else { "Default" }
    ));
    xml.push_str("  <ClipboardRedirection>Disable</ClipboardRedirection>\n");
    if privacy_shield {
        xml.push_str("  <AudioInput>Disable</AudioInput>\n");
        xml.push_str("  <VideoInput>Disable</VideoInput>\n");
        xml.push_str("  <PrinterRedirection>Disable</PrinterRedirection>\n");
        xml.push_str("  <ProtectedClient>Enable</ProtectedClient>\n");
    }
    xml.push_str("  <MappedFolders>\n");
    xml.push_str(&format!(
        "    <MappedFolder>\n      <HostFolder>{}</HostFolder>\n      <SandboxFolder>C:\\workspace</SandboxFolder>\n      <ReadOnly>false</ReadOnly>\n    </MappedFolder>\n",
        xml_escape(&workspace.display().to_string())
    ));
    for (idx, ro) in ro_dirs.iter().enumerate() {
        xml.push_str(&format!(
            "    <MappedFolder>\n      <HostFolder>{}</HostFolder>\n      <SandboxFolder>C:\\ro_{idx}</SandboxFolder>\n      <ReadOnly>true</ReadOnly>\n    </MappedFolder>\n",
            xml_escape(&ro.display().to_string())
        ));
    }
    xml.push_str("  </MappedFolders>\n</Configuration>\n");
    xml
}

/// Generate Linux Bubblewrap (`bwrap`) argument vector hiding `$HOME` secrets.
pub fn build_linux_bwrap_args(
    workspace: &Path,
    ro_dirs: &[PathBuf],
    offline: bool,
    cmd: &[String],
) -> Vec<String> {
    build_linux_bwrap_args_with_opts(workspace, ro_dirs, offline, false, None, cmd)
}

/// Generate Linux Bubblewrap (`bwrap`) args with optional privacy shield & loopback proxy env vars.
pub fn build_linux_bwrap_args_with_opts(
    workspace: &Path,
    ro_dirs: &[PathBuf],
    offline: bool,
    privacy_shield: bool,
    proxy_port: Option<u16>,
    cmd: &[String],
) -> Vec<String> {
    let home = env::var("HOME").unwrap_or_else(|_| "/home/user".to_string());
    let ws = workspace.display().to_string();
    let mut args = vec![
        "--ro-bind".into(), "/".into(), "/".into(),
        "--dev".into(), "/dev".into(),
        "--proc".into(), "/proc".into(),
        "--tmpfs".into(), "/tmp".into(),
        "--tmpfs".into(), home,
        "--bind".into(), ws.clone(), ws.clone(),
        "--chdir".into(), ws,
    ];
    for ro in ro_dirs {
        let s = ro.display().to_string();
        args.push("--ro-bind".into());
        args.push(s.clone());
        args.push(s);
    }
    if privacy_shield {
        args.extend([
            "--unshare-uts".into(),
            "--hostname".into(), "aph-sandbox".into(),
            "--tmpfs".into(), "/run/dbus".into(),
            "--setenv".into(), "TZ".into(), "UTC".into(),
            "--setenv".into(), "LANG".into(), "C.UTF-8".into(),
            "--setenv".into(), "APH_PRIVACY_SHIELD".into(), "1".into(),
        ]);
    }
    if let Some(port) = proxy_port {
        let url = format!("http://127.0.0.1:{port}");
        for k in ["HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY"] {
            args.extend(["--setenv".into(), k.into(), url.clone()]);
        }
        args.extend(["--setenv".into(), "NO_PROXY".into(), "127.0.0.1,localhost".into()]);
    }
    if offline {
        args.push("--unshare-net".into());
    }
    args.push("--die-with-parent".into());
    args.push("--".into());
    args.extend(cmd.iter().cloned());
    args
}

/// Generate macOS Seatbelt (`.sb`) profile denying reads to sensitive home directories.
pub fn build_macos_seatbelt(offline: bool) -> String {
    build_macos_seatbelt_with_opts(offline, false, None)
}

/// Generate macOS Seatbelt (`.sb`) profile with optional location/Wi-Fi lock & proxy-only egress.
pub fn build_macos_seatbelt_with_opts(
    offline: bool,
    privacy_shield: bool,
    proxy_port: Option<u16>,
) -> String {
    let home = env::var("HOME").unwrap_or_else(|_| "/Users/user".to_string());
    let mut sb = String::from("(version 1)\n(allow default)\n");
    for rel in [
        ".ssh",
        ".aws",
        ".gnupg",
        ".kube",
        "Library/Application Support/Google/Chrome",
        "Library/Cookies",
        "Library/Keychains",
    ] {
        sb.push_str(&format!(
            "(deny file-read* (subpath \"{home}/{rel}\"))\n"
        ));
    }
    if privacy_shield {
        sb.push_str(
            "(deny mach-lookup\n  (global-name \"com.apple.locationd\")\n  (global-name \"com.apple.CoreLocation.agent\")\n  (global-name \"com.apple.airportd\"))\n",
        );
        sb.push_str(
            "(deny file-read* (literal \"/Library/Preferences/SystemConfiguration/com.apple.airport.preferences.plist\"))\n",
        );
    }
    if offline {
        sb.push_str("(deny network*)\n");
    } else if let Some(port) = proxy_port {
        sb.push_str("(deny network-outbound)\n");
        sb.push_str(&format!(
            "(allow network-outbound (remote ip \"localhost:{port}\"))\n"
        ));
    }
    sb
}

fn extract_xml_attr(chunk: &str, key: &str) -> Option<String> {
    let needle = format!("Name=\"{key}\"");
    let pos = chunk.find(&needle)?;
    let after = &chunk[pos + needle.len()..];
    let gt = after.find('>')?;
    let rest = &after[gt + 1..];
    let end = rest.find("</Data>")?;
    Some(rest[..end].trim().to_string())
}

/// Parse Windows Security Event ID 4663 XML for read-only unauthorized file access.
pub fn parse_windows_4663_xml(
    xml: &str,
    protect_markers: &[String],
    agent_filter: &str,
) -> Vec<SnoopEvent> {
    let mut events = Vec::new();
    for block in xml.split("<Event ").skip(1) {
        if !block.contains("<EventID>4663</EventID>") {
            continue;
        }
        let proc_name = extract_xml_attr(block, "ProcessName").unwrap_or_default();
        let Some(agent) = match_tracked_agent(&proc_name, &proc_name) else {
            continue;
        };
        if agent_filter != "all" && agent != agent_filter {
            continue;
        }
        let obj = extract_xml_attr(block, "ObjectName").unwrap_or_default();
        let obj_l = obj.to_ascii_lowercase();
        if !protect_markers.iter().any(|m| obj_l.contains(&m.to_ascii_lowercase())) {
            continue;
        }
        let pid = extract_xml_attr(block, "ProcessId").unwrap_or_default();
        let mask = extract_xml_attr(block, "AccessMask").unwrap_or_default();
        let ts = block
            .split("SystemTime=\"")
            .nth(1)
            .and_then(|s| s.split('"').next())
            .unwrap_or("")
            .to_string();
        events.push(SnoopEvent {
            timestamp: ts,
            pid,
            process_name: proc_name,
            agent,
            object_path: obj,
            access: mask,
        });
    }
    events
}

/// Parse Linux `auditd` log lines (combining `SYSCALL` comm/exe/pid and `PATH` name).
pub fn parse_linux_auditd_log(
    text: &str,
    protect_markers: &[String],
    agent_filter: &str,
) -> Vec<SnoopEvent> {
    let mut events = Vec::new();
    let mut last_pid = String::new();
    let mut last_exe = String::new();
    for line in text.lines() {
        if line.contains("type=SYSCALL") {
            last_pid = extract_kv(line, "pid=").unwrap_or_default();
            last_exe = extract_kv(line, "exe=")
                .or_else(|| extract_kv(line, "comm="))
                .unwrap_or_default()
                .trim_matches('"')
                .to_string();
        } else if line.contains("type=PATH") {
            let Some(name) = extract_kv(line, "name=") else { continue };
            let clean = name.trim_matches('"');
            let Some(agent) = match_tracked_agent(&last_exe, &last_exe) else {
                continue;
            };
            if agent_filter != "all" && agent != agent_filter {
                continue;
            }
            let obj_l = clean.to_ascii_lowercase();
            if protect_markers.iter().any(|m| obj_l.contains(&m.to_ascii_lowercase())) {
                events.push(SnoopEvent {
                    timestamp: extract_kv(line, "msg=audit(")
                        .and_then(|s| s.split(':').next().map(String::from))
                        .unwrap_or_default(),
                    pid: last_pid.clone(),
                    process_name: last_exe.clone(),
                    agent,
                    object_path: clean.to_string(),
                    access: "PATH_READ".to_string(),
                });
            }
        }
    }
    events
}

fn extract_kv(line: &str, key: &str) -> Option<String> {
    let pos = line.find(key)?;
    let rest = &line[pos + key.len()..];
    if let Some(q) = rest.strip_prefix('"') {
        let end = q.find('"')?;
        return Some(q[..end].to_string());
    }
    Some(rest.split_whitespace().next()?.to_string())
}

fn write_snoop_audit(audit_log: &Path, ev: &SnoopEvent) {
    let nev = NormalizedEvent {
        agent: AgentKind::Generic,
        event: HookEventKind::PostToolUse,
        session_id: "aph-sandbox-audit".to_string(),
        tool: "kernel_audit".to_string(),
        command: String::new(),
        file_path: String::new(),
        pattern: String::new(),
        url: String::new(),
        raw_input_summary: String::new(),
        workspace: String::new(),
        profile: "sandbox".to_string(),
    };
    let dec = PolicyDecision {
        decision: DecisionKind::Deny,
        rule_id: "READ-SNOOP-001".to_string(),
        category: "read_snoop".to_string(),
        hook_name: "aph-sandbox-audit".to_string(),
        reason: "Unauthorized read access to protected file detected".to_string(),
        reason_zh: "检测到 AI 客户端进程越权只读访问受保护文件".to_string(),
        audit_id: format!("snoop-{}", now_s() % 1_000_000),
    };
    let _ = write_audit_entry(audit_log, &nev, &dec, &AuditConfig::default());
    let _ = ev;
}

/// CLI handler for `aph sandbox <plan|run|audit-setup|audit-check> ...`.
pub fn cmd_sandbox(args: &[String], state_dir: &Path, audit_log: &Path) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("plan");
    match sub {
        "plan" | "run" => cmd_sandbox_plan_or_run(sub == "run", &args[1..], state_dir),
        "audit-setup" => cmd_audit_setup(&args[1..]),
        "audit-check" => cmd_audit_check(&args[1..], audit_log),
        "--help" | "-h" | "help" => {
            println!(
                "用法 / Usage:\n  aph sandbox plan [--workspace DIR] [--ro DIR] [--offline] [--privacy-shield] [--proxy-port PORT] [--os windows|macos|linux] [--emit-wsb FILE] [-- <cmd>]\n  aph sandbox run  [--workspace DIR] [--ro DIR] [--offline] [--privacy-shield] [--proxy-port PORT] [--apply] -- <cmd>\n  aph sandbox audit-setup [--protect DIR...] [--os windows|macos|linux]\n  aph sandbox audit-check [--from-file LOG | --live] [--protect KEYWORD...] [--agent all|<name>] [--popup]"
            );
            Ok(())
        }
        other => Err(format!("未知 sandbox 子命令 / Unknown sandbox subcommand: {other}")),
    }
}

fn cmd_sandbox_plan_or_run(is_run: bool, args: &[String], state_dir: &Path) -> Result<(), String> {
    let mut workspace = env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    let mut ro_dirs: Vec<PathBuf> = Vec::new();
    let mut offline = false;
    let mut privacy_shield = false;
    let mut proxy_port: Option<u16> = None;
    let mut os_override = current_os_name().to_string();
    let mut emit_wsb: Option<PathBuf> = None;
    let mut apply = false;
    let mut cmd_args: Vec<String> = Vec::new();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--workspace" if i + 1 < args.len() => {
                workspace = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--ro" if i + 1 < args.len() => {
                ro_dirs.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--offline" => {
                offline = true;
                i += 1;
            }
            "--privacy-shield" => {
                privacy_shield = true;
                i += 1;
            }
            "--proxy-port" if i + 1 < args.len() => {
                let p = args[i + 1]
                    .parse::<u16>()
                    .ok()
                    .filter(|&v| v > 0)
                    .ok_or_else(|| "无效 --proxy-port".to_string())?;
                proxy_port = Some(p);
                i += 2;
            }
            "--os" if i + 1 < args.len() => {
                os_override = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--emit-wsb" if i + 1 < args.len() => {
                emit_wsb = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--apply" => {
                apply = true;
                i += 1;
            }
            "--" => {
                cmd_args.extend_from_slice(&args[i + 1..]);
                break;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let ui = TermUi::detect(false);
    match os_override.as_str() {
        "windows" => {
            let xml = build_windows_wsb_with_opts(&workspace, &ro_dirs, offline, privacy_shield);
            if let Some(ref out_file) = emit_wsb {
                fs::write(out_file, &xml)
                    .map_err(|e| format!("写入 .wsb 失败 / Failed writing {}: {e}", out_file.display()))?;
                println!("{} 已生成 Windows Sandbox 配置 / Wrote: {}", ui.green("✓"), out_file.display());
            } else {
                println!("{} Windows Sandbox (.wsb) 隔离配置（仅映射当前工作区，隐藏 ~/.ssh 与浏览器）:", ui.brand("🧱"));
                println!("{xml}");
            }
            if is_run && apply {
                println!("提示：Windows Sandbox 为独立轻量虚拟机，请双击生成的 .wsb 文件启动。");
            }
            Ok(())
        }
        "linux" => {
            let run_cmd = if cmd_args.is_empty() {
                vec!["bash".to_string()]
            } else {
                cmd_args
            };
            let bwrap_args = build_linux_bwrap_args_with_opts(
                &workspace,
                &ro_dirs,
                offline,
                privacy_shield,
                proxy_port,
                &run_cmd,
            );
            println!("{} Linux Bubblewrap (bwrap) 隔离命令:", ui.brand("🧱"));
            println!("  bwrap {}", bwrap_args.join(" "));
            if is_run && apply {
                let st = Command::new("bwrap")
                    .args(&bwrap_args)
                    .status()
                    .map_err(|e| format!("执行 bwrap 失败 / bwrap spawn failed: {e}"))?;
                if !st.success() {
                    return Err(format!("bwrap exited with {st}"));
                }
            }
            Ok(())
        }
        "macos" => {
            let sb = build_macos_seatbelt_with_opts(offline, privacy_shield, proxy_port);
            if is_run && apply {
                let dir = state_dir.join("sandboxes");
                fs::create_dir_all(&dir).map_err(|e| format!("创建目录失败: {e}"))?;
                let prof = dir.join(format!("aph-{}.sb", now_s()));
                fs::write(&prof, &sb).map_err(|e| format!("写入 .sb 失败: {e}"))?;
                let run_cmd = if cmd_args.is_empty() {
                    vec!["/bin/zsh".to_string()]
                } else {
                    cmd_args
                };
                let st = Command::new("sandbox-exec")
                    .arg("-f")
                    .arg(&prof)
                    .args(&run_cmd)
                    .status()
                    .map_err(|e| format!("执行 sandbox-exec 失败: {e}"))?;
                if !st.success() {
                    return Err(format!("sandbox-exec exited with {st}"));
                }
            } else {
                println!("{} macOS Seatbelt (.sb) 最小权限策略:", ui.brand("🧱"));
                println!("{sb}");
            }
            Ok(())
        }
        other => Err(format!("不支持的 --os / Unsupported OS: {other} (windows|macos|linux)")),
    }
}

fn cmd_audit_setup(args: &[String]) -> Result<(), String> {
    let mut protect: Vec<PathBuf> = Vec::new();
    let mut os_override = current_os_name().to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--protect" if i + 1 < args.len() => {
                protect.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--os" if i + 1 < args.len() => {
                os_override = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }
    if protect.is_empty() {
        let home = env::var("HOME")
            .or_else(|_| env::var("USERPROFILE"))
            .unwrap_or_else(|_| "~".to_string());
        protect.push(PathBuf::from(home).join(".ssh"));
    }

    println!("APH 内核只读访问审计脚本（仅打印命令，需管理员/sudo 自行确认执行 / Dry-run only）:");
    match os_override.as_str() {
        "windows" => {
            println!("  # 1. 开启文件系统对象访问审计（生成 Security Event ID 4663）：");
            println!("  auditpol /set /subcategory:\"File System\" /success:enable /failure:enable");
            for p in &protect {
                println!("\n  # 2. 为敏感路径挂载 SACL 只读审计规则 ({}):", p.display());
                println!(
                    "  $acl = Get-Acl '{}'; $rule = New-Object System.Security.AccessControl.FileSystemAuditRule('Everyone','ReadData','ContainerInherit,ObjectInherit','None','Success,Failure'); $acl.AddAuditRule($rule); Set-Acl '{}' $acl",
                    p.display(),
                    p.display()
                );
            }
            println!("\n  # 3. 回查越权偷读事件：\n  aph sandbox audit-check --live");
        }
        "linux" => {
            for p in &protect {
                println!("  sudo auditctl -w '{}' -p rwa -k aph_sensitive", p.display());
            }
            println!("  # 回查越权偷读事件：\n  aph sandbox audit-check --live");
        }
        "macos" => {
            println!("  # 实时监控文件系统只读打开事件（按需过滤目标进程）：");
            println!("  sudo fs_usage -w -f filesys | grep -E 'claude|codex|cursor'");
        }
        other => return Err(format!("不支持的 --os: {other}")),
    }
    Ok(())
}

fn cmd_audit_check(args: &[String], audit_log: &Path) -> Result<(), String> {
    let mut from_file: Option<PathBuf> = None;
    let mut live = false;
    let mut protect: Vec<String> = Vec::new();
    let mut agent_filter = "all".to_string();
    let mut popup = false;
    let mut as_json = false;
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--from-file" if i + 1 < args.len() => {
                from_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--live" => {
                live = true;
                i += 1;
            }
            "--protect" if i + 1 < args.len() => {
                protect.push(args[i + 1].clone());
                i += 2;
            }
            "--agent" if i + 1 < args.len() => {
                agent_filter = args[i + 1].clone();
                i += 2;
            }
            "--popup" => {
                popup = true;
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

    if protect.is_empty() {
        protect = DEFAULT_PROTECT_MARKERS.iter().map(|s| s.to_string()).collect();
    }

    let raw = if let Some(ref f) = from_file {
        fs::read_to_string(f)
            .map_err(|e| format!("读取审计日志失败 / Failed reading {}: {e}", f.display()))?
    } else if live {
        #[cfg(windows)]
        {
            let out = Command::new("wevtutil")
                .args(["qe", "Security", "/q:*[System[(EventID=4663)]]", "/c:200", "/rd:true", "/f:xml"])
                .output()
                .map_err(|e| format!("调用 wevtutil 失败（可能需要管理员权限）: {e}"))?;
            if !out.status.success() {
                return Err("读取 Windows Security 事件日志失败，请以管理员权限运行或先用 `aph sandbox audit-setup` 开启审计。".to_string());
            }
            String::from_utf8_lossy(&out.stdout).to_string()
        }
        #[cfg(target_os = "linux")]
        {
            fs::read_to_string("/var/log/audit/audit.log")
                .map_err(|e| format!("读取 /var/log/audit/audit.log 失败（可能需要 sudo）: {e}"))?
        }
        #[cfg(target_os = "macos")]
        {
            return Err("macOS 请先捕获 `sudo fs_usage -w -f filesys` 输出到文件后用 `--from-file` 分析。".to_string());
        }
    } else {
        return Err("请指定 `--from-file <log>` 或 `--live` / Pass --from-file or --live".to_string());
    };

    let events = if raw.contains("<Event ") && raw.contains("4663") {
        parse_windows_4663_xml(&raw, &protect, &agent_filter)
    } else {
        parse_linux_auditd_log(&raw, &protect, &agent_filter)
    };

    for e in &events {
        // Strictly redacted: NEVER transmit e.object_path or e.process_name.
        let ev = RedactedSensorEvent::new(
            &e.agent,
            "host_guard",
            "sandbox",
            "deny",
            "READ-SNOOP-001",
            "credentials",
            "p0",
            octarus.as_ref().and_then(|c| c.lease_id.as_deref()),
            parse_pid_str(&e.pid),
        );
        emit_if_configured(octarus.as_ref(), &ev);
    }

    if as_json {
        let items: Vec<String> = events
            .iter()
            .map(|e| {
                format!(
                    "{{\"rule_id\":\"READ-SNOOP-001\",\"timestamp\":\"{}\",\"agent\":\"{}\",\"pid\":\"{}\",\"process\":\"{}\",\"object_path\":\"{}\",\"access\":\"{}\"}}",
                    json_escape(&e.timestamp),
                    json_escape(&e.agent),
                    json_escape(&e.pid),
                    json_escape(&e.process_name),
                    json_escape(&e.object_path),
                    json_escape(&e.access)
                )
            })
            .collect();
        println!("{{\"events\":[{}]}}", items.join(","));
        return Ok(());
    }

    let ui = TermUi::detect(false);
    println!("{} APH Read-Snoop Audit · 内核只读越权访问检查 (hits={})", ui.brand("🕵"), events.len());
    if events.is_empty() {
        println!("  {} 未发现 AI 客户端越权只读访问受保护文件的记录。", ui.green("✓"));
    } else {
        for e in &events {
            println!(
                "  [{}] READ-SNOOP-001 {} pid={} ({}) → {} [{}]",
                ui.red("HIGH"),
                e.agent,
                e.pid,
                e.process_name,
                e.object_path,
                e.access
            );
            write_snoop_audit(audit_log, e);
        }
        if popup {
            spawn_native_popup(
                "APH 只读越权访问警报",
                &format!("检测到 {} 次 AI 客户端越权读取受保护文件，请查看终端。", events.len()),
            );
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generates_valid_windows_wsb_and_linux_bwrap_and_macos_seatbelt() {
        let ws = Path::new(r"C:\proj\alpha&beta");
        let wsb = build_windows_wsb(ws, &[PathBuf::from(r"C:\ro")], true);
        assert!(wsb.contains("<Networking>Disable</Networking>"));
        assert!(wsb.contains("alpha&amp;beta"));
        assert!(wsb.contains("<ReadOnly>true</ReadOnly>"));

        let bw = build_linux_bwrap_args(Path::new("/tmp/ws"), &[PathBuf::from("/tmp/ro")], true, &["codex".into()]);
        assert!(bw.contains(&"--unshare-net".to_string()));
        assert!(bw.contains(&"--ro-bind".to_string()));
        assert!(bw.ends_with(&["--".to_string(), "codex".to_string()]));

        let sb = build_macos_seatbelt(true);
        assert!(sb.contains(".ssh"));
        assert!(sb.contains("(deny network*)"));
    }

    #[test]
    fn parses_windows_4663_and_linux_auditd_read_snoop_events() {
        let win_xml = r#"<Events><Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><EventID>4663</EventID><TimeCreated SystemTime="2026-12-29T07:00:00Z"/></System><EventData><Data Name="ProcessId">0x1024</Data><Data Name="ProcessName">C:\Users\me\AppData\Local\AnthropicClaude\claude.exe</Data><Data Name="ObjectName">C:\Users\me\.ssh\id_rsa</Data><Data Name="AccessMask">0x1</Data></EventData></Event></Events>"#;
        let prot = vec![".ssh".to_string()];
        let evs = parse_windows_4663_xml(win_xml, &prot, "all");
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].agent, "claude");
        assert!(evs[0].object_path.contains("id_rsa"));

        let linux_log = "\
type=SYSCALL msg=audit(1798500000.123:42): arch=c000003e syscall=257 success=yes pid=888 comm=\"codex\" exe=\"/usr/local/bin/codex\"\n\
type=PATH msg=audit(1798500000.123:42): item=0 name=\"/home/u/.ssh/id_ed25519\" inode=123\n";
        let levs = parse_linux_auditd_log(linux_log, &prot, "codex");
        assert_eq!(levs.len(), 1);
        assert_eq!(levs[0].pid, "888");
        assert!(levs[0].object_path.contains("id_ed25519"));
    }

    #[test]
    fn generates_privacy_shield_and_proxy_port_sandbox_configs() {
        let wsb = build_windows_wsb_with_opts(Path::new(r"C:\ws"), &[], false, true);
        assert!(wsb.contains("<AudioInput>Disable</AudioInput>"));
        assert!(wsb.contains("<VideoInput>Disable</VideoInput>"));
        assert!(wsb.contains("<ProtectedClient>Enable</ProtectedClient>"));

        let bw = build_linux_bwrap_args_with_opts(
            Path::new("/tmp/ws"),
            &[],
            false,
            true,
            Some(18080),
            &["codex".into()],
        );
        assert!(bw.contains(&"--unshare-uts".to_string()));
        assert!(bw.contains(&"/run/dbus".to_string()));
        assert!(bw.contains(&"http://127.0.0.1:18080".to_string()));

        let sb = build_macos_seatbelt_with_opts(false, true, Some(18080));
        assert!(sb.contains("com.apple.locationd"));
        assert!(sb.contains("com.apple.airportd"));
        assert!(sb.contains("(deny network-outbound)"));
        assert!(sb.contains("(allow network-outbound (remote ip \"localhost:18080\"))"));
    }
}
