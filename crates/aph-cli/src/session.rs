//! Read-only session snapshots. Processes are identified by executable name only.
//! Only Codex JSONL tails are read for goal events. Other files provide metadata.
use crate::session_maint::{self as sources, SourceDef};
use crate::terminal::{Progress, TermUi};
use aph_core::{json_escape, AgentKind};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const TAIL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE: usize = 131_072;
const MAX_FILES_PER_AGENT: usize = 30;
const MAX_WALK_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 6;
const TIME_BUDGET: Duration = Duration::from_secs(20);

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TailStats {
    pub task_starts: usize,
    pub goal_starts: usize,
    pub completions: usize,
    pub usage_limit_hits: usize,
    pub skipped_lines: usize,
    pub tail_only: bool,
}

/// Scan the last `TAIL_BYTES` of a JSONL file for Codex lifecycle markers.
pub fn scan_tail(path: &Path) -> std::io::Result<TailStats> {
    let mut f = File::open(path)?;
    let len = f.metadata()?.len();
    let n = len.min(TAIL_BYTES);
    let offset = len - n;
    f.seek(SeekFrom::Start(offset))?;
    let mut buf = Vec::with_capacity(n as usize);
    f.take(n).read_to_end(&mut buf)?;
    let text = String::from_utf8_lossy(&buf);

    let mut st = TailStats {
        tail_only: offset > 0,
        ..TailStats::default()
    };
    for (i, line) in text.split('\n').enumerate() {
        if i == 0 && offset > 0 {
            continue; // first line may be cut mid-record
        }
        if line.len() > MAX_LINE {
            st.skipped_lines += 1;
            continue;
        }
        // A transcript may quote these strings in prompts, code and tool
        // results. Only count actual lifecycle fields, never message text.
        if !["task_started", "task_complete", "usage_limit_exceeded"]
            .iter()
            .any(|key| line.contains(key))
        {
            continue;
        }
        let Ok(event) = aph_core::parse_json(line) else {
            st.skipped_lines += 1;
            continue;
        };
        let payload = event.get("payload").unwrap_or(&event);
        match payload.get_str("type") {
            Some("task_started") => {
                st.task_starts += 1;
                let attribution = payload.get("turn_attribution").unwrap_or(payload);
                if attribution.get_str("turn_trigger") == Some("goal") {
                    st.goal_starts += 1;
                }
            }
            Some("task_complete") => st.completions += 1,
            _ => {}
        }
        let error = payload.get("error").unwrap_or(payload);
        if ["codex_error_info", "code", "type"]
            .iter()
            .any(|key| error.get_str(key) == Some("usage_limit_exceeded"))
            || payload.get_str("error") == Some("usage_limit_exceeded")
        {
            st.usage_limit_hits += 1;
        }
    }
    Ok(st)
}

/// Read names only. In particular, never treat a generic Node/Python host
/// as proof that a specific CLI is running.
fn process_agent(raw: &str) -> String {
    let base = raw
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw)
        .trim()
        .to_ascii_lowercase();
    let base = base.strip_suffix(".exe").unwrap_or(&base);
    let name = match base {
        "trae cn" => "trae-cn",
        "trae solo" => "trae-solo",
        "qoder cn" => "qoder-cn",
        "cursor - insiders" => "cursor",
        "agent orchestrator" | "agent-orchestrator-win32-x64" => "agent-orchestrator",
        "openclaw-gateway" => "openclaw",
        "opencode desktop" | "opencode cli" | "opencode-cli" => "opencode",
        "claude code" => "claude-code",
        // These short CLI filter aliases are not distinctive executable names.
        "wb" | "cb" | "cw" | "roo" | "omni" => return String::new(),
        other => other,
    };
    sources::canonical_agent(name)
}

fn process_counts() -> Option<BTreeMap<String, usize>> {
    let out = if cfg!(windows) {
        Command::new("tasklist")
            .args(["/FO", "CSV", "/NH"])
            .output()
    } else {
        Command::new("ps").args(["-A", "-o", "comm="]).output()
    }
    .ok()?;
    if !out.status.success() {
        return None;
    }
    let mut counts = BTreeMap::new();
    for line in String::from_utf8_lossy(&out.stdout).lines() {
        let raw = if cfg!(windows) {
            line.trim().split("\",\"").next()?.trim_matches('"')
        } else {
            line.trim()
        };
        *counts.entry(process_agent(raw)).or_insert(0) += 1;
    }
    Some(counts)
}

#[derive(Debug, Default, PartialEq, Eq)]
struct Report {
    agent: String,
    processes: Option<usize>,
    roots: usize,
    recent_files: usize,
    total_bytes: u64,
    goal_starts: usize,
    usage_limit_hits: usize,
    partial: bool,
    latest: Option<SystemTime>,
}

impl Report {
    fn active(&self) -> bool {
        self.processes.unwrap_or_default() > 0 || self.recent_files > 0
    }

    fn status(&self, ui: TermUi) -> String {
        if self.processes.unwrap_or_default() > 0 {
            ui.green("发现进程")
        } else if self.recent_files > 0 {
            ui.cyan("近期写入")
        } else if self.partial {
            ui.amber("巡检受限")
        } else if self.roots > 0 {
            "暂无更新".into()
        } else {
            ui.dim("暂无记录")
        }
    }

    fn json(&self) -> String {
        let processes = self
            .processes
            .map_or_else(|| "null".into(), |n| n.to_string());
        let latest = self
            .latest
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map_or_else(|| "null".into(), |t| t.as_secs().to_string());
        let goals = if self.agent == "codex" {
            format!(
                ",\"goal_starts\":{},\"usage_limit_hits\":{}",
                self.goal_starts, self.usage_limit_hits
            )
        } else {
            String::new()
        };
        format!("{{\"agent\":\"{}\",\"processes\":{processes},\"roots\":{},\"recent_files\":{},\"total_bytes\":{},\"latest_epoch_s\":{latest},\"partial\":{}{goals}}}",
            json_escape(&self.agent), self.roots, self.recent_files, self.total_bytes, self.partial)
    }

    fn summary(&self) -> String {
        let processes = self.processes.map_or_else(|| "?".into(), |n| n.to_string());
        let mut line = format!(
            "{:<19} 进程 {:>2}  日志 {:>2}  {:>10}",
            printable(&self.agent),
            processes,
            self.recent_files,
            sources::fmt_bytes(self.total_bytes)
        );
        if let Some(latest) = self.latest {
            let age = latest.elapsed().unwrap_or_default().as_secs();
            line.push_str(&match age {
                0..=59 => "  刚刚".into(),
                60..=3599 => format!("  {} 分钟前", age / 60),
                _ => format!("  {} 小时前", age / 3600),
            });
        }
        if self.agent == "codex" {
            line.push_str(&format!(
                "  Goal {}  超限 {}",
                self.goal_starts, self.usage_limit_hits
            ));
        }
        if self.partial {
            line.push_str("  [部分结果]");
        }
        line
    }
}

fn printable(name: &str) -> String {
    name.chars().filter(|c| !c.is_control()).collect()
}

fn inspect(
    name: &str,
    roots: &[SourceDef],
    processes: Option<usize>,
    cutoff: SystemTime,
    deadline: Instant,
) -> Report {
    let mut report = Report {
        agent: name.to_owned(),
        processes,
        ..Report::default()
    };
    let mut files = BTreeMap::new();
    let mut remaining = MAX_WALK_ENTRIES;
    let defaults = sources::default_extensions();
    let mut seen = BTreeSet::new();
    for src in roots {
        if Instant::now() >= deadline {
            report.partial = true;
            break;
        }
        match fs::symlink_metadata(&src.root) {
            Ok(md) if sources::is_link(&md) => {
                report.partial = true;
                continue;
            }
            Ok(md) if !md.is_dir() => continue,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(_) => {
                report.partial = true;
                continue;
            }
            _ => {}
        }
        if !seen.insert(fs::canonicalize(&src.root).unwrap_or_else(|_| src.root.clone())) {
            continue;
        }
        report.roots += 1;
        let exts = src.extensions.as_deref().unwrap_or(&defaults);
        report.partial |= sources::walk(
            src,
            Some(exts),
            &mut remaining,
            Some(deadline),
            MAX_DEPTH,
            |p, mt, len| {
                if mt >= cutoff {
                    files.insert(p, (mt, len));
                }
            },
        );
    }
    let mut recent: Vec<_> = files.into_iter().collect();
    recent.sort_by_key(|(_, (mt, _))| std::cmp::Reverse(*mt));
    report.partial |= recent.len() > MAX_FILES_PER_AGENT;
    recent.truncate(MAX_FILES_PER_AGENT);
    report.recent_files = recent.len();
    report.latest = recent.first().map(|(_, (mt, _))| *mt);
    report.total_bytes = recent
        .iter()
        .fold(0u64, |sum, (_, (_, n))| sum.saturating_add(*n));
    if name == "codex" {
        for (p, _) in recent
            .iter()
            .filter(|(p, _)| p.extension().is_some_and(|e| e == "jsonl"))
            .take(5)
        {
            if Instant::now() >= deadline {
                report.partial = true;
                break;
            }
            match scan_tail(p) {
                Ok(st) => {
                    report.goal_starts += st.goal_starts;
                    report.usage_limit_hits += st.usage_limit_hits;
                    report.partial |= st.tail_only || st.skipped_lines > 0;
                }
                Err(_) => report.partial = true,
            }
        }
    }
    report
}

#[derive(Default)]
struct Options {
    selected: BTreeSet<String>,
    submodules: Option<PathBuf>,
    list: bool,
    plain: bool,
    hours: u64,
    format: String,
    interval: Option<u64>,
    count: Option<u64>,
}

impl Options {
    fn parse(args: &[String]) -> Result<Self, String> {
        let mut opts = Self {
            hours: 48,
            format: "text".into(),
            ..Self::default()
        };
        let mut iter = args.iter();
        while let Some(arg) = iter.next() {
            let mut value = || {
                iter.next()
                    .filter(|s| !s.trim().is_empty() && !s.starts_with("--"))
                    .ok_or_else(|| format!("{arg} 缺少参数。请查看 aph session --help"))
            };
            match arg.as_str() {
                "--agent" => {
                    for token in value()?.split(',') {
                        let name = sources::canonical_agent(token);
                        if name.is_empty() {
                            return Err("请用逗号分隔工具名，例如 cursor,orca".into());
                        }
                        if name == "all" {
                            opts.selected.clear();
                        } else {
                            opts.selected.insert(name);
                        }
                    }
                }
                "--hours" => {
                    opts.hours = value()?
                        .parse::<u64>()
                        .ok()
                        .filter(|h| *h > 0 && h.checked_mul(3600).is_some())
                        .ok_or("--hours 需要有效的正整数")?
                }
                "--watch" => {
                    opts.interval = Some(
                        value()?
                            .parse::<u64>()
                            .ok()
                            .filter(|v| (1..=86400).contains(v))
                            .ok_or("--watch 需要 1 至 86400 秒，例如 --watch 5")?,
                    )
                }
                "--count" => {
                    opts.count = Some(
                        value()?
                            .parse::<u64>()
                            .ok()
                            .filter(|n| *n > 0)
                            .ok_or("--count 需要正整数")?,
                    )
                }
                "--submodules" => opts.submodules = Some(PathBuf::from(value()?)),
                "--list" => opts.list = true,
                "--no-color" => opts.plain = true,
                "--format" => opts.format = value()?.to_ascii_lowercase(),
                _ => {
                    return Err(format!(
                        "无法识别参数 {}。请查看 aph session --help",
                        printable(arg)
                    ))
                }
            }
        }
        if !matches!(opts.format.as_str(), "text" | "json" | "antigravity") {
            return Err("请选择 --format text、json 或 antigravity".into());
        }
        if opts.count.is_some() && opts.interval.is_none() {
            return Err("--count 用于限制刷新次数，例如 --watch 5 --count 3".into());
        }
        if (opts.interval.is_some() && (opts.list || opts.format == "antigravity"))
            || (opts.list && opts.format == "antigravity")
        {
            return Err("--list、--watch 和 --format antigravity 请分别使用".into());
        }
        Ok(opts)
    }
}

// A checkout is a selection hint, never a session source. Read just one
// directory level, ignoring unknown repositories and all files.
fn submodule_names(dir: &Path) -> Result<BTreeSet<String>, String> {
    let mut names = BTreeSet::new();
    let entries =
        fs::read_dir(dir).map_err(|e| format!("无法列出子模块目录 {} ({e})", dir.display()))?;
    for entry in entries {
        let e = entry.map_err(|err| err.to_string())?;
        if e.file_type().map_err(|err| err.to_string())?.is_dir() {
            let label = e.file_name();
            if !label.to_string_lossy().starts_with('.') {
                names.insert(sources::canonical_agent(&label.to_string_lossy()));
            }
        }
    }
    Ok(names)
}

fn catalog(home: &Path, opts: &Options) -> Result<BTreeMap<String, Vec<SourceDef>>, String> {
    let mut all: BTreeMap<String, Vec<SourceDef>> = AgentKind::ALL
        .iter()
        .map(|a| (a.as_str().to_owned(), Vec::new()))
        .collect();
    for src in sources::observation_sources(home)? {
        all.entry(src.agent.clone()).or_default().push(src);
    }
    if let Some(dir) = &opts.submodules {
        let names = submodule_names(dir)?;
        all.retain(|name, _| names.contains(name));
    }
    for name in &opts.selected {
        if !all.contains_key(name) {
            return Err(format!(
                "当前范围没有 {}。请用 aph session --list 核对工具名和子模块筛选条件。",
                printable(name)
            ));
        }
    }
    if !opts.selected.is_empty() {
        all.retain(|n, _| opts.selected.contains(n));
    }
    if all.is_empty() {
        return Err("没有匹配的工具，请确认 --submodules 指向子模块的上一级目录。".into());
    }
    Ok(all)
}

fn show_list(tools: &BTreeMap<String, Vec<SourceDef>>, json: bool) {
    if json {
        let entries = tools
            .iter()
            .map(|(name, dirs)| {
                format!(
                    "{{\"agent\":\"{}\",\"log_sources\":{}}}",
                    json_escape(name),
                    !dirs.is_empty()
                )
            })
            .collect::<Vec<_>>();
        println!("[{}]", entries.join(","));
        return;
    }
    println!("APH  ·  可巡检的工具  /  {} tools", tools.len());
    for (name, dirs) in tools {
        let scope = if dirs.is_empty() {
            "进程名"
        } else {
            "进程名 + 日志目录"
        };
        println!("  {:<24} {scope}", printable(name));
    }
    println!("这里列出支持范围。运行 aph session 查看本机活动。");
}

fn snapshot(
    opts: &Options,
    tools: &BTreeMap<String, Vec<SourceDef>>,
    ui: TermUi,
) -> (SystemTime, Vec<Report>) {
    let now = SystemTime::now();
    let cutoff = now
        .checked_sub(Duration::from_secs(opts.hours * 3600))
        .unwrap_or(UNIX_EPOCH);
    let deadline = Instant::now() + TIME_BUDGET;
    let mut progress = Progress::new(ui, "巡检工具", tools.len());
    let counts = process_counts();
    let mut reports = Vec::new();
    for (name, roots) in tools {
        let count = counts
            .as_ref()
            .map(|map| map.get(name).copied().unwrap_or(0));
        reports.push(inspect(name, roots, count, cutoff, deadline));
        progress.show(reports.len());
    }
    (now, reports)
}

fn display(opts: &Options, now: SystemTime, reports: &[Report], ui: TermUi, round: u64) {
    let unknown = reports.iter().any(|r| r.processes.is_none());
    let partial = unknown || reports.iter().any(|r| r.partial);
    if opts.format == "json" {
        let entries = reports
            .iter()
            .map(Report::json)
            .collect::<Vec<_>>()
            .join(",");
        let ts = now.duration_since(UNIX_EPOCH).unwrap_or_default().as_secs();
        println!(
            "{{\"ts_epoch_s\":{ts},\"hours\":{},\"partial\":{partial},\"agents\":[{entries}]}}",
            opts.hours
        );
        return;
    }
    let visible: Vec<_> = reports
        .iter()
        .filter(|r| !opts.selected.is_empty() || r.active() || r.roots > 0 || r.partial)
        .collect();
    if opts.format == "antigravity" {
        let mut msg = String::from("APH Session Guard（只读巡检） ");
        if visible.is_empty() {
            msg.push_str("未发现活动记录");
        }
        msg.push_str(
            &visible
                .iter()
                .map(|r| r.summary())
                .collect::<Vec<_>>()
                .join(" | "),
        );
        if partial {
            msg.push_str(" | 部分扫描 / partial scan");
        }
        println!(
            "{{\"injectSteps\":[{{\"systemMessage\":{{\"systemMessage\":\"{}\"}}}}]}}",
            json_escape(&msg)
        );
        return;
    }

    let active = reports.iter().filter(|r| r.active()).count();
    println!(
        "{}  只读巡检  ·  近 {} 小时  ·  {} / {} 个工具有活动迹象  ·  第 {round} 轮",
        ui.brand("APH"),
        opts.hours,
        active,
        reports.len()
    );
    for r in visible {
        println!("  {}  {}", r.status(ui), r.summary());
    }
    if unknown {
        println!("{}", ui.amber("  无法读取系统进程列表，? 表示进程数未知。"));
    }
    if reports.iter().any(|r| r.partial) {
        println!("{}",ui.amber("  部分结果 · 单工具最多展示最近 30 份日志。也可能达到遍历或读取上限，或目录不可读。"));
    }
    if active == 0 {
        println!("  暂无匹配活动。可用 aph session --list 检查工具名，或在 ~/.aph/session-sources.toml 指定日志目录。");
    }
    println!(
        "  {}",
        ui.dim("进程与日志仅供参考。请在客户端核对任务状态，云端任务不在巡检范围内。")
    );
}

pub fn run(args: &[String], home: &Path) -> Result<(), String> {
    if let Some(sub) = args.first().map(String::as_str) {
        if matches!(
            sub,
            "scan"
                | "leaks"
                | "audit-leaks"
                | "backup"
                | "clean"
                | "restore"
                | "help"
                | "--help"
                | "-h"
        ) {
            return sources::run_subcommand(sub, &args[1..], home);
        }
    }
    let opts = Options::parse(args)?;
    let tools = catalog(home, &opts)?;
    if opts.list {
        show_list(&tools, opts.format == "json");
        return Ok(());
    }
    let ui = TermUi::interactive(opts.plain || opts.format != "text");
    let mut previous = Vec::new();
    for round in 1..=opts.count.unwrap_or(u64::MAX) {
        let (now, reports) = snapshot(&opts, &tools, ui);
        // Keep unchanged snapshots out of interactive scrollback. Pipes and
        // machine protocols still get one complete snapshot per iteration.
        if !ui.is_tty || reports != previous || opts.count == Some(round) {
            display(&opts, now, &reports, ui, round);
        }
        previous = reports;
        let Some(interval) = opts.interval else { break };
        if opts.count == Some(round) {
            break;
        }
        io::stdout().flush().map_err(|e| e.to_string())?;
        if ui.is_tty {
            for remaining in (1..=interval).rev() {
                eprint!(
                    "\r\x1b[2K  {} 秒后刷新  ·  已巡检 {round} 轮  ·  Ctrl+C 停止",
                    ui.cyan(&remaining.to_string())
                );
                std::thread::sleep(Duration::from_secs(1));
            }
            ui.clear_line();
        } else {
            std::thread::sleep(Duration::from_secs(interval));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn aliases_are_shared_and_process_matches_are_exact() {
        for agent in AgentKind::ALL {
            assert_eq!(AgentKind::parse(agent.as_str()).unwrap(), *agent);
        }
        for (raw, expected) in [
            ("Cursor.EXE", "cursor"),
            ("Trae CN.exe", "trae"),
            ("qodor", "qoder"),
            ("QoderCLI.exe", "qoder"),
            ("Orca.exe", "orca"),
            ("/bin/codew", "codewhale"),
            ("dsh.exe", "deepseek-harness"),
            ("OpenCode Desktop.exe", "opencode"),
            ("forge", "forgecode"),
            ("teamai", "teamai-cli"),
        ] {
            assert_eq!(process_agent(raw), expected);
        }
        for raw in ["cursor-helper-unrelated.exe", "precursor", "node", "python"] {
            assert_ne!(process_agent(raw), "cursor");
        }
    }

    #[test]
    fn rejects_invalid_polling_and_formats() {
        for args in [
            vec!["--hours", "18446744073709551615"],
            vec!["--format", "bad"],
            vec!["--watch", "0"],
            vec!["--count", "2"],
            vec!["--watch", "1", "--list"],
            vec!["--watch", "5", "--format", "antigravity"],
            vec!["--agent", "cursor,"],
        ] {
            assert!(
                Options::parse(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()).is_err()
            );
        }
    }

    #[test]
    fn submodules_select_without_scanning_repositories() {
        let root = std::env::temp_dir().join(format!("aph-repos-{}", std::process::id()));
        let repos = root.join("submodules");
        for name in [
            "CodeWhale",
            "DeepSeek-TUI",
            "orca",
            "unknown-project",
            ".claude",
        ] {
            fs::create_dir_all(repos.join(name)).unwrap();
            fs::write(repos.join(name).join("source.log"), "private").unwrap();
        }
        let opts = Options {
            submodules: Some(repos),
            ..Options::default()
        };
        let tools = catalog(&root, &opts).unwrap();
        assert_eq!(
            tools.keys().map(String::as_str).collect::<Vec<_>>(),
            ["codewhale", "orca"]
        );
        let report = inspect(
            "orca",
            &tools["orca"],
            Some(0),
            UNIX_EPOCH,
            Instant::now() + TIME_BUDGET,
        );
        assert_eq!(report.recent_files, 0);
    }

    #[test]
    fn snapshot_is_bounded_private_and_separate_from_codex_events() {
        let root = std::env::temp_dir().join(format!("aph-snapshot-{}", std::process::id()));
        let tools = catalog(&root, &Options::default()).unwrap();
        let path = root.join(".cursor/projects/example/agent-transcripts");
        fs::create_dir_all(&path).unwrap();
        fs::write(path.parent().unwrap().join("ignore.json"), "{}").unwrap();
        fs::write(
            path.join("private.jsonl"),
            r#"{"type":"task_started","turn_trigger":"goal"}"#,
        )
        .unwrap();
        let snapshot = || {
            inspect(
                "cursor",
                &tools["cursor"],
                Some(1),
                UNIX_EPOCH,
                Instant::now() + TIME_BUDGET,
            )
        };
        let r = snapshot();
        assert_eq!(r.recent_files, 1);
        assert_eq!(r.goal_starts, 0);
        assert!(!r.json().contains("private"));
        assert!(aph_core::parse_json(&r.json()).is_ok());
        for n in 0..MAX_FILES_PER_AGENT {
            fs::write(path.join(format!("{n}.jsonl")), "{}").unwrap();
        }
        let r = snapshot();
        assert!(r.partial);
        assert_eq!(r.recent_files, MAX_FILES_PER_AGENT);
        assert!(inspect("cursor", &tools["cursor"], None, UNIX_EPOCH, Instant::now()).partial);
    }

    fn tmp_file(name: &str, body: &str) -> PathBuf {
        let p = std::env::temp_dir().join(name);
        let mut f = File::create(&p).expect("create");
        f.write_all(body.as_bytes()).expect("write");
        p
    }

    #[test]
    fn ignores_markers_in_messages_and_nested_examples() {
        let p = tmp_file(
            "aph_session_examples.jsonl",
            r#"{"payload":{"type":"message","text":"usage_limit_exceeded","sample":{"type":"task_started","turn_trigger":"goal"}}}
{"payload":{"type":"error","codex_error_info":"usage_limit_exceeded"}}"#,
        );
        let stats = scan_tail(&p).unwrap();
        assert_eq!(stats.goal_starts, 0);
        assert_eq!(stats.usage_limit_hits, 1);
    }

    #[test]
    fn counts_goal_triggers_and_limit_hits() {
        let body = concat!(
            "{\"payload\":{\"type\":\"task_started\",\"turn_attribution\":{\"turn_trigger\":\"goal\"}}}\n",
            "{\"payload\":{\"type\":\"task_complete\"}}\n",
            "{\"payload\":{\"type\": \"task_started\", \"turn_attribution\": {\"turn_trigger\": \"goal\"}}}\n",
            "{\"payload\":{\"type\":\"task_complete\",\"error\":{\"codex_error_info\":\"usage_limit_exceeded\"}}}\n",
            "{\"payload\":{\"type\":\"task_started\",\"turn_attribution\":{\"turn_trigger\":\"user\"}}}\n"
        );
        let p = tmp_file("aph_session_tail_test.jsonl", body);
        let st = scan_tail(&p).expect("scan");
        let _ = fs::remove_file(&p);
        assert_eq!(st.task_starts, 3);
        assert_eq!(st.goal_starts, 2);
        assert_eq!(st.completions, 2);
        assert_eq!(st.usage_limit_hits, 1);
        assert!(!st.tail_only);
    }

    #[test]
    fn finds_recent_jsonl_files_only() {
        let root = std::env::temp_dir().join("aph_session_walk_test");
        let nested = root.join("2026").join("12").join("17");
        fs::create_dir_all(&nested).expect("mkdir");
        tmp_file("aph_ignore.txt", "x");
        File::create(nested.join("rollout-a.jsonl")).expect("jsonl");
        File::create(nested.join("notes.txt")).expect("txt");
        let cutoff = SystemTime::now() - Duration::from_secs(3600);
        let report = inspect(
            "codex",
            &[SourceDef {
                agent: "codex".into(),
                root: root.clone(),
                extensions: Some(vec!["jsonl".into()]),
            }],
            Some(0),
            cutoff,
            Instant::now() + Duration::from_secs(5),
        );
        let _ = fs::remove_dir_all(&root);
        assert_eq!(report.recent_files, 1);
    }
}
