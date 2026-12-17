//! Session Guard (P1): read-only, bounded inspection of local agent background activity.
//!
//! Generalizes the article's `codex-check` scripts to Codex, Claude Code and Antigravity.
//! It never calls a model, never sends data anywhere, and never stops processes.
//! Codex logs get a goal-trigger tail scan; Claude Code / Antigravity logs only report
//! recent file activity, because their session formats are not a stable public contract.

use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant, SystemTime};

const TAIL_BYTES: u64 = 2 * 1024 * 1024;
const MAX_LINE: usize = 131_072;
const MAX_FILES_PER_AGENT: usize = 30;
const MAX_WALK_ENTRIES: usize = 20_000;
const MAX_DEPTH: usize = 6;
const TIME_BUDGET: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SessionAgent {
    Codex,
    ClaudeCode,
    Antigravity,
}

impl SessionAgent {
    pub fn name(&self) -> &'static str {
        match self {
            Self::Codex => "codex",
            Self::ClaudeCode => "claude-code",
            Self::Antigravity => "antigravity",
        }
    }

    fn log_root(&self, home: &Path) -> PathBuf {
        match self {
            Self::Codex => std::env::var_os("CODEX_HOME")
                .map(PathBuf::from)
                .unwrap_or_else(|| home.join(".codex"))
                .join("sessions"),
            Self::ClaudeCode => home.join(".claude").join("projects"),
            Self::Antigravity => home.join(".gemini").join("antigravity").join("brain"),
        }
    }

    fn process_keywords(&self) -> &'static [&'static str] {
        match self {
            Self::Codex => &["codex"],
            Self::ClaudeCode => &["claude"],
            Self::Antigravity => &["antigravity"],
        }
    }

    fn scans_goal_events(&self) -> bool {
        matches!(self, Self::Codex)
    }
}

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TailStats {
    pub task_starts: usize,
    pub goal_starts: usize,
    pub completions: usize,
    pub usage_limit_hits: usize,
    pub skipped_lines: usize,
    pub tail_only: bool,
}

/// Scan the last `TAIL_BYTES` of a JSONL file for Codex lifecycle markers (text match, no full parse).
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
        let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
        if compact.contains("\"type\":\"task_started\"") {
            st.task_starts += 1;
            if compact.contains("\"turn_trigger\":\"goal\"") {
                st.goal_starts += 1;
            }
        }
        if compact.contains("\"type\":\"task_complete\"") {
            st.completions += 1;
        }
        if compact.contains("usage_limit_exceeded") {
            st.usage_limit_hits += 1;
        }
    }
    Ok(st)
}

/// Collect recently modified `.jsonl` files under `root` (bounded depth, entries and time).
pub fn recent_jsonl(root: &Path, cutoff: SystemTime, deadline: Instant) -> (Vec<(PathBuf, SystemTime, u64)>, bool) {
    let mut out = Vec::new();
    let mut partial = false;
    let mut visited = 0usize;
    let mut stack = vec![(root.to_path_buf(), 0usize)];
    while let Some((dir, depth)) = stack.pop() {
        if Instant::now() >= deadline || visited >= MAX_WALK_ENTRIES {
            partial = true;
            break;
        }
        let Ok(rd) = fs::read_dir(&dir) else { continue };
        for entry in rd.flatten() {
            visited += 1;
            let Ok(ft) = entry.file_type() else { continue };
            let p = entry.path();
            if ft.is_dir() {
                if depth < MAX_DEPTH {
                    stack.push((p, depth + 1));
                }
            } else if ft.is_file() && p.extension().map(|e| e == "jsonl").unwrap_or(false) {
                if let Ok(md) = entry.metadata() {
                    if let Ok(mt) = md.modified() {
                        if mt >= cutoff {
                            out.push((p, mt, md.len()));
                        }
                    }
                }
            }
        }
    }
    out.sort_by(|a, b| b.1.cmp(&a.1));
    if out.len() > MAX_FILES_PER_AGENT {
        out.truncate(MAX_FILES_PER_AGENT);
        partial = true;
    }
    (out, partial)
}

fn list_process_names() -> Vec<String> {
    let output = if cfg!(windows) {
        Command::new("tasklist").args(["/FO", "CSV", "/NH"]).output()
    } else {
        Command::new("ps").args(["-A", "-o", "comm="]).output()
    };
    let Ok(out) = output else { return Vec::new() };
    let text = String::from_utf8_lossy(&out.stdout);
    text.lines()
        .filter_map(|l| {
            let l = l.trim();
            if l.is_empty() {
                return None;
            }
            if cfg!(windows) {
                l.split("\",\"").next().map(|s| s.trim_matches('"').to_string())
            } else {
                Some(l.rsplit('/').next().unwrap_or(l).to_string())
            }
        })
        .collect()
}

fn age_text(mt: SystemTime) -> String {
    match SystemTime::now().duration_since(mt) {
        Ok(d) if d.as_secs() < 3600 => format!("{} min ago", d.as_secs() / 60),
        Ok(d) => format!("{:.1} h ago", d.as_secs_f64() / 3600.0),
        Err(_) => "just now".to_string(),
    }
}

pub struct AgentReport {
    pub agent: SessionAgent,
    pub processes: Vec<String>,
    pub recent_files: usize,
    pub total_bytes: u64,
    pub goal_starts: usize,
    pub usage_limit_hits: usize,
    pub partial: bool,
    pub lines: Vec<String>,
}

pub fn inspect(agent: SessionAgent, home: &Path, hours: u64, proc_names: &[String], deadline: Instant) -> AgentReport {
    let cutoff = SystemTime::now()
        .checked_sub(Duration::from_secs(hours * 3600))
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let processes: Vec<String> = proc_names
        .iter()
        .filter(|n| {
            let l = n.to_ascii_lowercase();
            agent.process_keywords().iter().any(|k| l.contains(k))
        })
        .cloned()
        .collect();

    let root = agent.log_root(home);
    let (files, mut partial) = recent_jsonl(&root, cutoff, deadline);
    let mut rep = AgentReport {
        agent,
        processes,
        recent_files: files.len(),
        total_bytes: files.iter().map(|f| f.2).sum(),
        goal_starts: 0,
        usage_limit_hits: 0,
        partial: false,
        lines: Vec::new(),
    };
    for (p, mt, size) in files.iter().take(5) {
        let name = p.file_name().map(|s| s.to_string_lossy().into_owned()).unwrap_or_default();
        let mut line = format!("{name} · {:.1} MB · {}", *size as f64 / 1_048_576.0, age_text(*mt));
        if agent.scans_goal_events() && Instant::now() < deadline {
            if let Ok(st) = scan_tail(p) {
                rep.goal_starts += st.goal_starts;
                rep.usage_limit_hits += st.usage_limit_hits;
                if st.tail_only || st.skipped_lines > 0 {
                    partial = true;
                }
                line.push_str(&format!(
                    " · starts={} goal={} done={} limit_hits={}",
                    st.task_starts, st.goal_starts, st.completions, st.usage_limit_hits
                ));
            }
        }
        rep.lines.push(line);
    }
    rep.partial = partial;
    rep
}

pub fn summary_line(r: &AgentReport) -> String {
    let mut s = format!(
        "{}: 进程/processes={} · 近期会话日志/recent logs={} ({:.1} MB)",
        r.agent.name(),
        r.processes.len(),
        r.recent_files,
        r.total_bytes as f64 / 1_048_576.0
    );
    if r.agent.scans_goal_events() {
        s.push_str(&format!(" · goal 触发/goal starts={} · 额度超限/limit hits={}", r.goal_starts, r.usage_limit_hits));
    }
    s
}

pub fn run(args: &[String], home: &Path) -> Result<(), String> {
    if let Some(sub) = args.first().map(|s| s.as_str()) {
        if matches!(
            sub,
            "scan" | "leaks" | "audit-leaks" | "backup" | "clean" | "restore" | "help" | "--help" | "-h"
        ) {
            return crate::session_maint::run_subcommand(sub, &args[1..], home);
        }
    }
    let mut agents = vec![SessionAgent::Codex, SessionAgent::ClaudeCode, SessionAgent::Antigravity];
    let mut hours: u64 = 48;
    let mut format = "text".to_string();
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                agents = match args[i + 1].as_str() {
                    "all" => agents,
                    "codex" => vec![SessionAgent::Codex],
                    "claude" | "claude-code" => vec![SessionAgent::ClaudeCode],
                    "antigravity" | "agy" => vec![SessionAgent::Antigravity],
                    other => return Err(format!("不支持的 Agent / Unsupported agent: {other}")),
                };
                i += 2;
            }
            "--hours" if i + 1 < args.len() => {
                hours = args[i + 1].parse().map_err(|_| "无效的 --hours / invalid --hours".to_string())?;
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                format = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let deadline = Instant::now() + TIME_BUDGET;
    let procs = list_process_names();
    let reports: Vec<AgentReport> = agents.iter().map(|a| inspect(*a, home, hours, &procs, deadline)).collect();
    let any_partial = reports.iter().any(|r| r.partial);

    if format == "antigravity" {
        // Antigravity SessionStart contract: {"injectSteps":[{"systemMessage":{"systemMessage":"..."}}]}
        let mut msg = String::from("APH Session Guard（只读巡检）: ");
        msg.push_str(&reports.iter().map(summary_line).collect::<Vec<_>>().join(" | "));
        if any_partial {
            msg.push_str(" | 部分扫描 / partial scan");
        }
        println!(
            "{{\"injectSteps\":[{{\"systemMessage\":{{\"systemMessage\":\"{}\"}}}}]}}",
            aph_core::json_escape(&msg)
        );
        return Ok(());
    }

    println!("APH Session Guard / 后台会话巡检（只读，最近 {hours} 小时）");
    for r in &reports {
        println!("  {}", summary_line(r));
        let mut uniq: Vec<(String, usize)> = Vec::new();
        for p in &r.processes {
            match uniq.iter_mut().find(|(n, _)| n == p) {
                Some(entry) => entry.1 += 1,
                None => uniq.push((p.clone(), 1)),
            }
        }
        for (name, count) in uniq {
            println!("      进程 / process: {name} ×{count}");
        }
        for l in &r.lines {
            println!("      {l}");
        }
    }
    if any_partial {
        println!("  警告 / Warning: 部分扫描，可能遗漏事件 / PARTIAL scan: events may be missed.");
    }
    println!("  说明 / Note: 日志活动不等于实时任务状态；Claude Code 与 Antigravity 仅统计文件活动；不覆盖云端任务。请在客户端核对活跃 Goal。");
    println!("  Log activity is not live task state; cloud tasks are not covered. Check active Goals in each app.");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    fn tmp_file(name: &str, body: &str) -> PathBuf {
        let p = std::env::temp_dir().join(name);
        let mut f = File::create(&p).expect("create");
        f.write_all(body.as_bytes()).expect("write");
        p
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
        let (files, _) = recent_jsonl(&root, cutoff, Instant::now() + Duration::from_secs(5));
        let _ = fs::remove_dir_all(&root);
        assert_eq!(files.len(), 1);
        assert!(files[0].0.ends_with("rollout-a.jsonl"));
    }
}
