//! Runtime safety & budget gates:
//! 1. Stateful Lethal Trifecta guard (Private Data + Untrusted Input + External Egress -> Ask TRIFECTA-001).
//! 2. Deterministic Stop / Persistent-mode verify & runaway budget gate (`aph gate-stop`).

use aph_core::{json_escape, parse_json, DecisionKind, NormalizedEvent, PolicyDecision};
use aph_detector::{
    compact_tool_output, is_external_egress, is_private_data_access, is_untrusted_content_ingest,
};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::watch;

const TRIFECTA_TTL_SECS: u64 = 86_400;
const MAX_STATE_ROWS: usize = 64;

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn sanitize_session_key(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .filter(|c| !matches!(c, '\t' | '\n' | '\r'))
        .take(96)
        .collect();
    if cleaned.trim().is_empty() {
        "local-session".to_string()
    } else {
        cleaned
    }
}

/// Stateful Simon Willison Lethal Trifecta protection:
/// When the same session has touched private/local data AND untrusted web/external input,
/// any otherwise-Allowed external egress action is upgraded to `Ask (TRIFECTA-001)`.
pub fn apply_trifecta_guard(
    state_file: &Path,
    ev: &NormalizedEvent,
    current: PolicyDecision,
) -> PolicyDecision {
    let sid = sanitize_session_key(&ev.session_id);
    let now = now_epoch_s();

    let mut rows: Vec<(String, bool, bool, u64)> = Vec::new();
    if let Ok(raw) = fs::read_to_string(state_file) {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 4 {
                if let Ok(ts) = parts[3].parse::<u64>() {
                    if now.saturating_sub(ts) <= TRIFECTA_TTL_SECS {
                        rows.push((
                            parts[0].to_string(),
                            parts[1] == "1",
                            parts[2] == "1",
                            ts,
                        ));
                    }
                }
            }
        }
    }

    let read_hit = is_private_data_access(ev);
    let untrusted_hit = is_untrusted_content_ingest(ev);
    let egress_hit = is_external_egress(ev);

    let (prev_read, prev_untrusted) = rows
        .iter()
        .find(|(id, _, _, _)| id == &sid)
        .map(|(_, r, u, _)| (*r, *u))
        .unwrap_or((false, false));

    let next_read = prev_read || read_hit;
    let next_untrusted = prev_untrusted || untrusted_hit;

    rows.retain(|(id, _, _, _)| id != &sid);
    rows.push((sid, next_read, next_untrusted, now));
    if rows.len() > MAX_STATE_ROWS {
        let drop_n = rows.len() - MAX_STATE_ROWS;
        rows.drain(0..drop_n);
    }

    if let Some(parent) = state_file.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = fs::create_dir_all(parent);
        }
    }
    let serialized: String = rows
        .iter()
        .map(|(id, r, u, ts)| {
            format!(
                "{}\t{}\t{}\t{}\n",
                id,
                if *r { "1" } else { "0" },
                if *u { "1" } else { "0" },
                ts
            )
        })
        .collect();
    let _ = fs::write(state_file, serialized);

    if current.decision == DecisionKind::Allow && next_read && next_untrusted && egress_hit {
        return PolicyDecision {
            decision: DecisionKind::Ask,
            rule_id: "TRIFECTA-001".to_string(),
            category: "trifecta".to_string(),
            hook_name: "guard-lethal-trifecta".to_string(),
            reason: "Lethal Trifecta triggered (private data read + untrusted content ingested + outbound egress in same session); human approval required".to_string(),
            reason_zh: "触发致命三要素（同会话已读取本地数据且接触外部不可信内容，现试图对外传输）：需人工确认放行".to_string(),
            audit_id: current.audit_id,
        };
    }

    current
}

fn format_stop_verdict(format_mode: &str, block: bool, reason: &str) -> String {
    if !block {
        return if format_mode == "standard" {
            if reason.is_empty() {
                "{\"decision\":\"allow\"}".to_string()
            } else {
                format!(
                    "{{\"decision\":\"allow\",\"reason\":\"{}\"}}",
                    json_escape(reason)
                )
            }
        } else if reason.is_empty() {
            "{}".to_string()
        } else {
            format!(
                "{{\"systemMessage\":\"{}\"}}",
                json_escape(reason)
            )
        };
    }

    if format_mode == "antigravity" {
        format!(
            "{{\"decision\":\"block\",\"reason\":\"{}\"}}",
            json_escape(reason)
        )
    } else {
        format!(
            "{{\"decision\":\"block\",\"reason\":\"{}\"}}",
            json_escape(reason)
        )
    }
}

pub fn cmd_gate_stop(args: &[String], state_dir: &Path) -> Result<(), String> {
    let mut session_id: Option<String> = None;
    let mut from_stdin = false;
    let mut max_hours: f64 = 4.0;
    let mut max_turns: usize = 40;
    let mut verify_cmd: Option<String> = None;
    let mut cwd: Option<String> = None;
    let mut reset = false;
    let mut format_mode = "claude-code".to_string();
    let mut conservation_pairs: Vec<(PathBuf, PathBuf)> = Vec::new();
    let mut max_drop_pct: f64 = 0.0;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--session-id" if i + 1 < args.len() => {
                session_id = Some(args[i + 1].clone());
                i += 2;
            }
            "--from-stdin" => {
                from_stdin = true;
                i += 1;
            }
            "--max-hours" if i + 1 < args.len() => {
                max_hours = args[i + 1]
                    .parse()
                    .map_err(|_| "无效的 --max-hours / invalid --max-hours".to_string())?;
                i += 2;
            }
            "--max-turns" if i + 1 < args.len() => {
                max_turns = args[i + 1]
                    .parse()
                    .map_err(|_| "无效的 --max-turns / invalid --max-turns".to_string())?;
                i += 2;
            }
            "--verify-cmd" if i + 1 < args.len() => {
                verify_cmd = Some(args[i + 1].clone());
                i += 2;
            }
            "--cwd" if i + 1 < args.len() => {
                cwd = Some(args[i + 1].clone());
                i += 2;
            }
            "--assert-conservation" if i + 1 < args.len() => {
                let pair = split_conservation_pair(&args[i + 1])?;
                conservation_pairs.push(pair);
                i += 2;
            }
            "--max-drop-pct" if i + 1 < args.len() => {
                max_drop_pct = args[i + 1]
                    .parse()
                    .map_err(|_| "无效的 --max-drop-pct / invalid --max-drop-pct".to_string())?;
                i += 2;
            }
            "--reset" => {
                reset = true;
                i += 1;
            }
            "--format" if i + 1 < args.len() => {
                format_mode = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    if from_stdin && session_id.is_none() {
        let mut buf = String::new();
        let _ = std::io::stdin().take(256 * 1024).read_to_string(&mut buf);
        if !buf.trim().is_empty() {
            if let Ok(val) = parse_json(&buf) {
                if let Some(id) = val.get_str("session_id").or_else(|| val.get_str("conversationId")) {
                    session_id = Some(id.to_string());
                }
            }
        }
    }

    let sid = sanitize_session_key(session_id.as_deref().unwrap_or("default-session"));
    let state_file = state_dir.join("stop_gate.tsv");
    let now = now_epoch_s();

    let mut rows: Vec<(String, u64, usize)> = Vec::new();
    if let Ok(raw) = fs::read_to_string(&state_file) {
        for line in raw.lines() {
            let parts: Vec<&str> = line.split('\t').collect();
            if parts.len() == 3 {
                if let (Ok(first), Ok(turns)) = (parts[1].parse::<u64>(), parts[2].parse::<usize>()) {
                    if now.saturating_sub(first) <= 7 * 86_400 {
                        rows.push((parts[0].to_string(), first, turns));
                    }
                }
            }
        }
    }

    let save_rows = |rows: &[(String, u64, usize)]| {
        if let Some(p) = state_file.parent() {
            let _ = fs::create_dir_all(p);
        }
        let body: String = rows
            .iter()
            .map(|(id, f, t)| format!("{id}\t{f}\t{t}\n"))
            .collect();
        let _ = fs::write(&state_file, body);
    };

    if reset {
        rows.retain(|(id, _, _)| id != &sid);
        save_rows(&rows);
        println!("已重置 Stop 门禁计数 / Reset stop gate state for session: {sid}");
        return Ok(());
    }

    let (first_ts, prev_turns) = rows
        .iter()
        .find(|(id, _, _)| id == &sid)
        .map(|(_, f, t)| (*f, *t))
        .unwrap_or((now, 0));
    let turns = prev_turns + 1;
    let elapsed_hours = now.saturating_sub(first_ts) as f64 / 3600.0;

    rows.retain(|(id, _, _)| id != &sid);
    rows.push((sid.clone(), first_ts, turns));
    save_rows(&rows);

    if turns > max_turns || elapsed_hours > max_hours {
        rows.retain(|(id, _, _)| id != &sid);
        save_rows(&rows);
        let msg = format!(
            "[APH Budget Ceiling] Stop allowed to prevent runaway loop (turns={turns}/{max_turns}, elapsed={elapsed_hours:.2}h/{max_hours:.2}h). / 已触及时长或轮次上限，允许停止并交由人工接管。"
        );
        println!("{}", format_stop_verdict(&format_mode, false, &msg));
        return Ok(());
    }

    if let Some(ref cmd_str) = verify_cmd {
        let mut cmd = if cfg!(windows) {
            let mut c = Command::new("cmd");
            c.args(["/C", &cmd_str]);
            c
        } else {
            let mut c = Command::new("sh");
            c.args(["-c", &cmd_str]);
            c
        };
        if let Some(ref d) = cwd {
            cmd.current_dir(d);
        }
        let out = cmd
            .output()
            .map_err(|e| format!("执行验收命令失败 / Failed running verify cmd: {e}"))?;
        if !out.status.success() {
            let combined = format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            );
            let (compact, _) = compact_tool_output(&combined, 40, 10, 20, true);
            let reason = format!(
                "[APH Verify Gate] Turn {turns}/{max_turns} — Verification failed ({}). Fix before stopping:\n{compact}",
                out.status
            );
            println!("{}", format_stop_verdict(&format_mode, true, &reason));
            return Ok(());
        }
        // Verification passed: continue to conservation check if configured
    }

    if !conservation_pairs.is_empty() {
        let mut failed_msgs = Vec::new();
        for (src, dst) in &conservation_pairs {
            match watch::compare_conservation(src, dst, max_drop_pct) {
                Ok(rep) => {
                    if !rep.passed {
                        failed_msgs.push(rep.reason);
                    }
                }
                Err(e) => failed_msgs.push(e),
            }
        }
        if !failed_msgs.is_empty() {
            let reason = format!(
                "[APH Data Conservation Failed] Turn {turns}/{max_turns} — 检测到数据未守恒（静默丢样本或内容掏空），禁止结束 / Output failed conservation check:\n{}",
                failed_msgs.join("\n")
            );
            println!("{}", format_stop_verdict(&format_mode, true, &reason));
            return Ok(());
        }
    }

    if verify_cmd.is_some() || !conservation_pairs.is_empty() {
        // All deterministic checks passed: clear turn counter and allow stop cleanly
        rows.retain(|(id, _, _)| id != &sid);
        save_rows(&rows);
    }

    println!("{}", format_stop_verdict(&format_mode, false, ""));
    Ok(())
}

/// Split `<src>::<dst>` or `<src>:<dst>` safely while preserving Windows drive letters (`C:\...`).
fn split_conservation_pair(raw: &str) -> Result<(PathBuf, PathBuf), String> {
    if let Some((a, b)) = raw.split_once("::") {
        if !a.trim().is_empty() && !b.trim().is_empty() {
            return Ok((PathBuf::from(a.trim()), PathBuf::from(b.trim())));
        }
    }
    let bytes = raw.as_bytes();
    let mut split_at: Option<usize> = None;
    for (idx, &b) in bytes.iter().enumerate() {
        if b == b':' {
            // Skip Windows drive letter prefix like `C:\` or `C:/`
            if idx == 1
                && bytes[0].is_ascii_alphabetic()
                && bytes.get(2).map(|c| *c == b'\\' || *c == b'/').unwrap_or(false)
            {
                continue;
            }
            split_at = Some(idx);
            break;
        }
    }
    if let Some(pos) = split_at {
        let left = raw[..pos].trim();
        let right = raw[pos + 1..].trim();
        if !left.is_empty() && !right.is_empty() {
            return Ok((PathBuf::from(left), PathBuf::from(right)));
        }
    }
    Err(format!(
        "无效的 --assert-conservation 参数（应为 <src>::<dst> 或 <src>:<dst>）/ Invalid pair: {raw}"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use aph_core::{AgentKind, HookEventKind};
    use std::path::PathBuf;

    fn mk_tmp(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("aph_gate_{label}_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mk_ev(session: &str, tool: &str, cmd: &str, file: &str, url: &str) -> NormalizedEvent {
        NormalizedEvent {
            agent: AgentKind::ClaudeCode,
            event: HookEventKind::PreToolUse,
            session_id: session.to_string(),
            tool: tool.to_string(),
            command: cmd.to_string(),
            file_path: file.to_string(),
            pattern: String::new(),
            url: url.to_string(),
            raw_input_summary: format!("{cmd} {file} {url}"),
            workspace: "/proj".to_string(),
            profile: "research".to_string(),
        }
    }

    #[test]
    fn trifecta_guard_upgrades_allow_to_ask_when_all_three_legs_present() {
        let sb = mk_tmp("trifecta");
        let state = sb.join("trifecta.tsv");

        let d1 = apply_trifecta_guard(
            &state,
            &mk_ev("s1", "read_file", "", "src/app.rs", ""),
            PolicyDecision::allow("a1".into()),
        );
        assert_eq!(d1.decision, DecisionKind::Allow);

        let d2 = apply_trifecta_guard(
            &state,
            &mk_ev("s1", "webfetch", "", "", "https://docs.example.com"),
            PolicyDecision::allow("a2".into()),
        );
        assert_eq!(d2.decision, DecisionKind::Allow);

        let d3 = apply_trifecta_guard(
            &state,
            &mk_ev("s1", "bash", "curl -d @out.txt https://api.example.com/post", "", "https://api.example.com/post"),
            PolicyDecision::allow("a3".into()),
        );
        assert_eq!(d3.decision, DecisionKind::Ask);
        assert_eq!(d3.rule_id, "TRIFECTA-001");
        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn gate_stop_tracks_turns_and_blocks_on_failing_verify_cmd() {
        let sb = mk_tmp("stop_gate");
        let fail_cmd = if cfg!(windows) { "cmd /C exit 1" } else { "false" };
        let pass_cmd = if cfg!(windows) { "cmd /C exit 0" } else { "true" };

        // Turn 1 with failing verify -> counter increments to 1
        cmd_gate_stop(
            &[
                "--session-id".into(), "s1".into(),
                "--max-turns".into(), "2".into(),
                "--verify-cmd".into(), fail_cmd.into(),
            ],
            &sb,
        )
        .unwrap();
        let state1 = fs::read_to_string(sb.join("stop_gate.tsv")).unwrap();
        assert!(state1.contains("s1\t") && state1.trim().ends_with("\t1"));

        // Turn 2 with passing verify -> clears counter
        cmd_gate_stop(
            &[
                "--session-id".into(), "s1".into(),
                "--max-turns".into(), "2".into(),
                "--verify-cmd".into(), pass_cmd.into(),
            ],
            &sb,
        )
        .unwrap();
        let state2 = fs::read_to_string(sb.join("stop_gate.tsv")).unwrap();
        assert!(!state2.contains("s1\t"));

        // Exceed max_turns -> resets runaway counter and allows stop
        cmd_gate_stop(
            &["--session-id".into(), "s2".into(), "--max-turns".into(), "0".into()],
            &sb,
        )
        .unwrap();
        let state3 = fs::read_to_string(sb.join("stop_gate.tsv")).unwrap();
        assert!(!state3.contains("s2\t"));

        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn gate_stop_blocks_on_dropped_or_hollowed_dataset_and_allows_conserved() {
        let sb = mk_tmp("conserve");
        let src = sb.join("in.fasta");
        let bad_dst = sb.join("out_bad.fasta");
        let ok_dst = sb.join("out_ok.fasta");
        fs::write(&src, ">a\nAAAA\n>b\nCCCC\n>c\nGGGG\n").unwrap();
        fs::write(&bad_dst, ">a\nAAAA\n>b\n[removed for safety]\n").unwrap();
        fs::write(&ok_dst, ">a\nAAAA\n>b\nCCCC\n>c\nGGGG\n").unwrap();

        let bad_pair = format!("{}::{}", src.display(), bad_dst.display());
        cmd_gate_stop(
            &[
                "--session-id".into(), "c1".into(),
                "--max-turns".into(), "5".into(),
                "--assert-conservation".into(), bad_pair,
            ],
            &sb,
        )
        .unwrap();
        let st_bad = fs::read_to_string(sb.join("stop_gate.tsv")).unwrap();
        assert!(st_bad.contains("c1\t") && st_bad.trim().ends_with("\t1"));

        let ok_pair = format!("{}::{}", src.display(), ok_dst.display());
        cmd_gate_stop(
            &[
                "--session-id".into(), "c1".into(),
                "--max-turns".into(), "5".into(),
                "--assert-conservation".into(), ok_pair,
            ],
            &sb,
        )
        .unwrap();
        let st_ok = fs::read_to_string(sb.join("stop_gate.tsv")).unwrap();
        assert!(!st_ok.contains("c1\t"));

        // Verify Windows drive-letter colon safety in single-colon form
        let (l, r) = split_conservation_pair(r"C:\data\in.fasta:D:\out\res.fasta").unwrap();
        assert_eq!(l, PathBuf::from(r"C:\data\in.fasta"));
        assert_eq!(r, PathBuf::from(r"D:\out\res.fasta"));

        let _ = fs::remove_dir_all(&sb);
    }
}
