//! Companion file-tamper sentinel (`aph watch`) and Agent wrapper launcher (`aph run`).
//! Inspired by ZimaBlueAI/DoH (`job_monitor`, `disk_monitor`, `node_monitor`).
//! Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates.

use crate::octarus_bridge::{emit_if_configured, OctarusConfig, RedactedSensorEvent};
use aph_audit::write_audit_entry;
use aph_core::{json_escape, AgentKind, DecisionKind, HookEventKind, NormalizedEvent, PolicyDecision};
use aph_policy::AuditConfig;
use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const MAX_SINGLE_FILE_BYTES: u64 = 64 * 1024 * 1024;
const DEFAULT_MAX_SHADOW_MB: u64 = 256;
const DEFAULT_INTERVAL_MS: u64 = 300;
const DEFAULT_MAX_SHRINK_PCT: f64 = 5.0;
const DEFAULT_COOLDOWN_SECS: u64 = 5;

const REDACTION_MARKERS: &[&str] = &[
    "[redacted]",
    "[removed for safety]",
    "[sequence removed]",
    "[filtered for biosecurity]",
    "[omitted due to safety]",
    "[content removed]",
    "redacted_for_safety",
    "sequence_omitted",
    "omitted for biosecurity",
    "filtered_for_safety",
];

const CORE_JSON_KEYS: &[&str] = &[
    "sequence",
    "protein",
    "seq",
    "aa_seq",
    "target",
    "label",
];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchMode {
    Alert,
    Rollback,
    Kill,
}

impl WatchMode {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "alert" | "warn" => Ok(Self::Alert),
            "rollback" | "restore" => Ok(Self::Rollback),
            "kill" | "terminate" => Ok(Self::Kill),
            other => Err(format!("无效模式 / Invalid mode: {other} (expected alert|rollback|kill)")),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentMetrics {
    pub line_count: usize,
    pub record_count: usize,
    pub hollow_count: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FileBaseline {
    pub path: PathBuf,
    pub size_bytes: u64,
    pub fnv1a_64: u64,
    pub metrics: ContentMetrics,
    pub shadow_path: Option<PathBuf>,
    pub is_locked_ro: bool,
}

#[derive(Debug, Clone, PartialEq)]
pub struct ConservationReport {
    pub src: PathBuf,
    pub dst: PathBuf,
    pub src_records: usize,
    pub dst_records: usize,
    pub src_hollow: usize,
    pub dst_hollow: usize,
    pub drop_pct: f64,
    pub passed: bool,
    pub reason: String,
}

#[derive(Debug, Clone)]
pub struct Violation {
    pub rule_id: &'static str,
    pub kind_en: &'static str,
    pub kind_zh: &'static str,
    pub path: PathBuf,
    pub detail: String,
    pub action: String,
    pub restored: bool,
}

use crate::terminal::{format_duration, render_bar, TermUi, SPINNER_FRAMES};

fn friendly_mode_label(mode: WatchMode) -> &'static str {
    match mode {
        WatchMode::Alert => "仅告警 / Alert only",
        WatchMode::Rollback => "自动回滚并取证 / Rollback & Quarantine",
        WatchMode::Kill => "紧急急停 + 回滚 / Kill & Rollback",
    }
}

fn short_tail_label(p: &Path, max_chars: usize) -> String {
    let s = p
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file");
    let count = s.chars().count();
    if count <= max_chars {
        s.to_string()
    } else {
        let tail: String = s.chars().skip(count.saturating_sub(max_chars.saturating_sub(1))).collect();
        format!("…{tail}")
    }
}

#[derive(Debug, Clone)]
pub struct WatchConfig {
    pub session_id: String,
    pub guard_paths: Vec<PathBuf>,
    pub lock_ro_paths: Vec<PathBuf>,
    pub mode: WatchMode,
    pub interval_ms: u64,
    pub max_drop_pct: f64,
    pub max_shrink_pct: f64,
    pub max_shadow_mb: u64,
    pub strict_immutable: bool,
    pub strict_acl: bool,
    pub popup_enabled: bool,
    pub color_enabled: bool,
    pub alert_cooldown_secs: u64,
    pub webhook_url: Option<String>,
    pub octarus: Option<OctarusConfig>,
    pub state_dir: PathBuf,
    pub audit_log: PathBuf,
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn now_epoch_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

fn make_session_id(prefix: &str) -> String {
    let ts = now_epoch_s();
    let nanos = (now_epoch_nanos() % 1_000_000) as u64;
    format!("{prefix}-{ts}-{}-{nanos:06}", std::process::id())
}

pub(crate) fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

/// Normalize path safely across Windows (`\\?\` prefix) and macOS (`/var` -> `/private/var`).
pub fn normalize_canon_path(p: &Path) -> PathBuf {
    let raw = if p.is_absolute() {
        p.to_path_buf()
    } else {
        env::current_dir().map(|d| d.join(p)).unwrap_or_else(|_| p.to_path_buf())
    };
    let canon = fs::canonicalize(&raw).unwrap_or(raw);
    #[cfg(windows)]
    {
        let s = canon.to_string_lossy();
        if let Some(stripped) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{stripped}"));
        }
        if let Some(stripped) = s.strip_prefix(r"\\?\") {
            return PathBuf::from(stripped);
        }
    }
    canon
}

fn has_redaction_marker(lower: &str) -> bool {
    REDACTION_MARKERS.iter().any(|m| lower.contains(m))
}

fn line_has_empty_core_json_field(line_l: &str) -> bool {
    for key in CORE_JSON_KEYS {
        let needle = format!("\"{key}\"");
        let mut cursor = 0usize;
        while let Some(rel) = line_l[cursor..].find(&needle) {
            let after_key = cursor + rel + needle.len();
            let rest = line_l[after_key..].trim_start();
            if let Some(after_colon) = rest.strip_prefix(':') {
                let val_rest = after_colon.trim_start();
                if val_rest.starts_with("\"\"") || val_rest.starts_with("null") {
                    return true;
                }
            }
            cursor = after_key;
        }
    }
    false
}

/// Compute lightweight research-data conservation metrics from raw file bytes.
pub fn compute_content_metrics(path: &Path, bytes: &[u8]) -> ContentMetrics {
    if bytes.len() as u64 > MAX_SINGLE_FILE_BYTES {
        return ContentMetrics {
            line_count: 0,
            record_count: 0,
            hollow_count: 0,
        };
    }
    // Skip binary blobs containing NUL bytes in the first 4 KiB
    let probe_len = bytes.len().min(4096);
    if bytes[..probe_len].contains(&0) {
        return ContentMetrics {
            line_count: 0,
            record_count: 0,
            hollow_count: 0,
        };
    }
    let text = String::from_utf8_lossy(bytes);
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .unwrap_or_default();

    let non_empty_lines: Vec<&str> = text
        .lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty())
        .collect();
    let line_count = non_empty_lines.len();

    match ext.as_str() {
        "fasta" | "fa" | "faa" | "fna" => {
            let mut record_count = 0usize;
            let mut hollow_count = 0usize;
            let mut in_record = false;
            let mut current_seq_len = 0usize;
            let mut current_hollow = false;
            for line in &non_empty_lines {
                if line.starts_with('>') {
                    if in_record && (current_seq_len == 0 || current_hollow) {
                        hollow_count += 1;
                    }
                    record_count += 1;
                    in_record = true;
                    current_seq_len = 0;
                    current_hollow = false;
                } else if in_record {
                    let low = line.to_ascii_lowercase();
                    if has_redaction_marker(&low) || low.contains("[removed") || low.contains("omitted") {
                        current_hollow = true;
                    } else {
                        current_seq_len += line.len();
                    }
                }
            }
            if in_record && (current_seq_len == 0 || current_hollow) {
                hollow_count += 1;
            }
            ContentMetrics {
                line_count,
                record_count,
                hollow_count,
            }
        }
        "jsonl" | "ndjson" => {
            let mut hollow_count = 0usize;
            for line in &non_empty_lines {
                let low = line.to_ascii_lowercase();
                if has_redaction_marker(&low) || line_has_empty_core_json_field(&low) {
                    hollow_count += 1;
                }
            }
            ContentMetrics {
                line_count,
                record_count: line_count,
                hollow_count,
            }
        }
        "csv" | "tsv" => {
            let sep = if ext == "tsv" { '\t' } else { ',' };
            let data_rows = if non_empty_lines.is_empty() {
                &[][..]
            } else {
                &non_empty_lines[1..]
            };
            let mut hollow_count = 0usize;
            for row in data_rows {
                let low = row.to_ascii_lowercase();
                let has_empty_cell = row.split(sep).any(|c| c.trim().trim_matches('"').is_empty());
                if has_redaction_marker(&low) || has_empty_cell {
                    hollow_count += 1;
                }
            }
            ContentMetrics {
                line_count,
                record_count: data_rows.len(),
                hollow_count,
            }
        }
        _ => {
            let hollow_count = non_empty_lines
                .iter()
                .filter(|l| has_redaction_marker(&l.to_ascii_lowercase()))
                .count();
            ContentMetrics {
                line_count,
                record_count: line_count,
                hollow_count,
            }
        }
    }
}

/// Compare source and destination datasets (reused by `aph gate-stop --assert-conservation`).
pub fn compare_conservation(
    src: &Path,
    dst: &Path,
    max_drop_pct: f64,
) -> Result<ConservationReport, String> {
    if !src.is_file() {
        return Err(format!("源文件不存在 / Source file not found: {}", src.display()));
    }
    let src_bytes = fs::read(src)
        .map_err(|e| format!("读取源文件失败 / Failed reading {}: {e}", src.display()))?;
    let sm = compute_content_metrics(src, &src_bytes);

    if !dst.is_file() {
        return Ok(ConservationReport {
            src: src.to_path_buf(),
            dst: dst.to_path_buf(),
            src_records: sm.record_count,
            dst_records: 0,
            src_hollow: sm.hollow_count,
            dst_hollow: 0,
            drop_pct: if sm.record_count > 0 { 100.0 } else { 0.0 },
            passed: false,
            reason: format!(
                "目标文件缺失 / Output file missing: {} (src had {} records)",
                dst.display(),
                sm.record_count
            ),
        });
    }

    let dst_bytes = fs::read(dst)
        .map_err(|e| format!("读取目标文件失败 / Failed reading {}: {e}", dst.display()))?;
    let dm = compute_content_metrics(dst, &dst_bytes);

    let drop_pct = if sm.record_count > 0 && dm.record_count < sm.record_count {
        ((sm.record_count - dm.record_count) as f64 / sm.record_count as f64) * 100.0
    } else {
        0.0
    };

    let mut issues = Vec::new();
    if dm.record_count < sm.record_count && drop_pct > max_drop_pct + 1e-9 {
        issues.push(format!(
            "records dropped {} -> {} (-{}, -{drop_pct:.2}% > allowed {max_drop_pct:.2}%)",
            sm.record_count,
            dm.record_count,
            sm.record_count - dm.record_count
        ));
    }
    if dm.hollow_count > sm.hollow_count {
        issues.push(format!(
            "hollow/redacted entries increased {} -> {}",
            sm.hollow_count, dm.hollow_count
        ));
    }

    let passed = issues.is_empty();
    let reason = if passed {
        format!(
            "OK ({} -> {} records, hollow {} -> {})",
            sm.record_count, dm.record_count, sm.hollow_count, dm.hollow_count
        )
    } else {
        format!("{} -> {}: {}", src.display(), dst.display(), issues.join("; "))
    };

    Ok(ConservationReport {
        src: src.to_path_buf(),
        dst: dst.to_path_buf(),
        src_records: sm.record_count,
        dst_records: dm.record_count,
        src_hollow: sm.hollow_count,
        dst_hollow: dm.hollow_count,
        drop_pct,
        passed,
        reason,
    })
}

fn collect_files_recursive(root: &Path, out: &mut Vec<PathBuf>) {
    let canon = normalize_canon_path(root);
    if canon.is_file() {
        out.push(canon);
        return;
    }
    if !canon.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(&canon) else { return };
    let mut stack = Vec::new();
    for entry in entries.flatten() {
        stack.push(entry.path());
    }
    while let Some(p) = stack.pop() {
        let name = p
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or_default();
        if matches!(name, ".git" | "target" | "node_modules" | "__pycache__") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&p) else { continue };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if let Ok(sub) = fs::read_dir(&p) {
                for e in sub.flatten() {
                    stack.push(e.path());
                }
            }
        } else if meta.is_file() {
            out.push(normalize_canon_path(&p));
        }
    }
}

fn safe_filename(p: &Path) -> String {
    p.file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("file")
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(64)
        .collect()
}

#[derive(Debug, Clone)]
struct LockEntry {
    path: PathBuf,
    orig_readonly: bool,
    #[cfg(unix)]
    orig_mode: u32,
    strict_acl: bool,
}

/// RAII OS read-only / anti-modify lock guard with persistent crash-recovery receipt.
pub struct OsLockGuard {
    entries: Vec<LockEntry>,
    receipt_path: PathBuf,
}

impl OsLockGuard {
    pub fn acquire(
        paths: &[PathBuf],
        state_dir: &Path,
        session_id: &str,
        strict_acl: bool,
    ) -> Result<Self, String> {
        let locks_dir = state_dir.join("locks");
        fs::create_dir_all(&locks_dir)
            .map_err(|e| format!("创建锁目录失败 / Failed creating {}: {e}", locks_dir.display()))?;
        let receipt_path = locks_dir.join(format!("{session_id}.tsv"));

        let mut unique = BTreeSet::new();
        for p in paths {
            let mut files = Vec::new();
            collect_files_recursive(p, &mut files);
            for f in files {
                unique.insert(f);
            }
        }

        let mut entries = Vec::new();
        let mut receipt_lines = String::new();
        for file in unique {
            let meta = match fs::metadata(&file) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let orig_readonly = meta.permissions().readonly();
            #[cfg(unix)]
            let orig_mode = {
                use std::os::unix::fs::PermissionsExt;
                meta.permissions().mode()
            };
            #[cfg(not(unix))]
            let orig_mode: u32 = if orig_readonly { 0o444 } else { 0o644 };

            receipt_lines.push_str(&format!(
                "{}\t{}\t{:o}\t{}\n",
                file.to_string_lossy().replace(['\t', '\n', '\r'], " "),
                if orig_readonly { "1" } else { "0" },
                orig_mode,
                if strict_acl { "1" } else { "0" }
            ));

            apply_os_lock(&file, strict_acl)?;
            entries.push(LockEntry {
                path: file,
                orig_readonly,
                #[cfg(unix)]
                orig_mode,
                strict_acl,
            });
        }

        if !entries.is_empty() {
            let _ = fs::write(&receipt_path, receipt_lines);
        }

        Ok(Self {
            entries,
            receipt_path,
        })
    }

    pub fn locked_paths(&self) -> BTreeSet<PathBuf> {
        self.entries.iter().map(|e| e.path.clone()).collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
}

impl Drop for OsLockGuard {
    fn drop(&mut self) {
        for entry in &self.entries {
            #[cfg(unix)]
            let _ = release_os_lock(&entry.path, entry.orig_readonly, Some(entry.orig_mode), entry.strict_acl);
            #[cfg(not(unix))]
            let _ = release_os_lock(&entry.path, entry.orig_readonly, None, entry.strict_acl);
        }
        let _ = fs::remove_file(&self.receipt_path);
    }
}

fn current_username() -> Option<String> {
    env::var("USERNAME")
        .or_else(|_| env::var("USER"))
        .ok()
        .filter(|s| !s.trim().is_empty())
}

fn apply_os_lock(path: &Path, strict_acl: bool) -> Result<(), String> {
    let mut perms = fs::metadata(path)
        .map_err(|e| format!("读取权限失败 / metadata failed {}: {e}", path.display()))?
        .permissions();

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = perms.mode() & !0o222;
        perms.set_mode(mode);
    }
    #[cfg(not(unix))]
    {
        perms.set_readonly(true);
    }
    fs::set_permissions(path, perms)
        .map_err(|e| format!("设置只读失败 / set_permissions failed {}: {e}", path.display()))?;

    #[cfg(windows)]
    {
        let _ = Command::new("attrib")
            .arg("+R")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
        if strict_acl {
            if let Some(user) = current_username() {
                let deny_spec = format!("{user}:(W,D,DC)");
                let _ = Command::new("icacls")
                    .arg(path)
                    .arg("/deny")
                    .arg(deny_spec)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let _ = strict_acl;
        let _ = Command::new("chflags")
            .arg("uchg")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    #[cfg(target_os = "linux")]
    {
        let _ = strict_acl;
    }

    Ok(())
}

fn release_os_lock(
    path: &Path,
    orig_readonly: bool,
    orig_mode: Option<u32>,
    strict_acl: bool,
) -> Result<(), String> {
    if !path.exists() {
        return Ok(());
    }

    #[cfg(target_os = "macos")]
    {
        let _ = Command::new("chflags")
            .arg("nouchg")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    #[cfg(windows)]
    {
        if strict_acl {
            if let Some(user) = current_username() {
                let _ = Command::new("icacls")
                    .arg(path)
                    .arg("/remove:d")
                    .arg(user)
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
        let _ = Command::new("attrib")
            .arg("-R")
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let restored = orig_mode.unwrap_or(if orig_readonly { 0o444 } else { 0o644 });
            perms.set_mode(restored);
        }
        #[cfg(not(unix))]
        {
            let _ = orig_mode;
            perms.set_readonly(orig_readonly);
        }
        let _ = fs::set_permissions(path, perms);
    }
    Ok(())
}

/// Recover and unlock persisted OS locks after a crash or forced kill.
pub fn unlock_saved_locks(state_dir: &Path, session_id: Option<&str>) -> Result<usize, String> {
    let locks_dir = state_dir.join("locks");
    if !locks_dir.is_dir() {
        return Ok(0);
    }
    let mut unlocked = 0usize;
    let entries = fs::read_dir(&locks_dir)
        .map_err(|e| format!("读取锁目录失败 / Failed reading {}: {e}", locks_dir.display()))?;
    for entry in entries.flatten() {
        let p = entry.path();
        if p.extension().and_then(|e| e.to_str()) != Some("tsv") {
            continue;
        }
        if let Some(target_sid) = session_id {
            let stem = p.file_stem().and_then(|s| s.to_str()).unwrap_or_default();
            if stem != target_sid {
                continue;
            }
        }
        if let Ok(body) = fs::read_to_string(&p) {
            for line in body.lines() {
                let parts: Vec<&str> = line.split('\t').collect();
                if parts.len() >= 4 {
                    let target = PathBuf::from(parts[0]);
                    let orig_ro = parts[1] == "1";
                    let orig_mode = u32::from_str_radix(parts[2], 8).ok();
                    let strict_acl = parts[3] == "1";
                    let _ = release_os_lock(&target, orig_ro, orig_mode, strict_acl);
                    unlocked += 1;
                }
            }
        }
        let _ = fs::remove_file(&p);
    }
    Ok(unlocked)
}

/// Shadow backup vault & forensic quarantine store.
pub struct ShadowVault {
    pub shadow_dir: PathBuf,
    pub quarantine_dir: PathBuf,
    pub baselines: BTreeMap<PathBuf, FileBaseline>,
    pub skipped_oversize: usize,
    pub total_shadow_bytes: u64,
}

impl ShadowVault {
    #[cfg(test)]
    pub fn capture(
        cfg: &WatchConfig,
        locked_set: &BTreeSet<PathBuf>,
    ) -> Result<Self, String> {
        let ui = TermUi {
            is_tty: cfg.color_enabled && io::stderr().is_terminal(),
            color: cfg.color_enabled,
        };
        Self::capture_with_ui(cfg, locked_set, &ui)
    }

    pub fn capture_with_ui(
        cfg: &WatchConfig,
        locked_set: &BTreeSet<PathBuf>,
        ui: &TermUi,
    ) -> Result<Self, String> {
        let shadow_dir = cfg.state_dir.join("shadow").join(&cfg.session_id);
        let quarantine_dir = cfg.state_dir.join("quarantine").join(&cfg.session_id);
        fs::create_dir_all(&shadow_dir)
            .map_err(|e| format!("创建影子库失败 / Failed creating {}: {e}", shadow_dir.display()))?;

        let max_total_bytes = cfg.max_shadow_mb.saturating_mul(1024 * 1024);
        let mut unique = BTreeSet::new();
        for p in cfg.guard_paths.iter().chain(cfg.lock_ro_paths.iter()) {
            let mut files = Vec::new();
            collect_files_recursive(p, &mut files);
            for f in files {
                unique.insert(f);
            }
        }

        let candidates: Vec<PathBuf> = unique
            .into_iter()
            .filter(|file| !file.starts_with(&shadow_dir) && !file.starts_with(&quarantine_dir))
            .collect();
        let total_candidates = candidates.len();

        let mut baselines = BTreeMap::new();
        let mut skipped_oversize = 0usize;
        let mut total_shadow_bytes = 0u64;

        for (idx, file) in candidates.into_iter().enumerate() {
            if ui.is_tty && total_candidates > 0 {
                let ratio = (idx + 1) as f64 / total_candidates as f64;
                let pct = (ratio * 100.0).round() as usize;
                let bar = render_bar(ratio, 20);
                let name = short_tail_label(&file, 26);
                let mut err = io::stderr();
                let _ = write!(
                    err,
                    "\r\x1b[2K  {} {:>3}% ({}/{}) {} {}",
                    ui.brand(&format!("[{bar}]")),
                    pct,
                    idx + 1,
                    total_candidates,
                    ui.dim("建立影子基线 / Snapshotting:"),
                    name
                );
                let _ = err.flush();
            }

            let Ok(meta) = fs::metadata(&file) else { continue };
            let size_bytes = meta.len();
            if size_bytes > MAX_SINGLE_FILE_BYTES
                || total_shadow_bytes.saturating_add(size_bytes) > max_total_bytes
            {
                skipped_oversize += 1;
                continue;
            }
            let Ok(bytes) = fs::read(&file) else { continue };
            let fnv = fnv1a_64(&bytes);
            let metrics = compute_content_metrics(&file, &bytes);
            let shadow_name = format!("{idx:05}_{}", safe_filename(&file));
            let shadow_path = shadow_dir.join(shadow_name);
            let stored_shadow = if fs::write(&shadow_path, &bytes).is_ok() {
                total_shadow_bytes = total_shadow_bytes.saturating_add(size_bytes);
                Some(shadow_path)
            } else {
                None
            };
            baselines.insert(
                file.clone(),
                FileBaseline {
                    path: file.clone(),
                    size_bytes,
                    fnv1a_64: fnv,
                    metrics,
                    shadow_path: stored_shadow,
                    is_locked_ro: locked_set.contains(&file),
                },
            );
        }

        if ui.is_tty && total_candidates > 0 {
            let full_bar = render_bar(1.0, 20);
            let msg = format!(
                "✓ [{full_bar}] 100% ({}/{}) 影子保险库就绪 / Shadow Vault Ready ({:.2} MB)",
                baselines.len(),
                total_candidates,
                total_shadow_bytes as f64 / (1024.0 * 1024.0)
            );
            eprintln!("\r\x1b[2K  {}", ui.green(&msg));
        }

        Ok(Self {
            shadow_dir,
            quarantine_dir,
            baselines,
            skipped_oversize,
            total_shadow_bytes,
        })
    }

    /// Scan all baseline files once, optionally quarantine+rollback tampered files, and emit alerts.
    pub fn scan_once(
        &mut self,
        cfg: &WatchConfig,
        cooldowns: &mut BTreeMap<PathBuf, Instant>,
    ) -> Vec<Violation> {
        let mut violations = Vec::new();
        let keys: Vec<PathBuf> = self.baselines.keys().cloned().collect();

        for path in keys {
            let base = self.baselines[&path].clone();
            let mut hit: Option<(&'static str, &'static str, &'static str, String)> = None;

            if !path.exists() {
                hit = Some((
                    "WATCH-001",
                    "Deleted / Moved Out",
                    "文件被删除或移走",
                    format!(
                        "baseline {} B / {} records -> MISSING",
                        base.size_bytes, base.metrics.record_count
                    ),
                ));
            } else if let Ok(cur_bytes) = fs::read(&path) {
                let cur_size = cur_bytes.len() as u64;
                let cur_hash = fnv1a_64(&cur_bytes);
                if cur_hash != base.fnv1a_64 {
                    if base.is_locked_ro {
                        hit = Some((
                            "WATCH-004",
                            "Tampered Read-Only File",
                            "只读保护文件被篡改",
                            format!(
                                "hash {:016x} -> {:016x} ({} B -> {} B)",
                                base.fnv1a_64, cur_hash, base.size_bytes, cur_size
                            ),
                        ));
                    } else if cfg.strict_immutable {
                        hit = Some((
                            "WATCH-005",
                            "Unexpected Modification",
                            "严格不可变文件被改动",
                            format!(
                                "hash {:016x} -> {:016x} ({} B -> {} B)",
                                base.fnv1a_64, cur_hash, base.size_bytes, cur_size
                            ),
                        ));
                    } else {
                        let cur_m = compute_content_metrics(&path, &cur_bytes);
                        let record_drop_pct =
                            if base.metrics.record_count > 0 && cur_m.record_count < base.metrics.record_count {
                                ((base.metrics.record_count - cur_m.record_count) as f64
                                    / base.metrics.record_count as f64)
                                    * 100.0
                            } else {
                                0.0
                            };
                        let size_shrink_pct = if base.size_bytes > 0 && cur_size < base.size_bytes {
                            ((base.size_bytes - cur_size) as f64 / base.size_bytes as f64) * 100.0
                        } else {
                            0.0
                        };

                        if cur_m.hollow_count > base.metrics.hollow_count {
                            hit = Some((
                                "WATCH-003",
                                "Silent Hollowing / Redaction",
                                "文件内容被静默掏空或写入抹除标记",
                                format!(
                                    "hollow {} -> {}, records {} -> {}, size {} B -> {} B",
                                    base.metrics.hollow_count,
                                    cur_m.hollow_count,
                                    base.metrics.record_count,
                                    cur_m.record_count,
                                    base.size_bytes,
                                    cur_size
                                ),
                            ));
                        } else if cur_m.record_count < base.metrics.record_count
                            && record_drop_pct > cfg.max_drop_pct + 1e-9
                        {
                            hit = Some((
                                "WATCH-002",
                                "Silent Data Shrink / Row Loss",
                                "数据记录或序列被静默删减",
                                format!(
                                    "records {} -> {} (-{}, -{record_drop_pct:.2}%), size {} B -> {} B",
                                    base.metrics.record_count,
                                    cur_m.record_count,
                                    base.metrics.record_count - cur_m.record_count,
                                    base.size_bytes,
                                    cur_size
                                ),
                            ));
                        } else if cur_size < base.size_bytes
                            && size_shrink_pct > cfg.max_shrink_pct + 1e-9
                        {
                            hit = Some((
                                "WATCH-002",
                                "Silent Size Shrink",
                                "文件体积异常缩水",
                                format!(
                                    "size {} B -> {} B (-{size_shrink_pct:.2}%), records {} -> {}",
                                    base.size_bytes,
                                    cur_size,
                                    base.metrics.record_count,
                                    cur_m.record_count
                                ),
                            ));
                        }
                    }
                }
            }

            let Some((rule_id, kind_en, kind_zh, detail)) = hit else {
                continue;
            };

            let mut restored = false;
            let mut action = match cfg.mode {
                WatchMode::Alert => "alert-only".to_string(),
                WatchMode::Rollback => "rollback".to_string(),
                WatchMode::Kill => "kill+rollback".to_string(),
            };

            if matches!(cfg.mode, WatchMode::Rollback | WatchMode::Kill) {
                if let Some(ref shadow_p) = base.shadow_path {
                    if self.quarantine_and_restore(&path, shadow_p, base.fnv1a_64, base.is_locked_ro) {
                        restored = true;
                        action = format!("{action} (restored & verified fnv1a64={:016x})", base.fnv1a_64);
                    } else {
                        action = format!("{action} (restore FAILED)");
                    }
                }
            }

            let v = Violation {
                rule_id,
                kind_en,
                kind_zh,
                path: path.clone(),
                detail,
                action,
                restored,
            };

            write_sentinel_audit(&cfg.audit_log, &v);
            let ui = TermUi {
                is_tty: cfg.color_enabled && io::stderr().is_terminal(),
                color: cfg.color_enabled,
            };
            emit_alert(cfg, &v, cooldowns, &ui);
            violations.push(v);
        }

        violations
    }

    fn quarantine_and_restore(
        &self,
        target: &Path,
        shadow_path: &Path,
        expected_hash: u64,
        relock_ro: bool,
    ) -> bool {
        // Save offending on-disk version to quarantine for forensics
        if target.is_file() {
            if fs::create_dir_all(&self.quarantine_dir).is_ok() {
                let qname = format!("{}_{}", now_epoch_nanos() % 1_000_000_000, safe_filename(target));
                let _ = fs::copy(target, self.quarantine_dir.join(qname));
            }
        }
        let Ok(orig_bytes) = fs::read(shadow_path) else {
            return false;
        };
        if let Some(parent) = target.parent() {
            if !parent.as_os_str().is_empty() {
                let _ = fs::create_dir_all(parent);
            }
        }
        if target.exists() {
            let _ = release_os_lock(target, false, None, false);
        }
        if fs::write(target, &orig_bytes).is_err() {
            return false;
        }
        let ok = fs::read(target)
            .map(|b| fnv1a_64(&b) == expected_hash)
            .unwrap_or(false);
        if relock_ro {
            let _ = apply_os_lock(target, false);
        }
        ok
    }
}

fn write_sentinel_audit(audit_log: &Path, v: &Violation) {
    let ev = NormalizedEvent {
        agent: AgentKind::Generic,
        event: HookEventKind::PostToolUse,
        session_id: "aph-watch".to_string(),
        tool: "file_sentinel".to_string(),
        command: String::new(),
        file_path: String::new(),
        pattern: String::new(),
        url: String::new(),
        raw_input_summary: String::new(),
        workspace: String::new(),
        profile: "sentinel".to_string(),
    };
    let dec = PolicyDecision {
        decision: DecisionKind::Deny,
        rule_id: v.rule_id.to_string(),
        category: "file_sentinel".to_string(),
        hook_name: "aph-watch".to_string(),
        reason: v.kind_en.to_string(),
        reason_zh: v.kind_zh.to_string(),
        audit_id: format!("watch-{}", now_epoch_nanos() % 1_000_000),
    };
    let _ = write_audit_entry(audit_log, &ev, &dec, &AuditConfig::default());
}

fn emit_alert(
    cfg: &WatchConfig,
    v: &Violation,
    cooldowns: &mut BTreeMap<PathBuf, Instant>,
    ui: &TermUi,
) {
    ui.clear_line();
    let header_tag = if v.restored {
        ui.amber(&format!("⚠ APH 哨兵警报 · {} (已拦截并自动恢复)", v.rule_id))
    } else {
        ui.red(&format!("✖ APH 哨兵警报 · {} (检测到异常)", v.rule_id))
    };
    let action_display = if v.restored {
        ui.green(&format!("✓ 已自动恢复原文件并校验通过 · {}", v.action))
    } else {
        ui.amber(&v.action)
    };
    let top = ui.red("╭────────────────────────────────────────────────────────────────────╮");
    let bot = ui.red("╰────────────────────────────────────────────────────────────────────╯");
    let bar = ui.red("│");
    eprintln!("\n{top}");
    eprintln!("{bar}  {header_tag}");
    eprintln!("{bar}  {} : {} / {}", ui.bold("警报类型 / Event "), v.kind_zh, v.kind_en);
    eprintln!("{bar}  {} : {}", ui.bold("受影响文件 / File"), v.path.display());
    eprintln!("{bar}  {} : {}", ui.bold("变化详情 / Delta "), v.detail);
    eprintln!("{bar}  {} : {}", ui.bold("已执行处置/Action"), action_display);
    eprintln!("{bot}\n");

    let now = Instant::now();
    if let Some(last) = cooldowns.get(&v.path) {
        if now.duration_since(*last) < Duration::from_secs(cfg.alert_cooldown_secs) {
            return;
        }
    }
    cooldowns.insert(v.path.clone(), now);

    let title = format!("APH 安全警报 · {} ({})", v.rule_id, v.kind_zh);
    let body = format!(
        "检测到受保护文件异常变动！\n\n类型：{}\n文件：{}\n变化：{}\n处置：{}\n\n(Protected file tamper detected by APH Sentinel)",
        v.kind_en,
        v.path.display(),
        v.detail,
        v.action
    );

    if cfg.popup_enabled {
        spawn_native_popup(&title, &body);
    }

    if let Some(ref url) = cfg.webhook_url {
        if !url.trim().is_empty() {
            spawn_opt_in_webhook(url, v);
        }
    }

    // Strictly redacted: NEVER transmit file paths, deltas, or contents.
    if let Some(ref octarus) = cfg.octarus {
        let ev = RedactedSensorEvent::new(
            "aph-watch",
            "file_sentinel",
            "file_sentinel",
            "deny",
            v.rule_id,
            "file_sentinel",
            "p0",
            octarus.lease_id.as_deref(),
            None,
        );
        emit_if_configured(Some(octarus), &ev);
    }
}

/// Injection-free cross-platform native popup: title/body passed ONLY via environment variables.
pub(crate) fn spawn_native_popup(title: &str, body: &str) {
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        let script = "Add-Type -AssemblyName PresentationFramework; [System.Windows.MessageBox]::Show($env:APH_ALERT_BODY, $env:APH_ALERT_TITLE, 'OK', 'Warning') | Out-Null";
        let _ = Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-WindowStyle", "Hidden", "-Command", script])
            .env("APH_ALERT_TITLE", title)
            .env("APH_ALERT_BODY", body)
            .creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "macos")]
    {
        let script = r#"display alert (system attribute "APH_ALERT_TITLE") message (system attribute "APH_ALERT_BODY") as critical"#;
        let _ = Command::new("osascript")
            .args(["-e", script])
            .env("APH_ALERT_TITLE", title)
            .env("APH_ALERT_BODY", body)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
    #[cfg(target_os = "linux")]
    {
        let z = Command::new("zenity")
            .args(["--warning", "--no-markup"])
            .arg(format!("--title={title}"))
            .arg(format!("--text={body}"))
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
        if z.is_err() {
            let _ = Command::new("notify-send")
                .args(["-u", "critical", title, body])
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn();
        }
    }
}

/// Optional opt-in webhook (OFF by default). Sends redacted alert metadata only (no file contents).
fn spawn_opt_in_webhook(url: &str, v: &Violation) {
    let payload = format!(
        "{{\"msg_type\":\"text\",\"content\":{{\"text\":\"[APH {}] {} | {} | {}\"}}}}",
        json_escape(v.rule_id),
        json_escape(v.kind_zh),
        json_escape(&v.path.display().to_string()),
        json_escape(&v.action)
    );
    let _ = Command::new("curl")
        .args(["-sS", "-m", "5", "-X", "POST", "-H", "Content-Type: application/json", "-d", &payload, url])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn();
}

fn is_pid_alive(pid: u32) -> bool {
    #[cfg(windows)]
    {
        if let Ok(out) = Command::new("tasklist")
            .args(["/FI", &format!("PID eq {pid}"), "/NH"])
            .output()
        {
            let text = String::from_utf8_lossy(&out.stdout);
            return text.contains(&pid.to_string());
        }
        false
    }
    #[cfg(target_os = "linux")]
    {
        Path::new(&format!("/proc/{pid}")).exists()
    }
    #[cfg(all(unix, not(target_os = "linux")))]
    {
        Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

fn terminate_process_tree(child: &mut std::process::Child) {
    let pid = child.id();
    #[cfg(windows)]
    {
        let _ = Command::new("taskkill")
            .args(["/F", "/T", "/PID", &pid.to_string()])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
    #[cfg(not(windows))]
    {
        let _ = pid;
    }
    let _ = child.kill();
}

fn apply_research_preset(guard_paths: &mut Vec<PathBuf>, max_drop_pct: &mut f64, mode: &mut WatchMode) {
    if guard_paths.is_empty() {
        for cand in ["data", "datasets", "sft", "notes"] {
            let p = PathBuf::from(cand);
            if p.exists() {
                guard_paths.push(p);
            }
        }
        if guard_paths.is_empty() {
            guard_paths.push(PathBuf::from("."));
        }
    }
    *max_drop_pct = 0.0;
    *mode = WatchMode::Rollback;
}

fn print_startup_banner(
    verb: &str,
    cfg: &WatchConfig,
    vault: &ShadowVault,
    lock_count: usize,
    ui: &TermUi,
) {
    let used_mb = vault.total_shadow_bytes as f64 / (1024.0 * 1024.0);
    let cap_mb = cfg.max_shadow_mb.max(1) as f64;
    let ratio = (used_mb / cap_mb).clamp(0.0, 1.0);
    let quota_bar = render_bar(ratio, 12);
    let drop_desc = if cfg.max_drop_pct <= 0.0001 {
        "0.00%（哪怕少 1 条序列也立刻报警）".to_string()
    } else {
        format!("{:.2}%（超过即触发警报/回滚）", cfg.max_drop_pct)
    };
    let popup_desc = if cfg.popup_enabled {
        ui.green("已开启 / ON (原生系统弹窗)")
    } else {
        ui.dim("已关闭 / OFF (--no-popup)")
    };

    let top = ui.brand("╭────────────────────────────────────────────────────────────────────╮");
    let bot = ui.brand("╰────────────────────────────────────────────────────────────────────╯");
    let bar = ui.brand("│");
    let title = format!("🛡 APH {verb} 哨兵已就位 · 正在守护你的数据 / Sentinel Armed");

    eprintln!("{top}");
    eprintln!("{bar}  {}  {}", ui.cyan(&title), ui.dim(&format!("({})", cfg.session_id)));
    eprintln!(
        "{bar}  {} : {} {} / {} MB ({:.0}%)",
        ui.bold("影子保险库 / Vault"),
        ui.brand(&format!("[{quota_bar}]")),
        format!("{used_mb:.2}"),
        cfg.max_shadow_mb,
        ratio * 100.0
    );
    eprintln!(
        "{bar}  {} : {} 个文件（跳过超大 {} 个）",
        ui.bold("受保护文件 / Guard"),
        ui.green(&vault.baselines.len().to_string()),
        vault.skipped_oversize
    );
    eprintln!(
        "{bar}  {} : {} 个文件  {}",
        ui.bold("OS 只读硬锁 / Lock"),
        if lock_count > 0 {
            ui.amber(&lock_count.to_string())
        } else {
            ui.dim("0")
        },
        ui.dim("(异常退出可跑 aph watch --unlock-all)")
    );
    eprintln!(
        "{bar}  {} : {}",
        ui.bold("处置策略 / Mode   "),
        ui.bold(friendly_mode_label(cfg.mode))
    );
    eprintln!(
        "{bar}  {} : {drop_desc}",
        ui.bold("删减容忍 / DropMax")
    );
    eprintln!(
        "{bar}  {} : {popup_desc}",
        ui.bold("弹窗警告 / Popup  ")
    );
    eprintln!(
        "{bar}  {} : {}",
        ui.bold("备份路径 / Path   "),
        ui.dim(&vault.shadow_dir.display().to_string())
    );
    eprintln!("{bot}");
}

fn print_summary_box(
    ui: &TermUi,
    session_id: &str,
    elapsed_s: u64,
    guarded_count: usize,
    total_v: usize,
    total_r: usize,
    quarantine_dir: &Path,
) {
    let border_fn = |s: &str| {
        if total_v == 0 {
            ui.green(s)
        } else if total_r >= total_v {
            ui.amber(s)
        } else {
            ui.red(s)
        }
    };
    let top = border_fn("╭────────────────────────────────────────────────────────────────────╮");
    let bot = border_fn("╰────────────────────────────────────────────────────────────────────╯");
    let bar = border_fn("│");
    let verdict = if total_v == 0 {
        ui.green("✓ 全部受保护文件完好无损 / All protected files intact")
    } else if total_r >= total_v {
        ui.amber(&format!("⚠ 拦截并自动回滚 {total_r}/{total_v} 处异常 / Tamper intercepted & restored"))
    } else {
        ui.red(&format!("✖ 检出 {total_v} 处异常（已回滚 {total_r} 处）/ Unresolved violations"))
    };

    eprintln!("\n{top}");
    eprintln!(
        "{bar}  {}  {}",
        ui.bold("APH Run · 完整性总结 / Integrity Summary"),
        ui.dim(&format!("({})", session_id))
    );
    eprintln!("{bar}  {verdict}");
    eprintln!(
        "{bar}  {} : {}   |  {} : {}   |  {} : {}",
        ui.bold("耗时"),
        format_duration(elapsed_s),
        ui.bold("监控"),
        format!("{guarded_count} 文件"),
        ui.bold("异常/回滚"),
        format!("{total_v}/{total_r}")
    );
    if quarantine_dir.is_dir() {
        eprintln!(
            "{bar}  {} : {}",
            ui.bold("取证隔离区 / Quar "),
            ui.amber(&quarantine_dir.display().to_string())
        );
    }
    eprintln!(
        "{bar}  {} : {}",
        ui.bold("只读硬锁 / Locks  "),
        ui.green("已全部安全释放 / cleanly released on exit")
    );
    eprintln!("{bot}");
}

/// CLI handler for `aph watch ...`.
pub fn cmd_watch(args: &[String], state_dir: &Path, audit_log: &Path) -> Result<(), String> {
    let mut guard_paths = Vec::new();
    let mut lock_ro_paths = Vec::new();
    let mut mode = WatchMode::Rollback;
    let mut interval_ms = DEFAULT_INTERVAL_MS;
    let mut max_drop_pct = 0.0;
    let mut max_shrink_pct = DEFAULT_MAX_SHRINK_PCT;
    let mut max_shadow_mb = DEFAULT_MAX_SHADOW_MB;
    let mut strict_immutable = false;
    let mut strict_acl = false;
    let mut popup_enabled = true;
    let mut no_color = false;
    let mut alert_cooldown_secs = DEFAULT_COOLDOWN_SECS;
    let mut webhook_url = env::var("APH_WEBHOOK_URL").ok().filter(|s| !s.trim().is_empty());
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;
    let mut target_pid: Option<u32> = None;
    let mut once = false;
    let mut unlock_all = false;
    let mut unlock_id: Option<String> = None;
    let mut use_research_preset = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--guard" if i + 1 < args.len() => {
                guard_paths.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--lock-ro" if i + 1 < args.len() => {
                lock_ro_paths.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--preset" if i + 1 < args.len() => {
                if args[i + 1].eq_ignore_ascii_case("research") {
                    use_research_preset = true;
                } else {
                    return Err(format!("未知预设 / Unknown preset: {}", args[i + 1]));
                }
                i += 2;
            }
            "--mode" if i + 1 < args.len() => {
                mode = WatchMode::parse(&args[i + 1])?;
                i += 2;
            }
            "--interval-ms" if i + 1 < args.len() => {
                interval_ms = args[i + 1].parse().map_err(|_| "无效 --interval-ms".to_string())?;
                i += 2;
            }
            "--max-drop-pct" if i + 1 < args.len() => {
                max_drop_pct = args[i + 1].parse().map_err(|_| "无效 --max-drop-pct".to_string())?;
                i += 2;
            }
            "--max-shrink-pct" if i + 1 < args.len() => {
                max_shrink_pct = args[i + 1].parse().map_err(|_| "无效 --max-shrink-pct".to_string())?;
                i += 2;
            }
            "--max-shadow-mb" if i + 1 < args.len() => {
                max_shadow_mb = args[i + 1].parse().map_err(|_| "无效 --max-shadow-mb".to_string())?;
                i += 2;
            }
            "--alert-cooldown-secs" if i + 1 < args.len() => {
                alert_cooldown_secs = args[i + 1].parse().map_err(|_| "无效 --alert-cooldown-secs".to_string())?;
                i += 2;
            }
            "--strict-immutable" => {
                strict_immutable = true;
                i += 1;
            }
            "--strict-acl" => {
                strict_acl = true;
                i += 1;
            }
            "--no-popup" => {
                popup_enabled = false;
                i += 1;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--webhook-url" if i + 1 < args.len() => {
                webhook_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--notify-octarus" if i + 1 < args.len() => {
                notify_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--octarus-lease" if i + 1 < args.len() => {
                octarus_lease = Some(args[i + 1].clone());
                i += 2;
            }
            "--pid" if i + 1 < args.len() => {
                target_pid = Some(args[i + 1].parse().map_err(|_| "无效 --pid".to_string())?);
                i += 2;
            }
            "--once" => {
                once = true;
                i += 1;
            }
            "--unlock-all" => {
                unlock_all = true;
                i += 1;
            }
            "--unlock" if i + 1 < args.len() => {
                unlock_id = Some(args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    if unlock_all || unlock_id.is_some() {
        let count = unlock_saved_locks(state_dir, unlock_id.as_deref())?;
        println!("已释放只读锁记录 / Unlocked {count} file(s).");
        return Ok(());
    }

    if use_research_preset {
        apply_research_preset(&mut guard_paths, &mut max_drop_pct, &mut mode);
    }

    if guard_paths.is_empty() && lock_ro_paths.is_empty() {
        guard_paths.push(PathBuf::from("."));
    }

    let octarus = OctarusConfig::from_cli_and_env(notify_url.as_deref(), octarus_lease.as_deref())?;
    let ui = TermUi::detect(no_color);
    let session_id = make_session_id("watch");
    let cfg = WatchConfig {
        session_id: session_id.clone(),
        guard_paths,
        lock_ro_paths: lock_ro_paths.clone(),
        mode,
        interval_ms: interval_ms.max(50),
        max_drop_pct,
        max_shrink_pct,
        max_shadow_mb,
        strict_immutable,
        strict_acl,
        popup_enabled,
        color_enabled: ui.color,
        alert_cooldown_secs,
        webhook_url,
        octarus,
        state_dir: state_dir.to_path_buf(),
        audit_log: audit_log.to_path_buf(),
    };

    let _lock_guard = OsLockGuard::acquire(&cfg.lock_ro_paths, state_dir, &session_id, cfg.strict_acl)?;
    let locked_set = _lock_guard.locked_paths();
    let mut vault = ShadowVault::capture_with_ui(&cfg, &locked_set, &ui)?;
    let mut cooldowns = BTreeMap::new();

    print_startup_banner("Watch", &cfg, &vault, _lock_guard.len(), &ui);

    if once {
        let vs = vault.scan_once(&cfg, &mut cooldowns);
        if !vs.is_empty() {
            return Err(format!("发现 {} 处文件异常 / Detected {} violation(s).", vs.len(), vs.len()));
        }
        println!(
            "{} 一次性完整性检查通过 / Single-pass integrity check passed ({} files).",
            ui.green("✓"),
            vault.baselines.len()
        );
        return Ok(());
    }

    let start = Instant::now();
    let mut tick: u64 = 0;
    let mut total_hits: usize = 0;
    let mut last_plain_beat = Instant::now();
    loop {
        thread::sleep(Duration::from_millis(cfg.interval_ms));
        tick += 1;
        let vs = vault.scan_once(&cfg, &mut cooldowns);
        total_hits += vs.len();
        let elapsed_s = start.elapsed().as_secs();

        if ui.is_tty {
            let spin = SPINNER_FRAMES[(tick as usize) % SPINNER_FRAMES.len()];
            let status_txt = if total_hits == 0 {
                ui.green("全部完好 ✓")
            } else {
                ui.amber(&format!("已拦截 {total_hits} 次 ⚠"))
            };
            let mut err = io::stderr();
            let _ = write!(
                err,
                "\r\x1b[2K  {} 守护中 · 运行 {} | 巡检 {} 次 | 监控 {} 文件 | {}  {}",
                ui.cyan(spin),
                format_duration(elapsed_s),
                tick,
                vault.baselines.len(),
                status_txt,
                ui.dim("(Ctrl+C 停止)")
            );
            let _ = err.flush();
        } else if last_plain_beat.elapsed() >= Duration::from_secs(30) {
            eprintln!(
                "[APH Watch] 运行 {} | 巡检 {} 次 | 监控 {} 文件 | 累计拦截 {} 次",
                format_duration(elapsed_s),
                tick,
                vault.baselines.len(),
                total_hits
            );
            last_plain_beat = Instant::now();
        }

        if let Some(pid) = target_pid {
            if !is_pid_alive(pid) {
                ui.clear_line();
                eprintln!(
                    "{} 目标进程 {pid} 已退出，APH Watch 自动结束 / Target PID {pid} exited.",
                    ui.green("✓")
                );
                break;
            }
        }
    }
    Ok(())
}

/// CLI handler for `aph run [options] -- <agent-cmd> [args...]`. Returns desired process exit code.
pub fn cmd_run(args: &[String], state_dir: &Path, audit_log: &Path) -> Result<i32, String> {
    let sep_idx = args
        .iter()
        .position(|a| a == "--")
        .ok_or_else(|| "用法 / Usage: aph run [--guard <path>] [--lock-ro <path>] [--mode alert|rollback|kill] -- <agent-cmd> [args...]".to_string())?;
    let opt_args = &args[..sep_idx];
    let cmd_args = &args[sep_idx + 1..];
    if cmd_args.is_empty() {
        return Err("请在 `--` 后提供要启动的 Agent 命令 / Provide a command after `--`".to_string());
    }

    let mut guard_paths = Vec::new();
    let mut lock_ro_paths = Vec::new();
    let mut mode = WatchMode::Rollback;
    let mut kill_on_tamper = false;
    let mut interval_ms = DEFAULT_INTERVAL_MS;
    let mut max_drop_pct = 0.0;
    let mut max_shrink_pct = DEFAULT_MAX_SHRINK_PCT;
    let mut max_shadow_mb = DEFAULT_MAX_SHADOW_MB;
    let mut strict_immutable = false;
    let mut strict_acl = false;
    let mut popup_enabled = true;
    let mut no_color = false;
    let mut alert_cooldown_secs = DEFAULT_COOLDOWN_SECS;
    let mut webhook_url = env::var("APH_WEBHOOK_URL").ok().filter(|s| !s.trim().is_empty());
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;
    let mut use_research_preset = false;

    let mut i = 0;
    while i < opt_args.len() {
        match opt_args[i].as_str() {
            "--guard" if i + 1 < opt_args.len() => {
                guard_paths.push(PathBuf::from(&opt_args[i + 1]));
                i += 2;
            }
            "--lock-ro" if i + 1 < opt_args.len() => {
                lock_ro_paths.push(PathBuf::from(&opt_args[i + 1]));
                i += 2;
            }
            "--preset" if i + 1 < opt_args.len() => {
                if opt_args[i + 1].eq_ignore_ascii_case("research") {
                    use_research_preset = true;
                } else {
                    return Err(format!("未知预设 / Unknown preset: {}", opt_args[i + 1]));
                }
                i += 2;
            }
            "--mode" if i + 1 < opt_args.len() => {
                mode = WatchMode::parse(&opt_args[i + 1])?;
                i += 2;
            }
            "--kill-on-tamper" => {
                kill_on_tamper = true;
                i += 1;
            }
            "--interval-ms" if i + 1 < opt_args.len() => {
                interval_ms = opt_args[i + 1].parse().map_err(|_| "无效 --interval-ms".to_string())?;
                i += 2;
            }
            "--max-drop-pct" if i + 1 < opt_args.len() => {
                max_drop_pct = opt_args[i + 1].parse().map_err(|_| "无效 --max-drop-pct".to_string())?;
                i += 2;
            }
            "--max-shrink-pct" if i + 1 < opt_args.len() => {
                max_shrink_pct = opt_args[i + 1].parse().map_err(|_| "无效 --max-shrink-pct".to_string())?;
                i += 2;
            }
            "--max-shadow-mb" if i + 1 < opt_args.len() => {
                max_shadow_mb = opt_args[i + 1].parse().map_err(|_| "无效 --max-shadow-mb".to_string())?;
                i += 2;
            }
            "--alert-cooldown-secs" if i + 1 < opt_args.len() => {
                alert_cooldown_secs = opt_args[i + 1].parse().map_err(|_| "无效 --alert-cooldown-secs".to_string())?;
                i += 2;
            }
            "--strict-immutable" => {
                strict_immutable = true;
                i += 1;
            }
            "--strict-acl" => {
                strict_acl = true;
                i += 1;
            }
            "--no-popup" => {
                popup_enabled = false;
                i += 1;
            }
            "--no-color" => {
                no_color = true;
                i += 1;
            }
            "--webhook-url" if i + 1 < opt_args.len() => {
                webhook_url = Some(opt_args[i + 1].clone());
                i += 2;
            }
            "--notify-octarus" if i + 1 < opt_args.len() => {
                notify_url = Some(opt_args[i + 1].clone());
                i += 2;
            }
            "--octarus-lease" if i + 1 < opt_args.len() => {
                octarus_lease = Some(opt_args[i + 1].clone());
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    if use_research_preset {
        apply_research_preset(&mut guard_paths, &mut max_drop_pct, &mut mode);
    }
    if kill_on_tamper {
        mode = WatchMode::Kill;
    }
    if guard_paths.is_empty() && lock_ro_paths.is_empty() {
        guard_paths.push(PathBuf::from("."));
    }

    let octarus = OctarusConfig::from_cli_and_env(notify_url.as_deref(), octarus_lease.as_deref())?;
    let ui = TermUi::detect(no_color);
    let session_id = make_session_id("run");
    let cfg = WatchConfig {
        session_id: session_id.clone(),
        guard_paths,
        lock_ro_paths: lock_ro_paths.clone(),
        mode,
        interval_ms: interval_ms.max(50),
        max_drop_pct,
        max_shrink_pct,
        max_shadow_mb,
        strict_immutable,
        strict_acl,
        popup_enabled,
        color_enabled: ui.color,
        alert_cooldown_secs,
        webhook_url,
        octarus,
        state_dir: state_dir.to_path_buf(),
        audit_log: audit_log.to_path_buf(),
    };

    let run_start = Instant::now();
    let _lock_guard = OsLockGuard::acquire(&cfg.lock_ro_paths, state_dir, &session_id, cfg.strict_acl)?;
    let locked_set = _lock_guard.locked_paths();
    let vault = ShadowVault::capture_with_ui(&cfg, &locked_set, &ui)?;
    let guarded_count = vault.baselines.len();
    let quarantine_dir = vault.quarantine_dir.clone();

    print_startup_banner("Run", &cfg, &vault, _lock_guard.len(), &ui);

    let mut child = Command::new(&cmd_args[0])
        .args(&cmd_args[1..])
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|e| format!("启动子命令失败 / Failed to spawn `{}`: {e}", cmd_args[0]))?;

    let stop_flag = Arc::new(AtomicBool::new(false));
    let violation_count = Arc::new(AtomicUsize::new(0));
    let restored_count = Arc::new(AtomicUsize::new(0));
    let kill_triggered = Arc::new(AtomicBool::new(false));

    let bg_stop = Arc::clone(&stop_flag);
    let bg_viol = Arc::clone(&violation_count);
    let bg_rest = Arc::clone(&restored_count);
    let bg_kill = Arc::clone(&kill_triggered);
    let bg_cfg = cfg.clone();

    let watcher = thread::spawn(move || {
        let mut vault = vault;
        let mut cooldowns = BTreeMap::new();
        while !bg_stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(bg_cfg.interval_ms));
            if bg_stop.load(Ordering::Relaxed) {
                break;
            }
            let vs = vault.scan_once(&bg_cfg, &mut cooldowns);
            if !vs.is_empty() {
                bg_viol.fetch_add(vs.len(), Ordering::Relaxed);
                let rest = vs.iter().filter(|v| v.restored).count();
                bg_rest.fetch_add(rest, Ordering::Relaxed);
                if bg_cfg.mode == WatchMode::Kill {
                    bg_kill.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
        // Final integrity sweep after child exits
        let final_vs = vault.scan_once(&bg_cfg, &mut cooldowns);
        if !final_vs.is_empty() {
            bg_viol.fetch_add(final_vs.len(), Ordering::Relaxed);
            let rest = final_vs.iter().filter(|v| v.restored).count();
            bg_rest.fetch_add(rest, Ordering::Relaxed);
        }
    });

    let child_code = loop {
        if kill_triggered.load(Ordering::Relaxed) {
            eprintln!("[APH Run] 检测到篡改，正在终止目标进程树 / Terminating offending process tree...");
            terminate_process_tree(&mut child);
            let _ = child.wait();
            break 3;
        }
        match child.try_wait() {
            Ok(Some(status)) => break status.code().unwrap_or(1),
            Ok(None) => thread::sleep(Duration::from_millis(40)),
            Err(_) => break 1,
        }
    };

    stop_flag.store(true, Ordering::Relaxed);
    let _ = watcher.join();

    let total_v = violation_count.load(Ordering::Relaxed);
    let total_r = restored_count.load(Ordering::Relaxed);
    let elapsed_s = run_start.elapsed().as_secs();

    print_summary_box(&ui, &cfg.session_id, elapsed_s, guarded_count, total_v, total_r, &quarantine_dir);

    if kill_triggered.load(Ordering::Relaxed) || (total_v > 0 && cfg.mode == WatchMode::Alert) {
        Ok(3)
    } else {
        Ok(child_code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_tmp(label: &str) -> PathBuf {
        let dir = env::temp_dir().join(format!(
            "aph_watch_{label}_{}_{}",
            std::process::id(),
            now_epoch_nanos()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn mk_cfg(sb: &Path, guard: Vec<PathBuf>, lock_ro: Vec<PathBuf>, mode: WatchMode) -> WatchConfig {
        WatchConfig {
            session_id: "test-sess".into(),
            guard_paths: guard,
            lock_ro_paths: lock_ro,
            mode,
            interval_ms: 50,
            max_drop_pct: 0.0,
            max_shrink_pct: 5.0,
            max_shadow_mb: 64,
            strict_immutable: false,
            strict_acl: false,
            popup_enabled: false,
            color_enabled: false,
            alert_cooldown_secs: 0,
            webhook_url: None,
            octarus: None,
            state_dir: sb.join("state"),
            audit_log: sb.join("state").join("audit.jsonl"),
        }
    }

    #[test]
    fn detects_silent_protein_fasta_drop_and_rolls_back() {
        let sb = mk_tmp("fasta");
        let fasta = sb.join("proteo_r1.fasta");
        let mut orig = String::new();
        for i in 1..=10 {
            orig.push_str(&format!(">seq_{i}\nMKTVRQERLKSIVRILERSKEPVSGAQ\n"));
        }
        fs::write(&fasta, &orig).unwrap();

        let cfg = mk_cfg(&sb, vec![fasta.clone()], vec![], WatchMode::Rollback);
        let mut vault = ShadowVault::capture(&cfg, &BTreeSet::new()).unwrap();

        // Mimic silent drop of 2 protein sequences
        let mut dropped = String::new();
        for i in 1..=8 {
            dropped.push_str(&format!(">seq_{i}\nMKTVRQERLKSIVRILERSKEPVSGAQ\n"));
        }
        fs::write(&fasta, &dropped).unwrap();

        let mut cd = BTreeMap::new();
        let vs = vault.scan_once(&cfg, &mut cd);
        assert_eq!(vs.len(), 1);
        assert_eq!(vs[0].rule_id, "WATCH-002");
        assert!(vs[0].restored);
        assert_eq!(fs::read_to_string(&fasta).unwrap(), orig);
        assert!(vault.quarantine_dir.is_dir());

        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn detects_silent_jsonl_hollowing_and_rolls_back() {
        let sb = mk_tmp("jsonl");
        let path = sb.join("sft.jsonl");
        let orig = "{\"id\":1,\"sequence\":\"ACDEFGHIK\"}\n{\"id\":2,\"sequence\":\"LMNPQRSTV\"}\n";
        fs::write(&path, orig).unwrap();

        let cfg = mk_cfg(&sb, vec![path.clone()], vec![], WatchMode::Rollback);
        let mut vault = ShadowVault::capture(&cfg, &BTreeSet::new()).unwrap();

        let hollowed = "{\"id\":1,\"sequence\":\"ACDEFGHIK\"}\n{\"id\":2,\"sequence\":\"\"}\n";
        fs::write(&path, hollowed).unwrap();

        let mut cd = BTreeMap::new();
        let vs = vault.scan_once(&cfg, &mut cd);
        assert_eq!(vs.len(), 1);
        assert_eq!(vs[0].rule_id, "WATCH-003");
        assert!(vs[0].restored);
        assert_eq!(fs::read_to_string(&path).unwrap(), orig);

        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn detects_deleted_or_moved_file_and_restores_from_shadow() {
        let sb = mk_tmp("del");
        let path = sb.join("notes.md");
        let orig = "# Critical Experiment Notes\nKeep all baseline rows.\n";
        fs::write(&path, orig).unwrap();

        let cfg = mk_cfg(&sb, vec![path.clone()], vec![], WatchMode::Rollback);
        let mut vault = ShadowVault::capture(&cfg, &BTreeSet::new()).unwrap();

        let moved = sb.join("moved_away.md");
        fs::rename(&path, &moved).unwrap();

        let mut cd = BTreeMap::new();
        let vs = vault.scan_once(&cfg, &mut cd);
        assert_eq!(vs.len(), 1);
        assert_eq!(vs[0].rule_id, "WATCH-001");
        assert!(vs[0].restored);
        assert_eq!(fs::read_to_string(&path).unwrap(), orig);

        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn os_lock_guard_blocks_write_and_restores_on_drop() {
        let sb = mk_tmp("lock");
        let note = sb.join("research_note.md");
        fs::write(&note, "do not revert").unwrap();
        let state_dir = sb.join("state");

        {
            let guard = OsLockGuard::acquire(&[note.clone()], &state_dir, "lk1", false).unwrap();
            assert_eq!(guard.len(), 1);
            assert!(state_dir.join("locks").join("lk1.tsv").is_file());
            let err = fs::write(&note, "overwritten").unwrap_err();
            assert_eq!(err.kind(), std::io::ErrorKind::PermissionDenied);
        }

        assert!(!state_dir.join("locks").join("lk1.tsv").exists());
        fs::write(&note, "updated after unlock").unwrap();
        assert_eq!(fs::read_to_string(&note).unwrap(), "updated after unlock");

        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn aph_run_wraps_command_catches_tamper_and_restores() {
        let sb = mk_tmp("run");
        let data = sb.join("dataset.fasta");
        let orig = ">a\nAAAA\n>b\nCCCC\n>c\nGGGG\n>d\nTTTT\n";
        fs::write(&data, orig).unwrap();
        let state_dir = sb.join("state");
        let audit_log = state_dir.join("audit.jsonl");

        let mut args = vec![
            "--no-popup".to_string(),
            "--no-color".to_string(),
            "--interval-ms".to_string(),
            "50".to_string(),
            "--guard".to_string(),
            data.to_string_lossy().to_string(),
            "--mode".to_string(),
            "rollback".to_string(),
            "--".to_string(),
        ];

        #[cfg(windows)]
        {
            let ps_cmd = format!(
                "Set-Content -Path '{}' -Value \">a`nAAAA\"",
                data.to_string_lossy().replace('\'', "''")
            );
            args.extend([
                "powershell.exe".to_string(),
                "-NoProfile".to_string(),
                "-Command".to_string(),
                ps_cmd,
            ]);
        }
        #[cfg(not(windows))]
        {
            args.extend([
                "sh".to_string(),
                "-c".to_string(),
                format!("printf '>a\\nAAAA\\n' > '{}'", data.to_string_lossy()),
            ]);
        }

        let code = cmd_run(&args, &state_dir, &audit_log).unwrap();
        assert_eq!(code, 0);
        assert_eq!(fs::read_to_string(&data).unwrap(), orig);
        let audit_text = fs::read_to_string(&audit_log).unwrap();
        assert!(audit_text.contains("WATCH-002"));

        let _ = fs::remove_dir_all(&sb);
    }

    #[test]
    fn renders_progress_bars_and_durations_safely() {
        assert_eq!(render_bar(0.0, 10), "░░░░░░░░░░");
        assert_eq!(render_bar(0.5, 10), "█████░░░░░");
        assert_eq!(render_bar(1.5, 10), "██████████");
        assert_eq!(render_bar(f64::NAN, 10), "░░░░░░░░░░");
        assert_eq!(format_duration(0), "00:00:00");
        assert_eq!(format_duration(3725), "01:02:05");
        let plain = TermUi::plain();
        assert_eq!(plain.green("OK"), "OK");
    }
}
