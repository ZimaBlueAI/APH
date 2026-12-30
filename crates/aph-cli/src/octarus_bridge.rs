//! Opt-in zero-dependency loopback HMAC-SHA256 bridge pushing strictly redacted
//! P0/P1 sensor alerts to Octarus `POST /api/v1/operator/security/aph-events`.
//! Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates.
//!
//! Security invariants:
//! - Loopback plain HTTP only (`http://127.0.0.1:<port>`, `localhost`, `[::1]`).
//! - Secrets are loaded ONLY from environment variables, never CLI flags:
//!   `OCTARUS_APH_BRIDGE_HMAC_SECRET` (>= 32 bytes) or `OCTARUS_OPERATOR_ADMIN_TOKEN`.
//! - Payloads never carry raw commands, file paths, file contents, URLs, or secrets.

use std::env;
use std::fmt;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const APH_EVENTS_PATH: &str = "/api/v1/operator/security/aph-events";
const MIN_HMAC_SECRET_LEN: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_RESPONSE_BYTES: u64 = 16 * 1024;
const MAX_TOKEN_LEN: usize = 128;

static AUDIT_SEQ: AtomicU64 = AtomicU64::new(1);

const SHA256_K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

/// Pure-Rust FIPS 180-4 SHA-256 digest.
pub fn sha256(data: &[u8]) -> [u8; 32] {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0x00);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(SHA256_K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let hashed = sha256(key);
        k_block[..32].copy_from_slice(&hashed);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Vec::with_capacity(64 + message.len());
    let mut outer = [0u8; 64 + 32];
    for i in 0..64 {
        inner.push(k_block[i] ^ 0x36);
        outer[i] = k_block[i] ^ 0x5c;
    }
    inner.extend_from_slice(message);
    let inner_hash = sha256(&inner);
    outer[64..].copy_from_slice(&inner_hash);
    sha256(&outer)
}

/// Lowercase hexadecimal encoding.
pub fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackTarget {
    pub host_header: String,
    pub socket_addr: SocketAddr,
}

/// Strictly validates that `url` targets loopback plain HTTP only
/// (`http://127.0.0.1:<port>`, `http://localhost:<port>`, or `http://[::1]:<port>`).
/// Rejects `https://`, userinfo (`@`), queries (`?`), fragments (`#`), control chars,
/// non-loopback hosts, and arbitrary paths.
pub fn parse_loopback_target(url: &str) -> Result<LoopbackTarget, String> {
    let trimmed = url.trim();
    if trimmed.is_empty() {
        return Err("Octarus bridge URL must not be empty".to_string());
    }
    if !trimmed.is_ascii() || trimmed.bytes().any(|b| b <= 0x20 || b == 0x7f) {
        return Err("Octarus bridge URL contains invalid or control characters".to_string());
    }
    if trimmed.contains('@') || trimmed.contains('?') || trimmed.contains('#') {
        return Err("Octarus bridge URL forbids userinfo, query, and fragment".to_string());
    }
    let rest = trimmed
        .strip_prefix("http://")
        .ok_or_else(|| "Octarus bridge URL must use http:// loopback origin".to_string())?;

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, ""),
    };
    if !path.is_empty() && path != "/" && path != APH_EVENTS_PATH {
        return Err(format!(
            "Octarus bridge URL path must be empty, '/', or '{APH_EVENTS_PATH}'"
        ));
    }

    let (host_header, socket_addr) = if let Some(v6_rest) = authority.strip_prefix('[') {
        let (addr, port_s) = v6_rest
            .split_once("]:")
            .ok_or_else(|| "Octarus loopback IPv6 URL must be http://[::1]:<port>".to_string())?;
        if addr != "::1" {
            return Err("Octarus bridge accepts loopback IPv6 [::1] only".to_string());
        }
        let port = parse_port(port_s)?;
        (
            format!("[::1]:{port}"),
            SocketAddr::from((Ipv6Addr::LOCALHOST, port)),
        )
    } else {
        let (host, port_s) = authority
            .split_once(':')
            .ok_or_else(|| "Octarus loopback URL must include an explicit :<port>".to_string())?;
        let port = parse_port(port_s)?;
        match host.to_ascii_lowercase().as_str() {
            "127.0.0.1" => (
                format!("127.0.0.1:{port}"),
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            ),
            "localhost" => (
                format!("localhost:{port}"),
                SocketAddr::from((Ipv4Addr::LOCALHOST, port)),
            ),
            _ => {
                return Err(
                    "Octarus bridge accepts loopback hosts only (127.0.0.1, localhost, [::1])"
                        .to_string(),
                )
            }
        }
    };

    Ok(LoopbackTarget {
        host_header,
        socket_addr,
    })
}

fn parse_port(s: &str) -> Result<u16, String> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!("invalid port in Octarus bridge URL: {s}"));
    }
    let port: u16 = s
        .parse()
        .map_err(|_| format!("invalid port in Octarus bridge URL: {s}"))?;
    if port == 0 {
        return Err("Octarus bridge port must be 1..=65535".to_string());
    }
    Ok(port)
}

#[derive(Clone)]
pub struct OctarusConfig {
    pub target: LoopbackTarget,
    pub lease_id: Option<String>,
    hmac_secret: Option<Vec<u8>>,
    admin_token: Option<String>,
}

impl fmt::Debug for OctarusConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OctarusConfig")
            .field("target", &self.target)
            .field("lease_id", &self.lease_id)
            .field("hmac_secret_set", &self.hmac_secret.is_some())
            .field("admin_token_set", &self.admin_token.is_some())
            .finish()
    }
}

impl OctarusConfig {
    /// Loads opt-in bridge settings from CLI flags (`--notify-octarus`, `--octarus-lease`)
    /// and environment variables (`APH_OCTARUS_URL`, `APH_OCTARUS_LEASE_ID`,
    /// `OCTARUS_APH_BRIDGE_HMAC_SECRET`, `OCTARUS_OPERATOR_ADMIN_TOKEN`).
    /// Returns `Ok(None)` when no target URL is configured.
    pub fn from_cli_and_env(
        url_flag: Option<&str>,
        lease_flag: Option<&str>,
    ) -> Result<Option<Self>, String> {
        let env_url = env::var("APH_OCTARUS_URL").ok();
        let raw_url = url_flag
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| env_url.as_deref().map(str::trim).filter(|s| !s.is_empty()));
        let Some(url) = raw_url else {
            return Ok(None);
        };

        let target = parse_loopback_target(url)?;
        let env_lease = env::var("APH_OCTARUS_LEASE_ID").ok();
        let lease_id = lease_flag
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .or_else(|| env_lease.as_deref().map(str::trim).filter(|s| !s.is_empty()))
            .map(|s| sanitize_token(s, ""))
            .filter(|s| !s.is_empty());

        let hmac_secret = match env::var("OCTARUS_APH_BRIDGE_HMAC_SECRET") {
            Ok(v) if !v.is_empty() => {
                if v.len() < MIN_HMAC_SECRET_LEN {
                    return Err(format!(
                        "OCTARUS_APH_BRIDGE_HMAC_SECRET must be at least {MIN_HMAC_SECRET_LEN} bytes"
                    ));
                }
                Some(v.into_bytes())
            }
            _ => None,
        };

        let admin_token = env::var("OCTARUS_OPERATOR_ADMIN_TOKEN")
            .ok()
            .filter(|s| !s.is_empty());

        Ok(Some(Self {
            target,
            lease_id,
            hmac_secret,
            admin_token,
        }))
    }
}

/// Strictly redacted sensor event matching Octarus `aphbridge.SensorEvent`
/// (`DisallowUnknownFields`). Contains zero raw commands, paths, or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RedactedSensorEvent {
    pub ts_epoch_s: i64,
    pub audit_id: String,
    pub agent: String,
    pub event: String,
    pub tool: String,
    pub decision: String,
    pub rule_id: String,
    pub category: String,
    pub severity: String,
    pub lease_id: Option<String>,
    pub pid: Option<u32>,
    pub sha256_prefix: Option<String>,
}

impl RedactedSensorEvent {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        agent: &str,
        event: &str,
        tool: &str,
        decision: &str,
        rule_id: &str,
        category: &str,
        severity: &str,
        lease_id: Option<&str>,
        pid: Option<u32>,
    ) -> Self {
        let sev = match severity.trim().to_ascii_lowercase().as_str() {
            "p0" | "critical" | "high" => "p0",
            "p2" | "low" | "info" => "p2",
            _ => "p1",
        };
        let rule = sanitize_token(rule_id, "APH-ALERT");
        Self {
            ts_epoch_s: now_epoch_s() as i64,
            audit_id: make_audit_id(&rule),
            agent: sanitize_token(agent, "unknown"),
            event: sanitize_token(event, "host_guard"),
            tool: sanitize_token(tool, "aph"),
            decision: sanitize_token(decision, "deny"),
            rule_id: rule,
            category: sanitize_token(category, "security"),
            severity: sev.to_string(),
            lease_id: lease_id
                .map(|s| sanitize_token(s, ""))
                .filter(|s| !s.is_empty()),
            pid: pid.filter(|&p| p > 0),
            sha256_prefix: None,
        }
    }
}

/// Keeps only conservative safe ASCII token bytes (`a-zA-Z0-9._:-`), capped at 128 bytes.
/// Guarantees paths, whitespace, control characters, quotes, and JSON metacharacters
/// cannot pass into any emitted event field.
pub fn sanitize_token(raw: &str, fallback: &str) -> String {
    let mut out = String::with_capacity(raw.len().min(MAX_TOKEN_LEN));
    for b in raw.bytes() {
        if out.len() >= MAX_TOKEN_LEN {
            break;
        }
        if b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-') {
            out.push(b as char);
        } else if !out.is_empty() && !out.ends_with('_') {
            out.push('_');
        }
    }
    while out.ends_with('_') {
        out.pop();
    }
    if out.is_empty() {
        fallback.to_string()
    } else {
        out
    }
}

/// Parses a decimal or `0x`-prefixed hexadecimal PID string safely.
pub fn parse_pid_str(raw: &str) -> Option<u32> {
    let s = raw.trim();
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(hex, 16).ok().filter(|&p| p > 0)
    } else {
        s.parse::<u32>().ok().filter(|&p| p > 0)
    }
}

pub fn make_audit_id(prefix: &str) -> String {
    let seq = AUDIT_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0);
    let tag = sanitize_token(prefix, "aph");
    let raw = format!("aph-{tag}-{nanos}-{}-{seq}", std::process::id());
    if raw.len() <= MAX_TOKEN_LEN {
        raw
    } else {
        raw[..MAX_TOKEN_LEN].to_string()
    }
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Serializes strictly the allowed `aphbridge.SensorEvent` JSON fields.
pub fn format_event_json(ev: &RedactedSensorEvent) -> String {
    let audit_id = sanitize_token(&ev.audit_id, "aph-evt");
    let agent = sanitize_token(&ev.agent, "unknown");
    let event = sanitize_token(&ev.event, "host_guard");
    let tool = sanitize_token(&ev.tool, "aph");
    let decision = sanitize_token(&ev.decision, "deny");
    let rule_id = sanitize_token(&ev.rule_id, "APH-ALERT");
    let category = sanitize_token(&ev.category, "security");
    let severity = match ev.severity.trim().to_ascii_lowercase().as_str() {
        "p0" => "p0",
        "p2" => "p2",
        _ => "p1",
    };

    let mut out = format!(
        "{{\"ts_epoch_s\":{},\"audit_id\":\"{audit_id}\",\"agent\":\"{agent}\",\"event\":\"{event}\",\"tool\":\"{tool}\",\"decision\":\"{decision}\",\"rule_id\":\"{rule_id}\",\"category\":\"{category}\",\"severity\":\"{severity}\"",
        ev.ts_epoch_s
    );
    if let Some(ref lease) = ev.lease_id {
        let clean = sanitize_token(lease, "");
        if !clean.is_empty() {
            out.push_str(&format!(",\"lease_id\":\"{clean}\""));
        }
    }
    if let Some(pid) = ev.pid.filter(|&p| p > 0) {
        out.push_str(&format!(",\"pid\":{pid}"));
    }
    if let Some(ref pref) = ev.sha256_prefix {
        let clean: String = pref
            .bytes()
            .filter(|b| b.is_ascii_hexdigit())
            .take(16)
            .map(|b| (b as char).to_ascii_lowercase())
            .collect();
        if !clean.is_empty() {
            out.push_str(&format!(",\"sha256_prefix\":\"{clean}\""));
        }
    }
    out.push('}');
    out
}

/// Sends a strictly redacted event to Octarus over loopback HTTP/1.1 with a
/// 2-second connect/read/write timeout and 16 KiB response cap.
pub fn send_event(cfg: &OctarusConfig, ev: &RedactedSensorEvent) -> Result<u16, String> {
    let body = format_event_json(ev);
    let mut auth_headers = String::new();
    if let Some(ref secret) = cfg.hmac_secret {
        let ts = now_epoch_s().to_string();
        let mut signing_input = Vec::with_capacity(ts.len() + 1 + body.len());
        signing_input.extend_from_slice(ts.as_bytes());
        signing_input.push(b'.');
        signing_input.extend_from_slice(body.as_bytes());
        let sig = hex_lower(&hmac_sha256(secret, &signing_input));
        auth_headers.push_str(&format!(
            "X-APH-Timestamp: {ts}\r\nX-APH-Signature: sha256={sig}\r\n"
        ));
    } else if let Some(ref token) = cfg.admin_token {
        if token.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err("OCTARUS_OPERATOR_ADMIN_TOKEN contains control characters".to_string());
        }
        auth_headers.push_str(&format!(
            "X-Operator-Admin-Token: {token}\r\nOrigin: http://{}\r\n",
            cfg.target.host_header
        ));
    } else {
        return Err(
            "OCTARUS_APH_BRIDGE_HMAC_SECRET (>= 32 bytes) or OCTARUS_OPERATOR_ADMIN_TOKEN must be set"
                .to_string(),
        );
    }

    let request = format!(
        "POST {APH_EVENTS_PATH} HTTP/1.1\r\n\
         Host: {}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         {auth_headers}\r\n\
         {body}",
        cfg.target.host_header,
        body.len()
    );

    let mut stream = TcpStream::connect_timeout(&cfg.target.socket_addr, IO_TIMEOUT)
        .map_err(|e| format!("failed connecting to Octarus loopback bridge: {e}"))?;
    let _ = stream.set_read_timeout(Some(IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(IO_TIMEOUT));
    stream
        .write_all(request.as_bytes())
        .map_err(|e| format!("failed sending APH event to Octarus: {e}"))?;
    let _ = stream.flush();

    let mut resp_buf = Vec::new();
    stream
        .take(MAX_RESPONSE_BYTES)
        .read_to_end(&mut resp_buf)
        .map_err(|e| format!("failed reading Octarus response: {e}"))?;
    let status = parse_http_status(&resp_buf)?;
    if (200..300).contains(&status) {
        Ok(status)
    } else {
        Err(format!("Octarus APH bridge rejected event with HTTP {status}"))
    }
}

fn parse_http_status(raw: &[u8]) -> Result<u16, String> {
    let text = String::from_utf8_lossy(raw);
    let first_line = text
        .lines()
        .next()
        .ok_or_else(|| "empty HTTP response from Octarus APH bridge".to_string())?;
    let mut parts = first_line.split_whitespace();
    let proto = parts.next().unwrap_or("");
    if !proto.starts_with("HTTP/1.") {
        return Err("unexpected HTTP response protocol from Octarus APH bridge".to_string());
    }
    let code_s = parts
        .next()
        .ok_or_else(|| "missing HTTP status code from Octarus APH bridge".to_string())?;
    code_s
        .parse::<u16>()
        .map_err(|_| format!("invalid HTTP status code from Octarus APH bridge: {code_s}"))
}

/// Best-effort alert emission helper for APH sensor loops.
/// Does nothing when `cfg` is `None`. Logs a concise stderr warning on failure.
pub fn emit_if_configured(cfg: Option<&OctarusConfig>, ev: &RedactedSensorEvent) {
    let Some(c) = cfg else {
        return;
    };
    if let Err(err) = send_event(c, ev) {
        eprintln!("[APH->Octarus] emit warning ({}): {err}", ev.rule_id);
    }
}

/// CLI handler for `aph notify-octarus`.
pub fn cmd_notify_octarus(args: &[String]) -> Result<(), String> {
    let mut url: Option<String> = None;
    let mut lease: Option<String> = None;
    let mut agent = "aph-cli".to_string();
    let mut event = "host_guard".to_string();
    let mut tool = "aph".to_string();
    let mut decision = "deny".to_string();
    let mut rule = String::new();
    let mut severity = "p1".to_string();
    let mut category = "security".to_string();
    let mut pid: Option<u32> = None;
    let mut sha256_prefix: Option<String> = None;
    let mut audit_id: Option<String> = None;
    let mut dry_run = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--url" if i + 1 < args.len() => {
                url = Some(args[i + 1].clone());
                i += 2;
            }
            "--lease" if i + 1 < args.len() => {
                lease = Some(args[i + 1].clone());
                i += 2;
            }
            "--agent" if i + 1 < args.len() => {
                agent = args[i + 1].clone();
                i += 2;
            }
            "--event" if i + 1 < args.len() => {
                event = args[i + 1].clone();
                i += 2;
            }
            "--tool" if i + 1 < args.len() => {
                tool = args[i + 1].clone();
                i += 2;
            }
            "--decision" if i + 1 < args.len() => {
                decision = args[i + 1].clone();
                i += 2;
            }
            "--rule" if i + 1 < args.len() => {
                rule = args[i + 1].clone();
                i += 2;
            }
            "--severity" if i + 1 < args.len() => {
                severity = args[i + 1].clone();
                i += 2;
            }
            "--category" if i + 1 < args.len() => {
                category = args[i + 1].clone();
                i += 2;
            }
            "--pid" if i + 1 < args.len() => {
                pid = Some(
                    parse_pid_str(&args[i + 1])
                        .ok_or_else(|| "invalid --pid value".to_string())?,
                );
                i += 2;
            }
            "--sha256-prefix" if i + 1 < args.len() => {
                sha256_prefix = Some(args[i + 1].clone());
                i += 2;
            }
            "--audit-id" if i + 1 < args.len() => {
                audit_id = Some(args[i + 1].clone());
                i += 2;
            }
            "--dry-run" => {
                dry_run = true;
                i += 1;
            }
            "--help" | "-h" => {
                println!(
                    "用法 / Usage:\n  aph notify-octarus --url http://127.0.0.1:<port> --rule <RULE_ID> [--severity p0|p1|p2] [--lease <ID>] [--agent <NAME>] [--category <CAT>] [--event <EV>] [--tool <TOOL>] [--decision <DEC>] [--pid <PID>] [--sha256-prefix <HEX>] [--dry-run]\n\
                     认证仅读取环境变量 / Auth via env only:\n  OCTARUS_APH_BRIDGE_HMAC_SECRET (>=32 bytes) or OCTARUS_OPERATOR_ADMIN_TOKEN"
                );
                return Ok(());
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    if rule.trim().is_empty() {
        return Err("missing required --rule <RULE_ID>".to_string());
    }
    let sev_low = severity.trim().to_ascii_lowercase();
    if !matches!(sev_low.as_str(), "p0" | "p1" | "p2") {
        return Err(format!("invalid --severity `{severity}` (expected p0|p1|p2)"));
    }

    let cfg = OctarusConfig::from_cli_and_env(url.as_deref(), lease.as_deref())?
        .ok_or_else(|| "missing target URL: pass --url http://127.0.0.1:<port> or set APH_OCTARUS_URL".to_string())?;

    let mut ev = RedactedSensorEvent::new(
        &agent,
        &event,
        &tool,
        &decision,
        &rule,
        &category,
        &sev_low,
        cfg.lease_id.as_deref(),
        pid,
    );
    if let Some(id) = audit_id {
        ev.audit_id = sanitize_token(&id, &ev.audit_id);
    }
    ev.sha256_prefix = sha256_prefix;

    if dry_run {
        println!("{}", format_event_json(&ev));
        return Ok(());
    }

    let status = send_event(&cfg, &ev)?;
    println!(
        "{{\"sent\":true,\"http_status\":{status},\"audit_id\":\"{}\",\"rule_id\":\"{}\",\"severity\":\"{}\"}}",
        ev.audit_id, ev.rule_id, ev.severity
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn sha256_matches_fips_180_4_vectors() {
        assert_eq!(
            hex_lower(&sha256(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            hex_lower(&sha256(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            hex_lower(&sha256(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vectors() {
        // Test case 1
        let k1 = [0x0bu8; 20];
        assert_eq!(
            hex_lower(&hmac_sha256(&k1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test case 2
        assert_eq!(
            hex_lower(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        // Test case 6 (key longer than 64-byte block size)
        let k6 = [0xaau8; 131];
        assert_eq!(
            hex_lower(&hmac_sha256(
                &k6,
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
    }

    #[test]
    fn loopback_url_validator_rejects_unsafe_targets() {
        assert!(parse_loopback_target("http://127.0.0.1:8080").is_ok());
        assert!(parse_loopback_target("http://localhost:9001/").is_ok());
        assert!(parse_loopback_target("http://[::1]:8080/api/v1/operator/security/aph-events").is_ok());

        for bad in [
            "",
            "https://127.0.0.1:8080",
            "http://192.168.1.5:8080",
            "http://example.com:8080",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080#frag",
            "http://127.0.0.1:8080/other/path",
            "http://127.0.0.1:0",
            "http://127.0.0.1",
            "http://[::2]:8080",
            "http://127.0.0.1:8080\r\nInjected: 1",
        ] {
            assert!(parse_loopback_target(bad).is_err(), "expected rejection for {bad:?}");
        }
    }

    #[test]
    fn redacted_event_json_strips_paths_and_contains_only_schema_fields() {
        let ev = RedactedSensorEvent::new(
            r"claude C:\Users\me\.ssh\id_rsa",
            "host_guard",
            "sandbox",
            "deny",
            "READ-SNOOP-001",
            "credentials",
            "p0",
            Some("lease-abc-123"),
            Some(4242),
        );
        let j = format_event_json(&ev);
        assert!(j.contains("\"rule_id\":\"READ-SNOOP-001\""));
        assert!(j.contains("\"severity\":\"p0\""));
        assert!(j.contains("\"lease_id\":\"lease-abc-123\""));
        assert!(j.contains("\"pid\":4242"));
        assert!(!j.contains("command"));
        assert!(!j.contains("object_path"));
        assert!(!j.contains('\\'));
        assert!(!j.contains('/'));
        assert!(sanitize_token("a b/c\\d\n", "x") == "a_b_c_d");
        assert_eq!(parse_pid_str("0x1024"), Some(0x1024));
        assert_eq!(parse_pid_str("888"), Some(888));
        assert_eq!(parse_pid_str("0"), None);
    }

    #[test]
    fn loopback_round_trip_sends_valid_hmac_signature() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let secret = b"aph-test-loopback-hmac-secret-32b".to_vec();
        let secret_srv = secret.clone();

        let handle = thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap();
            let raw = String::from_utf8_lossy(&buf[..n]).to_string();
            let (head, body) = raw.split_once("\r\n\r\n").unwrap();
            assert!(head.starts_with("POST /api/v1/operator/security/aph-events HTTP/1.1"));

            let mut ts = "";
            let mut sig = "";
            for line in head.lines() {
                if let Some(v) = line.strip_prefix("X-APH-Timestamp: ") {
                    ts = v.trim();
                } else if let Some(v) = line.strip_prefix("X-APH-Signature: ") {
                    sig = v.trim();
                }
            }
            assert!(!ts.is_empty());
            let want = format!(
                "sha256={}",
                hex_lower(&hmac_sha256(&secret_srv, format!("{ts}.{body}").as_bytes()))
            );
            assert_eq!(sig, want);
            assert!(body.contains("\"rule_id\":\"READ-SNOOP-001\""));
            assert!(!body.contains("id_rsa"));

            stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}")
                .unwrap();
        });

        let cfg = OctarusConfig {
            target: parse_loopback_target(&format!("http://127.0.0.1:{}", addr.port())).unwrap(),
            lease_id: Some("lease-1".to_string()),
            hmac_secret: Some(secret),
            admin_token: None,
        };
        let ev = RedactedSensorEvent::new(
            "claude",
            "host_guard",
            "sandbox",
            "deny",
            "READ-SNOOP-001",
            "credentials",
            "p0",
            cfg.lease_id.as_deref(),
            Some(0x1024),
        );
        let status = send_event(&cfg, &ev).unwrap();
        assert_eq!(status, 200);
        handle.join().unwrap();
    }
}
