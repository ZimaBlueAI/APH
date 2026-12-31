//! Loopback-only zero-dependency domain-allowlist forward proxy (`aph net-proxy`).
//! Blocks GeoIP lookups, telemetry hosts, private/LAN/metadata IP access, raw IP bypass,
//! and DNS rebinding, forwarding only allowlisted destinations (optionally through an
//! upstream HTTP CONNECT or SOCKS5h proxy so DNS resolves remotely with zero local DNS leak).
//! Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates, NO TLS interception.

use crate::host_guard::{GEOIP_DOMAINS, TELEMETRY_DOMAINS};
use crate::octarus_bridge::{emit_if_configured, OctarusConfig, RedactedSensorEvent};
use crate::terminal::TermUi;
use aph_audit::write_audit_entry;
use aph_core::{AgentKind, DecisionKind, HookEventKind, NormalizedEvent, PolicyDecision};
use aph_policy::{parse_simple_toml, AuditConfig};
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const MAX_CONCURRENT_CONNS: usize = 256;
const MAX_HEADER_BYTES: usize = 16 * 1024;
const IO_TIMEOUT_SECS: u64 = 15;
const CONNECT_TIMEOUT_SECS: u64 = 10;

pub const DEFAULT_AI_API_ALLOW_DOMAINS: &[&str] = &[
    "api.openai.com",
    "auth.openai.com",
    "chatgpt.com",
    "api.anthropic.com",
    "claude.ai",
    "generativelanguage.googleapis.com",
    "aiplatform.googleapis.com",
    "api.deepseek.com",
    "api.x.ai",
    "openrouter.ai",
    "api.github.com",
    "copilot-proxy.githubusercontent.com",
    "api2.cursor.sh",
    "cursor.sh",
];

const EXTRA_TELEMETRY_DOMAINS: &[&str] = &[
    "dc.services.visualstudio.com",
    "vortex.data.microsoft.com",
    "mobile.events.data.microsoft.com",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamProxy {
    HttpConnect { host: String, port: u16 },
    Socks5 { host: String, port: u16 },
}

impl UpstreamProxy {
    pub fn display_safe(&self) -> String {
        match self {
            Self::HttpConnect { host, port } => format!("http://{host}:{port}"),
            Self::Socks5 { host, port } => format!("socks5h://{host}:{port}"),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NetProxyConfig {
    pub bind_addr: String,
    pub upstream: Option<UpstreamProxy>,
    pub require_upstream: bool,
    pub offline_local_only: bool,
    pub allow_loopback: bool,
    pub allow_loopback_ports: Vec<u16>,
    pub allow_domains: Vec<String>,
    pub deny_raw_ip: bool,
    pub audit_log: PathBuf,
    pub octarus: Option<OctarusConfig>,
    pub quiet: bool,
}

impl NetProxyConfig {
    pub fn default_with_audit(audit_log: PathBuf) -> Self {
        Self {
            bind_addr: "127.0.0.1:18080".to_string(),
            upstream: None,
            require_upstream: false,
            offline_local_only: false,
            allow_loopback: true,
            allow_loopback_ports: Vec::new(),
            allow_domains: DEFAULT_AI_API_ALLOW_DOMAINS
                .iter()
                .map(|s| s.to_string())
                .collect(),
            deny_raw_ip: true,
            audit_log,
            octarus: None,
            quiet: false,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyDecision {
    pub allowed: bool,
    pub rule_id: &'static str,
    pub reason: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProxyRequest {
    Connect {
        host: String,
        port: u16,
    },
    HttpForward {
        method: String,
        host: String,
        port: u16,
        origin_request_line: String,
        headers: Vec<(String, String)>,
    },
}

pub struct EmbeddedProxyHandle {
    pub listen_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    denied: Arc<AtomicUsize>,
    join: Option<thread::JoinHandle<()>>,
}

impl EmbeddedProxyHandle {
    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.listen_addr)
    }

    pub fn shutdown(mut self) -> usize {
        self.stop.store(true, Ordering::Release);
        // Unblock accept() with a quick loopback wake-up connection.
        let _ = TcpStream::connect_timeout(&self.listen_addr, Duration::from_millis(250));
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
        self.denied.load(Ordering::Acquire)
    }
}

fn now_epoch_s() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn normalize_host(raw: &str) -> String {
    let mut h = raw.trim().to_ascii_lowercase();
    if h.starts_with('[') && h.ends_with(']') && h.len() >= 2 {
        h = h[1..h.len() - 1].to_string();
    }
    h.trim_end_matches('.').to_string()
}

fn split_host_port_strict(authority: &str, default_port: Option<u16>) -> Result<(String, u16), String> {
    let s = authority.trim();
    if s.is_empty() {
        return Err("empty authority".to_string());
    }
    if let Some(rest) = s.strip_prefix('[') {
        let Some((ip_part, tail)) = rest.split_once(']') else {
            return Err(format!("invalid IPv6 authority: {s}"));
        };
        if ip_part.is_empty() {
            return Err("empty IPv6 host".to_string());
        }
        if tail.is_empty() {
            let port = default_port.ok_or_else(|| format!("missing port in authority: {s}"))?;
            return Ok((ip_part.to_ascii_lowercase(), port));
        }
        let Some(port_s) = tail.strip_prefix(':') else {
            return Err(format!("invalid IPv6 port separator: {s}"));
        };
        let port = port_s
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("invalid port: {port_s}"))?;
        return Ok((ip_part.to_ascii_lowercase(), port));
    }

    if let Some((host, port_s)) = s.rsplit_once(':') {
        if host.contains(':') {
            // Unbracketed IPv6 literal
            let port = default_port.ok_or_else(|| format!("ambiguous IPv6 authority: {s}"))?;
            return Ok((s.to_ascii_lowercase(), port));
        }
        let port = port_s
            .parse::<u16>()
            .ok()
            .filter(|&p| p > 0)
            .ok_or_else(|| format!("invalid port: {port_s}"))?;
        let norm = normalize_host(host);
        if norm.is_empty() {
            return Err("empty host".to_string());
        }
        return Ok((norm, port));
    }

    let port = default_port.ok_or_else(|| format!("missing port in authority: {s}"))?;
    Ok((normalize_host(s), port))
}

/// Parse `http://host:port`, `socks5://host:port`, or `socks5h://host:port`.
pub fn parse_upstream_url(raw: &str) -> Result<UpstreamProxy, String> {
    let trimmed = raw.trim();
    let (scheme, rest) = trimmed
        .split_once("://")
        .ok_or_else(|| format!("upstream URL 缺少协议头 (http:// | socks5:// | socks5h://): {trimmed}"))?;
    let authority = rest.split('/').next().unwrap_or(rest).trim();
    if authority.contains('@') {
        return Err("upstream URL 暂不支持内嵌凭据（请使用本地免密回环上游代理）".to_string());
    }
    let (host, port) = split_host_port_strict(authority, None)
        .map_err(|e| format!("upstream URL 地址无效 ({trimmed}): {e}"))?;
    match scheme.to_ascii_lowercase().as_str() {
        "http" => Ok(UpstreamProxy::HttpConnect { host, port }),
        "socks5" | "socks5h" => Ok(UpstreamProxy::Socks5 { host, port }),
        other => Err(format!("不支持的 upstream 协议: {other} (仅支持 http/socks5/socks5h)")),
    }
}

/// Return true if `ip` belongs to private LAN, link-local, CGNAT, unspecified, multicast, or reserved ranges.
/// Loopback (`127.0.0.0/8`, `::1`) is evaluated separately by `ip.is_loopback()`.
pub fn is_private_or_special_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_private_or_special_ipv4(v4),
        IpAddr::V6(v6) => {
            if let Some(mapped) = v6.to_ipv4_mapped() {
                return mapped.is_loopback() || is_private_or_special_ipv4(mapped);
            }
            let seg = v6.segments();
            let is_unspecified = v6.is_unspecified();
            let is_ula = (seg[0] & 0xfe00) == 0xfc00;
            let is_link_local = (seg[0] & 0xffc0) == 0xfe80;
            let is_multicast = v6.is_multicast();
            is_unspecified || is_ula || is_link_local || is_multicast
        }
    }
}

fn is_private_or_special_ipv4(v4: Ipv4Addr) -> bool {
    let o = v4.octets();
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 168)
        || o[0] >= 224
}

/// Case-insensitive exact match or dot-boundary suffix match.
/// `domain_matches("api.openai.com", "openai.com") == true`
/// `domain_matches("evilopenai.com", "openai.com") == false`
pub fn domain_matches(host: &str, rule: &str) -> bool {
    let h = normalize_host(host);
    let r = normalize_host(rule);
    let r = r.trim_start_matches('.');
    if h.is_empty() || r.is_empty() {
        return false;
    }
    if h == r {
        return true;
    }
    h.len() > r.len()
        && h.ends_with(r)
        && h.as_bytes()[h.len() - r.len() - 1] == b'.'
}

/// Pure, unit-testable proxy egress policy evaluator.
pub fn evaluate_proxy_target(host: &str, port: u16, cfg: &NetProxyConfig) -> ProxyDecision {
    let h = normalize_host(host);
    if h.is_empty() || port == 0 {
        return ProxyDecision {
            allowed: false,
            rule_id: "NET-INVALID-001",
            reason: "empty host or zero port".to_string(),
        };
    }

    let parsed_ip = h.parse::<IpAddr>().ok();
    let is_loopback = h == "localhost"
        || h.ends_with(".localhost")
        || parsed_ip.map(|ip| ip.is_loopback()).unwrap_or(false);

    if is_loopback {
        if !cfg.allow_loopback {
            return ProxyDecision {
                allowed: false,
                rule_id: "NET-LOOPBACK-001",
                reason: "loopback access disabled by proxy policy".to_string(),
            };
        }
        if !cfg.allow_loopback_ports.is_empty() && !cfg.allow_loopback_ports.contains(&port) {
            return ProxyDecision {
                allowed: false,
                rule_id: "NET-LOOPBACK-PORT-001",
                reason: format!("loopback port {port} not in allow_loopback_ports"),
            };
        }
        return ProxyDecision {
            allowed: true,
            rule_id: "ALLOW-LOOPBACK",
            reason: "loopback allowed".to_string(),
        };
    }

    if cfg.offline_local_only {
        return ProxyDecision {
            allowed: false,
            rule_id: "NET-OFFLINE-001",
            reason: "offline-local-only mode denies all external destinations".to_string(),
        };
    }

    if let Some(ip) = parsed_ip {
        if is_private_or_special_ip(ip) {
            return ProxyDecision {
                allowed: false,
                rule_id: "NET-LAN-BLOCK-001",
                reason: "private/LAN/link-local/metadata IP blocked".to_string(),
            };
        }
        if cfg.deny_raw_ip {
            return ProxyDecision {
                allowed: false,
                rule_id: "NET-RAW-IP-001",
                reason: "direct raw public IP bypass blocked".to_string(),
            };
        }
    }

    if GEOIP_DOMAINS.iter().any(|d| domain_matches(&h, d))
        || h.starts_with("geoip.")
        || h.starts_with("geolocation.")
    {
        return ProxyDecision {
            allowed: false,
            rule_id: "NET-GEOIP-001",
            reason: "GeoIP/public-IP lookup domain blocked".to_string(),
        };
    }

    if TELEMETRY_DOMAINS
        .iter()
        .chain(EXTRA_TELEMETRY_DOMAINS.iter())
        .any(|d| {
            if d.ends_with('.') {
                h.starts_with(d) || h.contains(&format!(".{d}"))
            } else {
                h.contains(d)
            }
        })
    {
        return ProxyDecision {
            allowed: false,
            rule_id: "NET-TELEMETRY-001",
            reason: "telemetry endpoint blocked".to_string(),
        };
    }

    if !cfg.allow_domains.iter().any(|d| domain_matches(&h, d)) {
        return ProxyDecision {
            allowed: false,
            rule_id: "NET-ALLOWLIST-001",
            reason: "destination domain not in allowlist".to_string(),
        };
    }

    ProxyDecision {
        allowed: true,
        rule_id: "ALLOW-WHITELIST",
        reason: "allowlisted API domain".to_string(),
    }
}

/// Parse an HTTP proxy request head (`CONNECT host:port ...` or absolute-URI HTTP request).
pub fn parse_proxy_request_head(head: &str) -> Result<ProxyRequest, String> {
    let mut lines = head.lines();
    let req_line = lines
        .next()
        .map(str::trim_end)
        .filter(|l| !l.is_empty())
        .ok_or_else(|| "empty HTTP request line".to_string())?;
    let parts: Vec<&str> = req_line.split_whitespace().collect();
    if parts.len() < 3 {
        return Err(format!("malformed request line: {req_line}"));
    }
    let method = parts[0].to_ascii_uppercase();
    let target = parts[1];
    let version = parts[2];
    if !version.starts_with("HTTP/1.") {
        return Err(format!("unsupported HTTP version: {version}"));
    }

    if method == "CONNECT" {
        let (host, port) = split_host_port_strict(target, None)?;
        return Ok(ProxyRequest::Connect { host, port });
    }

    let mut headers = Vec::new();
    let mut host_header: Option<String> = None;
    for line in lines {
        let l = line.trim_end();
        if l.is_empty() {
            break;
        }
        if let Some((k, v)) = l.split_once(':') {
            let key = k.trim().to_string();
            let val = v.trim().to_string();
            if key.eq_ignore_ascii_case("host") {
                host_header = Some(val.clone());
            }
            if key.eq_ignore_ascii_case("proxy-connection")
                || key.eq_ignore_ascii_case("proxy-authorization")
            {
                continue;
            }
            headers.push((key, val));
        }
    }

    if let Some(rest) = target.strip_prefix("http://").or_else(|| target.strip_prefix("HTTP://")) {
        let (authority, path) = match rest.find('/') {
            Some(pos) => (&rest[..pos], &rest[pos..]),
            None => (rest, "/"),
        };
        let (host, port) = split_host_port_strict(authority, Some(80))?;
        return Ok(ProxyRequest::HttpForward {
            method: method.clone(),
            host,
            port,
            origin_request_line: format!("{method} {path} {version}"),
            headers,
        });
    }

    if target.starts_with("https://") || target.starts_with("HTTPS://") {
        return Err("HTTPS requests must use CONNECT tunneling".to_string());
    }

    let host_val = host_header.ok_or_else(|| "missing Host header for HTTP request".to_string())?;
    let (host, port) = split_host_port_strict(&host_val, Some(80))?;
    Ok(ProxyRequest::HttpForward {
        method: method.clone(),
        host,
        port,
        origin_request_line: format!("{method} {target} {version}"),
        headers,
    })
}

fn validate_loopback_bind(bind_addr: &str) -> Result<SocketAddr, String> {
    let addr: SocketAddr = bind_addr
        .parse()
        .map_err(|e| format!("无效监听地址 `{bind_addr}` (需为 IP:PORT，例如 127.0.0.1:18080): {e}"))?;
    if !addr.ip().is_loopback() {
        return Err(format!(
            "安全拒绝：`aph net-proxy` 仅允许绑定回环地址 (127.0.0.1 / ::1)，拒绝绑定 {bind_addr}"
        ));
    }
    Ok(addr)
}

fn validate_config(cfg: &NetProxyConfig) -> Result<SocketAddr, String> {
    let addr = validate_loopback_bind(&cfg.bind_addr)?;
    if cfg.require_upstream && cfg.upstream.is_none() && !cfg.offline_local_only {
        return Err(
            "Fail-closed：已启用 --require-upstream 但未指定 --upstream <http://...|socks5h://...>"
                .to_string(),
        );
    }
    Ok(addr)
}

fn write_proxy_audit(cfg: &NetProxyConfig, rule_id: &str, decision: DecisionKind, reason: &str) {
    let ev = NormalizedEvent {
        agent: AgentKind::Generic,
        event: HookEventKind::PreToolUse,
        session_id: "aph-net-proxy".to_string(),
        tool: "net-proxy".to_string(),
        command: String::new(),
        file_path: String::new(),
        pattern: String::new(),
        url: String::new(),
        raw_input_summary: String::new(),
        workspace: String::new(),
        profile: "privacy-shield".to_string(),
    };
    let category = if rule_id == "NET-GEOIP-001" {
        "identity"
    } else {
        "network"
    };
    let dec = PolicyDecision {
        decision,
        rule_id: rule_id.to_string(),
        category: category.to_string(),
        hook_name: "aph-net-proxy".to_string(),
        reason: reason.to_string(),
        reason_zh: reason.to_string(),
        audit_id: format!("proxy-{}", now_epoch_s() % 1_000_000),
    };
    let _ = write_audit_entry(&cfg.audit_log, &ev, &dec, &AuditConfig::default());
    if decision == DecisionKind::Deny {
        let sev = if matches!(rule_id, "NET-GEOIP-001" | "NET-LAN-BLOCK-001" | "NET-REBIND-001") {
            "p0"
        } else {
            "p1"
        };
        let sensor = RedactedSensorEvent::new(
            "proxy-client",
            "host_guard",
            "net-proxy",
            "deny",
            rule_id,
            category,
            sev,
            cfg.octarus.as_ref().and_then(|c| c.lease_id.as_deref()),
            None,
        );
        emit_if_configured(cfg.octarus.as_ref(), &sensor);
    }
}

fn send_error_response(stream: &mut TcpStream, status: &str, rule_id: &str, msg: &str) {
    let body = format!("APH net-proxy {rule_id}: {msg}\n");
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: text/plain; charset=utf-8\r\nX-APH-Decision: deny\r\nX-APH-Rule: {rule_id}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
    let _ = stream.flush();
}

fn read_request_head(stream: &mut TcpStream) -> Result<(String, Vec<u8>), String> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 2048];
    loop {
        if let Some(pos) = find_header_end(&buf) {
            let head_end = pos + 4;
            let head = String::from_utf8_lossy(&buf[..head_end]).to_string();
            let leftover = buf[head_end..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= MAX_HEADER_BYTES {
            return Err("request headers exceed 16 KiB limit".to_string());
        }
        let n = stream.read(&mut chunk).map_err(|e| format!("read error: {e}"))?;
        if n == 0 {
            return Err("unexpected EOF reading request".to_string());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn connect_with_timeout(host: &str, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<SocketAddr> = (host, port)
        .to_socket_addrs()
        .map_err(|e| format!("resolve {host}:{port} failed: {e}"))?
        .collect();
    let addr = addrs
        .into_iter()
        .next()
        .ok_or_else(|| format!("no socket address for {host}:{port}"))?;
    TcpStream::connect_timeout(&addr, Duration::from_secs(CONNECT_TIMEOUT_SECS))
        .map_err(|e| format!("connect {addr} failed: {e}"))
}

fn connect_direct_with_rebind_guard(host: &str, port: u16) -> Result<TcpStream, (&'static str, String)> {
    let norm = normalize_host(host);
    let is_loopback_target = norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);

    let addrs: Vec<SocketAddr> = (norm.as_str(), port)
        .to_socket_addrs()
        .map_err(|e| ("NET-CONNECT-001", format!("DNS resolve failed: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(("NET-CONNECT-001", "no resolved addresses".to_string()));
    }
    if !is_loopback_target {
        for addr in &addrs {
            if addr.ip().is_loopback() || is_private_or_special_ip(addr.ip()) {
                return Err((
                    "NET-REBIND-001",
                    "DNS resolved to loopback or private/special IP (possible DNS rebinding)".to_string(),
                ));
            }
        }
    }
    let mut last_err = String::new();
    for addr in addrs {
        match TcpStream::connect_timeout(&addr, Duration::from_secs(CONNECT_TIMEOUT_SECS)) {
            Ok(s) => return Ok(s),
            Err(e) => last_err = e.to_string(),
        }
    }
    Err(("NET-CONNECT-001", format!("upstream connect failed: {last_err}")))
}

fn dial_via_http_connect(up_host: &str, up_port: u16, target_host: &str, target_port: u16) -> Result<TcpStream, String> {
    let mut s = connect_with_timeout(up_host, up_port)?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let req = format!(
        "CONNECT {target_host}:{target_port} HTTP/1.1\r\nHost: {target_host}:{target_port}\r\nProxy-Connection: keep-alive\r\n\r\n"
    );
    s.write_all(req.as_bytes())
        .map_err(|e| format!("upstream CONNECT write failed: {e}"))?;
    s.flush().map_err(|e| format!("upstream CONNECT flush failed: {e}"))?;
    let (resp_head, _) = read_request_head(&mut s)?;
    let status_line = resp_head.lines().next().unwrap_or("");
    if !status_line.contains(" 200") {
        return Err(format!("upstream HTTP proxy rejected CONNECT: {status_line}"));
    }
    Ok(s)
}

fn dial_via_socks5h(up_host: &str, up_port: u16, target_host: &str, target_port: u16) -> Result<TcpStream, String> {
    let host_bytes = target_host.as_bytes();
    if host_bytes.is_empty() || host_bytes.len() > 255 {
        return Err("SOCKS5h target hostname length must be 1..=255".to_string());
    }
    let mut s = connect_with_timeout(up_host, up_port)?;
    let _ = s.set_read_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));

    // RFC 1928 greeting: VER=5, NMETHODS=1, METHOD=0 (no auth)
    s.write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS5 greeting write failed: {e}"))?;
    let mut greet_resp = [0u8; 2];
    s.read_exact(&mut greet_resp)
        .map_err(|e| format!("SOCKS5 greeting read failed: {e}"))?;
    if greet_resp != [0x05, 0x00] {
        return Err(format!("SOCKS5 upstream rejected no-auth greeting: {greet_resp:?}"));
    }

    // CONNECT request with ATYP=0x03 (DOMAINNAME -> remote DNS resolution)
    let mut req = Vec::with_capacity(7 + host_bytes.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host_bytes.len() as u8]);
    req.extend_from_slice(host_bytes);
    req.extend_from_slice(&target_port.to_be_bytes());
    s.write_all(&req)
        .map_err(|e| format!("SOCKS5 CONNECT write failed: {e}"))?;

    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 CONNECT reply header failed: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 upstream rejected CONNECT (REP=0x{:02x})", hdr[1]));
    }
    let drain_len = match hdr[3] {
        0x01 => 4 + 2,
        0x04 => 16 + 2,
        0x03 => {
            let mut len_b = [0u8; 1];
            s.read_exact(&mut len_b)
                .map_err(|e| format!("SOCKS5 BND.ADDR len failed: {e}"))?;
            (len_b[0] as usize) + 2
        }
        other => return Err(format!("SOCKS5 unknown ATYP 0x{other:02x}")),
    };
    let mut drain = vec![0u8; drain_len];
    s.read_exact(&mut drain)
        .map_err(|e| format!("SOCKS5 BND.ADDR read failed: {e}"))?;
    Ok(s)
}

fn dial_target(host: &str, port: u16, cfg: &NetProxyConfig) -> Result<TcpStream, (&'static str, String)> {
    // Always connect directly to loopback targets when allowed (never push localhost to remote upstream).
    let norm = normalize_host(host);
    let is_loopback = norm == "localhost"
        || norm.ends_with(".localhost")
        || norm.parse::<IpAddr>().map(|ip| ip.is_loopback()).unwrap_or(false);
    if is_loopback {
        return connect_direct_with_rebind_guard(host, port);
    }

    match &cfg.upstream {
        Some(UpstreamProxy::HttpConnect { host: uh, port: up }) => {
            dial_via_http_connect(uh, *up, host, port).map_err(|e| ("NET-UPSTREAM-001", e))
        }
        Some(UpstreamProxy::Socks5 { host: uh, port: up }) => {
            dial_via_socks5h(uh, *up, host, port).map_err(|e| ("NET-UPSTREAM-001", e))
        }
        None => {
            if cfg.require_upstream {
                Err(("NET-UPSTREAM-001", "upstream required by policy".to_string()))
            } else {
                connect_direct_with_rebind_guard(host, port)
            }
        }
    }
}

fn relay_bidirectional(mut client: TcpStream, mut upstream: TcpStream) {
    let _ = client.set_read_timeout(None);
    let _ = client.set_write_timeout(None);
    let _ = upstream.set_read_timeout(None);
    let _ = upstream.set_write_timeout(None);

    let Ok(mut c_read) = client.try_clone() else { return };
    let Ok(mut u_write) = upstream.try_clone() else { return };

    let t = thread::spawn(move || {
        let _ = io::copy(&mut c_read, &mut u_write);
        let _ = u_write.shutdown(Shutdown::Write);
    });
    let _ = io::copy(&mut upstream, &mut client);
    let _ = client.shutdown(Shutdown::Write);
    let _ = t.join();
}

fn handle_client(mut client: TcpStream, cfg: &NetProxyConfig, denied_counter: Option<&AtomicUsize>) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(IO_TIMEOUT_SECS)));

    let (head, leftover) = match read_request_head(&mut client) {
        Ok(v) => v,
        Err(e) => {
            send_error_response(&mut client, "400 Bad Request", "NET-INVALID-001", &e);
            return;
        }
    };

    let req = match parse_proxy_request_head(&head) {
        Ok(r) => r,
        Err(e) => {
            send_error_response(&mut client, "400 Bad Request", "NET-INVALID-001", &e);
            return;
        }
    };

    let (host, port) = match &req {
        ProxyRequest::Connect { host, port } => (host.as_str(), *port),
        ProxyRequest::HttpForward { host, port, .. } => (host.as_str(), *port),
    };

    let dec = evaluate_proxy_target(host, port, cfg);
    if !dec.allowed {
        if let Some(cnt) = denied_counter {
            cnt.fetch_add(1, Ordering::Relaxed);
        }
        write_proxy_audit(cfg, dec.rule_id, DecisionKind::Deny, &dec.reason);
        if !cfg.quiet {
            eprintln!("  [DENY {}] {}:{} ({})", dec.rule_id, host, port, dec.reason);
        }
        send_error_response(&mut client, "403 Forbidden", dec.rule_id, &dec.reason);
        return;
    }

    let mut upstream = match dial_target(host, port, cfg) {
        Ok(s) => s,
        Err((rule_id, reason)) => {
            let status = if rule_id == "NET-REBIND-001" {
                "403 Forbidden"
            } else {
                "502 Bad Gateway"
            };
            if rule_id == "NET-REBIND-001" {
                if let Some(cnt) = denied_counter {
                    cnt.fetch_add(1, Ordering::Relaxed);
                }
                write_proxy_audit(cfg, rule_id, DecisionKind::Deny, &reason);
            }
            if !cfg.quiet {
                eprintln!("  [ERR {rule_id}] {host}:{port} ({reason})");
            }
            send_error_response(&mut client, status, rule_id, &reason);
            return;
        }
    };

    match req {
        ProxyRequest::Connect { .. } => {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\nX-APH-Decision: allow\r\n\r\n")
                .is_err()
            {
                return;
            }
            let _ = client.flush();
            if !leftover.is_empty() && upstream.write_all(&leftover).is_err() {
                return;
            }
        }
        ProxyRequest::HttpForward {
            origin_request_line,
            headers,
            ..
        } => {
            let mut out = format!("{origin_request_line}\r\n");
            for (k, v) in headers {
                out.push_str(&format!("{k}: {v}\r\n"));
            }
            out.push_str("\r\n");
            if upstream.write_all(out.as_bytes()).is_err() {
                return;
            }
            if !leftover.is_empty() && upstream.write_all(&leftover).is_err() {
                return;
            }
            let _ = upstream.flush();
        }
    }

    relay_bidirectional(client, upstream);
}

/// Start an embedded loopback-only proxy on a background thread (used by `aph launch --with-net-proxy` and tests).
pub fn start_embedded_proxy(cfg: NetProxyConfig) -> Result<EmbeddedProxyHandle, String> {
    let addr = validate_config(&cfg)?;
    let listener = TcpListener::bind(addr)
        .map_err(|e| format!("绑定本地代理 {addr} 失败: {e}"))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("读取本地代理监听端口失败: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let bg_stop = Arc::clone(&stop);
    let active = Arc::new(AtomicUsize::new(0));
    let denied = Arc::new(AtomicUsize::new(0));
    let bg_denied = Arc::clone(&denied);
    let cfg_arc = Arc::new(cfg);

    let join = thread::spawn(move || {
        for incoming in listener.incoming() {
            if bg_stop.load(Ordering::Acquire) {
                break;
            }
            let Ok(mut stream) = incoming else { continue };
            if bg_stop.load(Ordering::Acquire) {
                break;
            }
            let cur = active.fetch_add(1, Ordering::AcqRel);
            if cur >= MAX_CONCURRENT_CONNS {
                active.fetch_sub(1, Ordering::AcqRel);
                send_error_response(
                    &mut stream,
                    "503 Service Unavailable",
                    "NET-BUSY-001",
                    "max concurrent proxy connections reached",
                );
                continue;
            }
            let c = Arc::clone(&cfg_arc);
            let a = Arc::clone(&active);
            let d = Arc::clone(&bg_denied);
            thread::spawn(move || {
                handle_client(stream, &c, Some(&d));
                a.fetch_sub(1, Ordering::AcqRel);
            });
        }
    });

    Ok(EmbeddedProxyHandle {
        listen_addr,
        stop,
        denied,
        join: Some(join),
    })
}

fn load_proxy_file_defaults(state_dir: &Path, cfg: &mut NetProxyConfig) {
    let p = state_dir.join("net-proxy.toml");
    let Ok(raw) = fs::read_to_string(&p) else { return };
    let Ok(tables) = parse_simple_toml(&raw) else { return };
    if let Some(u) = tables.get("upstream").and_then(|m| m.get("url")) {
        if let Ok(parsed) = parse_upstream_url(u) {
            cfg.upstream = Some(parsed);
        }
    }
    if let Some(allow) = tables.get("allow") {
        if let Some(domains) = allow.get("domains") {
            for d in domains.split(',') {
                let t = d.trim();
                if !t.is_empty() && !cfg.allow_domains.iter().any(|x| x.eq_ignore_ascii_case(t)) {
                    cfg.allow_domains.push(t.to_string());
                }
            }
        }
    }
}

fn print_proxy_banner(ui: &TermUi, cfg: &NetProxyConfig, listen: &str) {
    let upstream_s = cfg
        .upstream
        .as_ref()
        .map(UpstreamProxy::display_safe)
        .unwrap_or_else(|| "direct (DNS rebinding guard active)".to_string());
    println!("{} APH Net Proxy · 回环白名单代理 (L4)", ui.brand("🛡"));
    println!("  监听地址   : http://{listen} (仅限 loopback)");
    println!("  上游出口   : {upstream_s}");
    println!("  纯离线回环 : {}", cfg.offline_local_only);
    println!("  禁裸 IP    : {}", cfg.deny_raw_ip);
    println!("  允许域名   : {} 条 ({})", cfg.allow_domains.len(), cfg.allow_domains.join(", "));
    println!("  {}", ui.dim("诚实边界：仅检查 CONNECT/Host 域名，不解密 HTTPS TLS；隐藏真实公网出口 IP 需配合 --upstream。"));
}

/// CLI handler for `aph net-proxy`.
pub fn cmd_net_proxy(args: &[String], state_dir: &Path, audit_log: &Path) -> Result<(), String> {
    let mut cfg = NetProxyConfig::default_with_audit(audit_log.to_path_buf());
    load_proxy_file_defaults(state_dir, &mut cfg);

    let mut dry_run = false;
    let mut notify_url: Option<String> = None;
    let mut octarus_lease: Option<String> = None;
    let mut allow_extra: Vec<String> = Vec::new();
    let mut preset = "ai-apis".to_string();

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--help" | "-h" | "help" => {
                println!(
                    "用法 / Usage:\n  aph net-proxy [--bind 127.0.0.1:18080] [--upstream http://...|socks5h://...] [--require-upstream]\n                [--offline-local-only] [--allow-preset ai-apis|none] [--allow-domain <dom>...]\n                [--allow-loopback-ports <p1,p2>] [--deny-loopback] [--allow-raw-ip] [--dry-run]"
                );
                return Ok(());
            }
            "--bind" if i + 1 < args.len() => {
                cfg.bind_addr = args[i + 1].clone();
                i += 2;
            }
            "--upstream" if i + 1 < args.len() => {
                cfg.upstream = Some(parse_upstream_url(&args[i + 1])?);
                i += 2;
            }
            "--require-upstream" => {
                cfg.require_upstream = true;
                i += 1;
            }
            "--offline-local-only" => {
                cfg.offline_local_only = true;
                i += 1;
            }
            "--allow-preset" if i + 1 < args.len() => {
                preset = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--allow-domain" if i + 1 < args.len() => {
                allow_extra.push(args[i + 1].trim().to_string());
                i += 2;
            }
            "--allow-loopback-ports" if i + 1 < args.len() => {
                let mut ports = Vec::new();
                for p in args[i + 1].split(',') {
                    let t = p.trim();
                    if !t.is_empty() {
                        let pn = t.parse::<u16>().map_err(|_| format!("无效端口: {t}"))?;
                        ports.push(pn);
                    }
                }
                cfg.allow_loopback_ports = ports;
                i += 2;
            }
            "--deny-loopback" => {
                cfg.allow_loopback = false;
                i += 1;
            }
            "--allow-raw-ip" => {
                cfg.deny_raw_ip = false;
                i += 1;
            }
            "--quiet" => {
                cfg.quiet = true;
                i += 1;
            }
            "--dry-run" => {
                dry_run = true;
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

    if preset == "none" {
        cfg.allow_domains.clear();
    } else if preset != "ai-apis" {
        return Err(format!("未知 --allow-preset: {preset} (可选 ai-apis | none)"));
    }
    for d in allow_extra {
        if !d.is_empty() && !cfg.allow_domains.iter().any(|x| x.eq_ignore_ascii_case(&d)) {
            cfg.allow_domains.push(d);
        }
    }

    cfg.octarus = OctarusConfig::from_cli_and_env(notify_url.as_deref(), octarus_lease.as_deref())?;
    let addr = validate_config(&cfg)?;
    let ui = TermUi::detect(false);

    if dry_run {
        print_proxy_banner(&ui, &cfg, &addr.to_string());
        println!("  [Dry-run] 未绑定端口，仅校验配置与规则。");
        return Ok(());
    }

    let listener = TcpListener::bind(addr)
        .map_err(|e| format!("绑定本地代理 {addr} 失败: {e}"))?;
    let listen_addr = listener
        .local_addr()
        .map_err(|e| format!("获取监听地址失败: {e}"))?;
    print_proxy_banner(&ui, &cfg, &listen_addr.to_string());
    println!("  按 Ctrl+C 停止代理。");

    let active = Arc::new(AtomicUsize::new(0));
    let cfg_arc = Arc::new(cfg);

    for incoming in listener.incoming() {
        let Ok(mut stream) = incoming else { continue };
        let cur = active.fetch_add(1, Ordering::AcqRel);
        if cur >= MAX_CONCURRENT_CONNS {
            active.fetch_sub(1, Ordering::AcqRel);
            send_error_response(
                &mut stream,
                "503 Service Unavailable",
                "NET-BUSY-001",
                "max concurrent proxy connections reached",
            );
            continue;
        }
        let c = Arc::clone(&cfg_arc);
        let a = Arc::clone(&active);
        thread::spawn(move || {
            handle_client(stream, &c, None);
            a.fetch_sub(1, Ordering::AcqRel);
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_cfg() -> NetProxyConfig {
        let mut c = NetProxyConfig::default_with_audit(PathBuf::from("nul"));
        c.quiet = true;
        c
    }

    #[test]
    fn validates_loopback_bind_and_upstream_urls() {
        assert!(validate_loopback_bind("127.0.0.1:18080").is_ok());
        assert!(validate_loopback_bind("[::1]:18080").is_ok());
        assert!(validate_loopback_bind("0.0.0.0:18080").is_err());
        assert!(validate_loopback_bind("192.168.1.5:18080").is_err());

        assert_eq!(
            parse_upstream_url("http://127.0.0.1:7890").unwrap(),
            UpstreamProxy::HttpConnect { host: "127.0.0.1".into(), port: 7890 }
        );
        assert_eq!(
            parse_upstream_url("socks5h://127.0.0.1:1080").unwrap(),
            UpstreamProxy::Socks5 { host: "127.0.0.1".into(), port: 1080 }
        );
        assert_eq!(
            parse_upstream_url("socks5://[::1]:1080").unwrap(),
            UpstreamProxy::Socks5 { host: "::1".into(), port: 1080 }
        );
        assert!(parse_upstream_url("ftp://127.0.0.1:21").is_err());
    }

    #[test]
    fn evaluates_proxy_targets_strictly() {
        let cfg = test_cfg();
        assert_eq!(evaluate_proxy_target("ipinfo.io", 443, &cfg).rule_id, "NET-GEOIP-001");
        assert_eq!(evaluate_proxy_target("o12.ingest.sentry.io", 443, &cfg).rule_id, "NET-TELEMETRY-001");
        assert_eq!(evaluate_proxy_target("192.168.1.1", 80, &cfg).rule_id, "NET-LAN-BLOCK-001");
        assert_eq!(evaluate_proxy_target("169.254.169.254", 80, &cfg).rule_id, "NET-LAN-BLOCK-001");
        assert_eq!(evaluate_proxy_target("1.1.1.1", 443, &cfg).rule_id, "NET-RAW-IP-001");
        assert_eq!(evaluate_proxy_target("evil-openai.com", 443, &cfg).rule_id, "NET-ALLOWLIST-001");
        assert!(!domain_matches("evilopenai.com", "openai.com"));
        assert!(domain_matches("api.openai.com", "openai.com"));
        assert!(evaluate_proxy_target("api.openai.com", 443, &cfg).allowed);
        assert!(evaluate_proxy_target("127.0.0.1", 11434, &cfg).allowed);

        let mut offline = test_cfg();
        offline.offline_local_only = true;
        assert_eq!(evaluate_proxy_target("api.openai.com", 443, &offline).rule_id, "NET-OFFLINE-001");
        assert!(evaluate_proxy_target("127.0.0.1", 11434, &offline).allowed);
    }

    #[test]
    fn parses_connect_and_plain_http_proxy_heads() {
        let c = parse_proxy_request_head("CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n").unwrap();
        assert_eq!(c, ProxyRequest::Connect { host: "api.openai.com".into(), port: 443 });

        let h = parse_proxy_request_head("GET http://api.openai.com/v1/models HTTP/1.1\r\nHost: api.openai.com\r\nProxy-Connection: keep-alive\r\n\r\n").unwrap();
        match h {
            ProxyRequest::HttpForward { method, host, port, origin_request_line, headers } => {
                assert_eq!(method, "GET");
                assert_eq!(host, "api.openai.com");
                assert_eq!(port, 80);
                assert_eq!(origin_request_line, "GET /v1/models HTTP/1.1");
                assert!(headers.iter().all(|(k, _)| !k.eq_ignore_ascii_case("proxy-connection")));
            }
            _ => panic!("expected HttpForward"),
        }
    }

    #[test]
    fn live_loopback_proxy_blocks_geoip_and_lan() {
        let tmp = std::env::temp_dir().join(format!("aph-proxy-test-{}.jsonl", now_epoch_s()));
        let mut cfg = NetProxyConfig::default_with_audit(tmp.clone());
        cfg.bind_addr = "127.0.0.1:0".to_string();
        cfg.quiet = true;
        let handle = start_embedded_proxy(cfg).expect("bind proxy");
        let addr = handle.listen_addr;

        let send_connect = |target: &str| -> String {
            let mut s = TcpStream::connect(addr).expect("connect proxy");
            let req = format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\n");
            s.write_all(req.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut buf = [0u8; 1024];
            let n = s.read(&mut buf).unwrap();
            String::from_utf8_lossy(&buf[..n]).to_string()
        };

        let r_geo = send_connect("ipinfo.io:443");
        assert!(r_geo.contains("403 Forbidden") && r_geo.contains("NET-GEOIP-001"), "got: {r_geo}");

        let r_lan = send_connect("192.168.1.1:80");
        assert!(r_lan.contains("403 Forbidden") && r_lan.contains("NET-LAN-BLOCK-001"), "got: {r_lan}");

        let denied_count = handle.shutdown();
        assert_eq!(denied_count, 2, "expected 2 denied requests counted");
        let _ = fs::remove_file(tmp);
    }

    #[test]
    fn live_loopback_proxy_forwards_via_http_connect_and_socks5h_domain() {
        let tmp = std::env::temp_dir().join(format!("aph-proxy-fwd-{}.jsonl", now_epoch_s()));

        // Mock upstream HTTP CONNECT echo server
        let http_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let http_up_addr = http_up.local_addr().unwrap();
        let http_srv = thread::spawn(move || {
            let (mut s, _) = http_up.accept().unwrap();
            let (head, _) = read_request_head(&mut s).unwrap();
            assert!(head.starts_with("CONNECT api.openai.com:443"), "unexpected upstream head: {head}");
            s.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").unwrap();
            let mut buf = [0u8; 5];
            s.read_exact(&mut buf).unwrap();
            s.write_all(&buf).unwrap();
        });

        let mut cfg_http = NetProxyConfig::default_with_audit(tmp.clone());
        cfg_http.bind_addr = "127.0.0.1:0".to_string();
        cfg_http.quiet = true;
        cfg_http.upstream = Some(UpstreamProxy::HttpConnect {
            host: "127.0.0.1".into(),
            port: http_up_addr.port(),
        });
        let h_http = start_embedded_proxy(cfg_http).unwrap();
        {
            let mut c = TcpStream::connect(h_http.listen_addr).unwrap();
            c.write_all(b"CONNECT api.openai.com:443 HTTP/1.1\r\nHost: api.openai.com:443\r\n\r\n").unwrap();
            let (resp, _) = read_request_head(&mut c).unwrap();
            assert!(resp.contains("200 Connection Established"));
            c.write_all(b"hello").unwrap();
            let mut echo = [0u8; 5];
            c.read_exact(&mut echo).unwrap();
            assert_eq!(&echo, b"hello");
        }
        h_http.shutdown();
        http_srv.join().unwrap();

        // Mock upstream SOCKS5h echo server (asserts ATYP == 0x03 domain name)
        let s5_up = TcpListener::bind("127.0.0.1:0").unwrap();
        let s5_up_addr = s5_up.local_addr().unwrap();
        let s5_srv = thread::spawn(move || {
            let (mut s, _) = s5_up.accept().unwrap();
            let mut greet = [0u8; 3];
            s.read_exact(&mut greet).unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            s.write_all(&[0x05, 0x00]).unwrap();
            let mut hdr = [0u8; 5];
            s.read_exact(&mut hdr).unwrap();
            assert_eq!(hdr[3], 0x03, "expected ATYP=DOMAINNAME for zero local DNS leak");
            let mut domain = vec![0u8; hdr[4] as usize];
            s.read_exact(&mut domain).unwrap();
            assert_eq!(String::from_utf8(domain).unwrap(), "api.anthropic.com");
            let mut port_b = [0u8; 2];
            s.read_exact(&mut port_b).unwrap();
            assert_eq!(u16::from_be_bytes(port_b), 443);
            s.write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut msg = [0u8; 4];
            s.read_exact(&mut msg).unwrap();
            s.write_all(&msg).unwrap();
        });

        let mut cfg_s5 = NetProxyConfig::default_with_audit(tmp.clone());
        cfg_s5.bind_addr = "127.0.0.1:0".to_string();
        cfg_s5.quiet = true;
        cfg_s5.upstream = Some(UpstreamProxy::Socks5 {
            host: "127.0.0.1".into(),
            port: s5_up_addr.port(),
        });
        let h_s5 = start_embedded_proxy(cfg_s5).unwrap();
        {
            let mut c = TcpStream::connect(h_s5.listen_addr).unwrap();
            c.write_all(b"CONNECT api.anthropic.com:443 HTTP/1.1\r\nHost: api.anthropic.com:443\r\n\r\n").unwrap();
            let (resp, _) = read_request_head(&mut c).unwrap();
            assert!(resp.contains("200 Connection Established"));
            c.write_all(b"ping").unwrap();
            let mut echo = [0u8; 4];
            c.read_exact(&mut echo).unwrap();
            assert_eq!(&echo, b"ping");
        }
        h_s5.shutdown();
        s5_srv.join().unwrap();

        let _ = fs::remove_file(tmp);
    }
}
