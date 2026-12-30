#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::fmt;

// Keep CLI filters, hook identity and audit labels on the same names. A name
// here means APH can accept normalized events, not that a native hook exists.
macro_rules! agents {
    ($($variant:ident => $name:literal $(| $alias:literal)*,)+) => {
        #[derive(Debug, Clone, Copy, PartialEq, Eq)]
        pub enum AgentKind { $($variant,)+ Generic }

        impl AgentKind {
            pub const ALL: &'static [Self] = &[$(Self::$variant,)+];

            pub fn parse(s: &str) -> Result<Self, String> {
                match s.trim().to_ascii_lowercase().as_str() {
                    $($name $(| $alias)* => Ok(Self::$variant),)+
                    "generic" | "custom" => Ok(Self::Generic),
                    other => Err(format!("Unsupported agent: {other}")),
                }
            }

            pub fn as_str(&self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)+
                    Self::Generic => "generic",
                }
            }
        }
    };
}

agents! {
    Codex => "codex",
    ClaudeCode => "claude-code" | "claude" | "claude_code",
    Antigravity => "antigravity" | "agy",
    Cursor => "cursor" | "cursor-agent" | "cursor-cli",
    Trae => "trae" | "trae-solo" | "trae-cn" | "trae-cli",
    Qoder => "qoder" | "qoder-cn" | "qodor" | "qodercli" | "qoder-cli",
    Orca => "orca" | "orca-dev",
    CodeWhale => "codewhale" | "code-whale" | "cw" | "codew" | "deepseek-tui",
    DeepSeekHarness => "deepseek-harness" | "deepseek_harness" | "deepseek" | "dsh" | "dsh-desktop",
    OpenCode => "opencode" | "open-code" | "opencode-desktop",
    GrokBuild => "grok-build" | "grok" | "grok_build" | "grokbot",
    WorkBuddy => "workbuddy" | "wb",
    CodeBuddy => "codebuddy" | "cb",
    Kimi => "kimi" | "kimi-work" | "kimi-desktop" | "kimi-code",
    Doubao => "doubao" | "doubao-work",
    QwenCode => "qwen-code" | "qwen" | "lingma",
    MiniMax => "minimax" | "minimax-code",
    Windsurf => "windsurf",
    Cline => "cline",
    RooCode => "roo-code" | "roo",
    GeminiCli => "gemini-cli" | "gemini",
    Aider => "aider",
    IFlow => "iflow",
    // Coding agents, runtimes and CLI tools with matching submodule names.
    AgentBrowser => "agent-browser",
    AgentOrchestrator => "agent-orchestrator",
    AgentZero => "agent-zero" | "a0-launcher",
    ClaudeMem => "claude-mem",
    CodexPlusPlus => "codex-plusplus",
    DeepSeekReasonix => "deepseek-reasonix" | "reasonix",
    ForgeCode => "forgecode" | "forge",
    GentleAi => "gentle-ai",
    Happier => "happier",
    Hermes => "hermes-agent" | "hermes" | "hermes-acp",
    JCode => "jcode",
    Maka => "maka",
    Multica => "multica",
    Octo => "octo-cli",
    Octos => "octos",
    Omnigent => "omnigent" | "omni",
    OpenClaude => "openclaude",
    OpenClacky => "openclacky" | "clacky",
    OpenHands => "openhands" | "agent-canvas",
    OpenHarness => "openharness" | "openh" | "ohmo",
    OpenWork => "openwork",
    Pi => "pi" | "pi-coding-agent",
    PrimeAgent => "prime-agent",
    Ruflo => "ruflo" | "claude-flow",
    Ecc => "ecc" | "everything-claude-code",
    OpenAgent => "on-my-openagent" | "oh-my-openagent" | "oh-my-opencode" | "lazycodex",
    OpenClaw => "openclaw",
    OpenClawLark => "openclaw-lark",
    OpenFang => "openfang",
    IronClaw => "ironclaw",
    ZeroClaw => "zeroclaw",
    PicoClaw => "picoclaw",
    NullClaw => "nullclaw",
    MicroClaw => "microclaw",
    NanoBot => "nanobot" | "nanobot-desktop-tui",
    NemoClaw => "nemoclaw",
    FastClaw => "fastclaw",
    HiClaw => "hiclaw",
    LarkCli => "lark-cli",
    OpenCli => "opencli",
    TeamAi => "teamai-cli" | "teamai",
    WechatCli => "wechat-cli",
    OpenSpec => "openspec",
    SpecKit => "spec-kit" | "specify" | "specify-cli",
    CliAnything => "cli-anything",
    Peekaboo => "peekaboo" | "peekaboo-mcp",
    Gstack => "gstack",
    Gbrain => "gbrain",
    Rea => "rea" | "rea-agents",
    OmniRoute => "omniroute",
    AgentMemory => "agentmemory",
    CodebaseMemory => "codebase-memory-mcp",
    Graphify => "graphify",
    OpenViking => "openviking",
    Skvm => "skvm",
    Headroom => "headroom",
}

/// Lifecycle event normalized across agents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookEventKind {
    SessionStart,
    UserPromptSubmit,
    PreToolUse,
    PostToolUse,
    Stop,
}

impl HookEventKind {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "session_start" | "sessionstart" => Ok(Self::SessionStart),
            "user_prompt_submit" | "userpromptsubmit" => Ok(Self::UserPromptSubmit),
            "pre_tool_use" | "pretooluse" => Ok(Self::PreToolUse),
            "post_tool_use" | "posttooluse" => Ok(Self::PostToolUse),
            "stop" => Ok(Self::Stop),
            other => Err(format!("Unsupported hook event: {other}")),
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::SessionStart => "session_start",
            Self::UserPromptSubmit => "user_prompt_submit",
            Self::PreToolUse => "pre_tool_use",
            Self::PostToolUse => "post_tool_use",
            Self::Stop => "stop",
        }
    }
}

/// Standardized gate decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DecisionKind {
    Allow,
    Ask,
    Deny,
}

impl DecisionKind {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "allow" => Some(Self::Allow),
            "ask" | "force_ask" => Some(Self::Ask),
            "deny" | "block" => Some(Self::Deny),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Ask => "ask",
            Self::Deny => "deny",
        }
    }
}

/// Normalized input event passed into the APH engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NormalizedEvent {
    pub agent: AgentKind,
    pub event: HookEventKind,
    pub session_id: String,
    pub tool: String,
    pub command: String,
    pub file_path: String,
    pub pattern: String,
    pub url: String,
    pub raw_input_summary: String,
    pub workspace: String,
    pub profile: String,
}

/// Standardized output decision produced by the APH engine.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyDecision {
    pub decision: DecisionKind,
    pub rule_id: String,
    pub category: String,
    pub hook_name: String,
    pub reason: String,
    pub reason_zh: String,
    pub audit_id: String,
}

impl PolicyDecision {
    pub fn allow(audit_id: String) -> Self {
        Self {
            decision: DecisionKind::Allow,
            rule_id: "ALLOW-000".to_string(),
            category: "none".to_string(),
            hook_name: "none".to_string(),
            reason: "Allowed by APH policy".to_string(),
            reason_zh: "符合 APH 安全策略，放行".to_string(),
            audit_id,
        }
    }

    pub fn to_standard_json(&self) -> String {
        format!(
            "{{\"decision\":\"{}\",\"rule_id\":\"{}\",\"category\":\"{}\",\"reason\":\"{}\",\"audit_id\":\"{}\"}}",
            json_escape(self.decision.as_str()),
            json_escape(&self.rule_id),
            json_escape(&self.category),
            json_escape(&self.reason),
            json_escape(&self.audit_id),
        )
    }

    /// Format decision for a specific Agent's hook wire contract (PreToolUse default).
    pub fn format_for_agent(&self, agent: AgentKind) -> String {
        self.format_for_agent_event(agent, HookEventKind::PreToolUse)
    }

    /// Format decision for a specific Agent and lifecycle event wire contract.
    pub fn format_for_agent_event(&self, agent: AgentKind, event: HookEventKind) -> String {
        match agent {
            AgentKind::ClaudeCode | AgentKind::Codex => {
                if self.decision == DecisionKind::Allow {
                    return "{}".to_string();
                }
                let icon = if self.decision == DecisionKind::Deny {
                    "🚫"
                } else {
                    "⚠️"
                };
                let combined_reason = format!(
                    "[{}] {} | {}",
                    self.rule_id, self.reason_zh, self.reason
                );
                let sys_msg = format!(
                    "{icon} [{}] {} ({}) | {}",
                    self.rule_id, self.reason_zh, self.hook_name, self.reason
                );
                match event {
                    HookEventKind::SessionStart => format!(
                        "{{\"continue\":false,\"stopReason\":\"{}\",\"systemMessage\":\"{}\"}}",
                        json_escape(&combined_reason),
                        json_escape(&sys_msg)
                    ),
                    HookEventKind::UserPromptSubmit => format!(
                        "{{\"decision\":\"block\",\"reason\":\"{}\",\"systemMessage\":\"{}\"}}",
                        json_escape(&combined_reason),
                        json_escape(&sys_msg)
                    ),
                    _ => format!(
                        "{{\"systemMessage\":\"{}\",\"hookSpecificOutput\":{{\"hookEventName\":\"PreToolUse\",\"permissionDecision\":\"{}\",\"permissionDecisionReason\":\"{}\"}}}}",
                        json_escape(&sys_msg),
                        json_escape(self.decision.as_str()),
                        json_escape(&combined_reason)
                    ),
                }
            }
            AgentKind::Antigravity => {
                // Antigravity strict protojson PreToolUse schema: only known camelCase keys.
                let combined_reason = format!(
                    "[{}] {} / {}",
                    self.rule_id, self.reason_zh, self.reason
                );
                format!(
                    "{{\"decision\":\"{}\",\"reason\":\"{}\"}}",
                    json_escape(self.decision.as_str()),
                    json_escape(&combined_reason)
                )
            }
            _ => self.to_standard_json(),
        }
    }
}

/// Minimal zero-dependency JSON value representation.
#[derive(Debug, Clone, PartialEq)]
pub enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    Str(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    pub fn get(&self, key: &str) -> Option<&JsonValue> {
        match self {
            Self::Object(map) => map.get(key),
            _ => None,
        }
    }

    pub fn get_str(&self, key: &str) -> Option<&str> {
        self.get(key).and_then(|v| v.as_str())
    }

    pub fn flatten_strings(&self, out: &mut Vec<String>) {
        match self {
            Self::Str(s) => {
                if !s.is_empty() {
                    out.push(s.clone());
                }
            }
            Self::Array(arr) => {
                for item in arr {
                    item.flatten_strings(out);
                }
            }
            Self::Object(map) => {
                for v in map.values() {
                    v.flatten_strings(out);
                }
            }
            _ => {}
        }
    }

    /// Serialize this JSON value with deterministic 2-space indentation.
    pub fn to_pretty_json(&self) -> String {
        let mut out = String::new();
        self.write_pretty(&mut out, 0);
        out
    }

    fn write_pretty(&self, out: &mut String, indent: usize) {
        match self {
            Self::Null => out.push_str("null"),
            Self::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
            Self::Number(n) => out.push_str(n),
            Self::Str(s) => {
                out.push('"');
                out.push_str(&json_escape(s));
                out.push('"');
            }
            Self::Array(arr) => {
                if arr.is_empty() {
                    out.push_str("[]");
                    return;
                }
                out.push_str("[\n");
                for (idx, item) in arr.iter().enumerate() {
                    for _ in 0..(indent + 2) {
                        out.push(' ');
                    }
                    item.write_pretty(out, indent + 2);
                    if idx + 1 < arr.len() {
                        out.push(',');
                    }
                    out.push('\n');
                }
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push(']');
            }
            Self::Object(map) => {
                if map.is_empty() {
                    out.push_str("{}");
                    return;
                }
                out.push_str("{\n");
                let len = map.len();
                for (idx, (k, v)) in map.iter().enumerate() {
                    for _ in 0..(indent + 2) {
                        out.push(' ');
                    }
                    out.push('"');
                    out.push_str(&json_escape(k));
                    out.push_str("\": ");
                    v.write_pretty(out, indent + 2);
                    if idx + 1 < len {
                        out.push(',');
                    }
                    out.push('\n');
                }
                for _ in 0..indent {
                    out.push(' ');
                }
                out.push('}');
            }
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonError {
    pub message: String,
}

impl fmt::Display for JsonError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "JSON parse error: {}", self.message)
    }
}

pub fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 8);
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                out.push_str(&format!("\\u{:04x}", c as u32));
            }
            c => out.push(c),
        }
    }
    out
}

pub fn parse_json(input: &str) -> Result<JsonValue, JsonError> {
    let clean = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut parser = JsonParser {
        bytes: clean.as_bytes(),
        pos: 0,
    };
    let val = parser.parse_value(0)?;
    parser.skip_ws();
    if parser.pos != parser.bytes.len() {
        return Err(JsonError {
            message: format!("Trailing characters at byte {}", parser.pos),
        });
    }
    Ok(val)
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn next(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn err(&self, msg: &str) -> JsonError {
        JsonError {
            message: format!("{msg} at byte {}", self.pos),
        }
    }

    fn parse_value(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        // Both hook payloads and session lines may be untrusted.
        if depth > 64 {
            return Err(self.err("JSON nesting exceeds 64 levels"));
        }
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => self.parse_string().map(JsonValue::Str),
            Some(b't') => self.expect_literal(b"true", JsonValue::Bool(true)),
            Some(b'f') => self.expect_literal(b"false", JsonValue::Bool(false)),
            Some(b'n') => self.expect_literal(b"null", JsonValue::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            Some(b) => Err(self.err(&format!("Unexpected byte '{}'", b as char))),
            None => Err(self.err("Unexpected end of input")),
        }
    }

    fn expect_literal(&mut self, lit: &[u8], val: JsonValue) -> Result<JsonValue, JsonError> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err(self.err("Invalid literal"))
        }
    }

    fn parse_number(&mut self) -> Result<JsonValue, JsonError> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while let Some(b'0'..=b'9') = self.peek() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(self.err("Invalid number"));
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(self.err("Invalid fraction"));
            }
        }
        if matches!(self.peek(), Some(b'e') | Some(b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+') | Some(b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while let Some(b'0'..=b'9') = self.peek() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(self.err("Invalid exponent"));
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| self.err("UTF-8 error"))?;
        Ok(JsonValue::Number(s.to_string()))
    }

    fn parse_string(&mut self) -> Result<String, JsonError> {
        if self.next() != Some(b'"') {
            return Err(self.err("Expected '\"'"));
        }
        let mut out = String::new();
        loop {
            let Some(b) = self.next() else {
                return Err(self.err("Unterminated string"));
            };
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let Some(esc) = self.next() else {
                        return Err(self.err("Unterminated escape"));
                    };
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.read_hex4()?;
                            if (0xD800..=0xDBFF).contains(&hex) {
                                if self.next() != Some(b'\\') || self.next() != Some(b'u') {
                                    return Err(self.err("Invalid UTF-16 surrogate pair"));
                                }
                                let low = self.read_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(self.err("Invalid UTF-16 low surrogate"));
                                }
                                let cp = 0x10000
                                    + (((hex as u32 - 0xD800) << 10) | (low as u32 - 0xDC00));
                                let ch = char::from_u32(cp)
                                    .ok_or_else(|| self.err("Invalid unicode scalar"))?;
                                out.push(ch);
                            } else {
                                let ch = char::from_u32(hex as u32)
                                    .ok_or_else(|| self.err("Invalid unicode scalar"))?;
                                out.push(ch);
                            }
                        }
                        _ => return Err(self.err("Invalid escape sequence")),
                    }
                }
                c if c < 0x80 => out.push(c as char),
                first => {
                    // Decode UTF-8 multi-byte sequence from slice.
                    let start = self.pos - 1;
                    let width = if first & 0b1110_0000 == 0b1100_0000 {
                        2
                    } else if first & 0b1111_0000 == 0b1110_0000 {
                        3
                    } else if first & 0b1111_1000 == 0b1111_0000 {
                        4
                    } else {
                        return Err(self.err("Invalid UTF-8 lead byte"));
                    };
                    let end = start + width;
                    if end > self.bytes.len() {
                        return Err(self.err("Truncated UTF-8 sequence"));
                    }
                    let slice = std::str::from_utf8(&self.bytes[start..end])
                        .map_err(|_| self.err("Invalid UTF-8 sequence"))?;
                    out.push_str(slice);
                    self.pos = end;
                }
            }
        }
    }

    fn read_hex4(&mut self) -> Result<u16, JsonError> {
        if self.pos + 4 > self.bytes.len() {
            return Err(self.err("Truncated unicode escape"));
        }
        let s = std::str::from_utf8(&self.bytes[self.pos..self.pos + 4])
            .map_err(|_| self.err("Invalid hex"))?;
        self.pos += 4;
        u16::from_str_radix(s, 16).map_err(|_| self.err("Invalid hex digit"))
    }

    fn parse_array(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.next(); // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.next();
            return Ok(JsonValue::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b']') => return Ok(JsonValue::Array(items)),
                _ => return Err(self.err("Expected ',' or ']'")),
            }
        }
    }

    fn parse_object(&mut self, depth: usize) -> Result<JsonValue, JsonError> {
        self.next(); // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.next();
            return Ok(JsonValue::Object(map));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.next() != Some(b':') {
                return Err(self.err("Expected ':'"));
            }
            let val = self.parse_value(depth)?;
            map.insert(key, val);
            self.skip_ws();
            match self.next() {
                Some(b',') => continue,
                Some(b'}') => return Ok(JsonValue::Object(map)),
                _ => return Err(self.err("Expected ',' or '}'")),
            }
        }
    }
}

/// Normalize raw hook payload into a canonical NormalizedEvent.
pub fn normalize_payload(
    raw_json: &str,
    default_agent: AgentKind,
    default_event: HookEventKind,
    default_profile: &str,
) -> Result<NormalizedEvent, JsonError> {
    let val = parse_json(raw_json)?;
    let obj = match &val {
        JsonValue::Object(m) => m,
        _ => {
            return Err(JsonError {
                message: "Root JSON payload must be an object".to_string(),
            })
        }
    };

    let agent = obj
        .get("agent")
        .and_then(|v| v.as_str())
        .and_then(|s| AgentKind::parse(s).ok())
        .unwrap_or(default_agent);

    let event = obj
        .get("event")
        .or_else(|| obj.get("hookEventName"))
        .or_else(|| obj.get("hook_event_name"))
        .and_then(|v| v.as_str())
        .and_then(|s| HookEventKind::parse(s).ok())
        .unwrap_or(default_event);

    let session_id = obj
        .get("session_id")
        .or_else(|| obj.get("conversationId"))
        .and_then(|v| v.as_str())
        .unwrap_or("local-session")
        .to_string();

    let workspace = obj
        .get("workspace")
        .or_else(|| obj.get("cwd"))
        .and_then(|v| v.as_str())
        .or_else(|| {
            obj.get("workspacePaths")
                .and_then(|v| match v {
                    JsonValue::Array(a) => a.first().and_then(|x| x.as_str()),
                    _ => None,
                })
        })
        .unwrap_or("")
        .to_string();

    let profile = obj
        .get("profile")
        .and_then(|v| v.as_str())
        .unwrap_or(default_profile)
        .to_string();

    // Extract tool name and input object across Claude Code / Antigravity / Standard APH / Codex.
    let (tool, input_val) = if let Some(tc) = obj.get("toolCall") {
        let name = tc.get_str("name").unwrap_or("unknown").to_string();
        let args = tc.get("args").unwrap_or(tc);
        (name, args)
    } else if let Some(name) = val.get_str("tool_name") {
        let args = obj.get("tool_input").unwrap_or(&val);
        (name.to_string(), args)
    } else if let Some(name) = val.get_str("tool") {
        let args = obj.get("input").unwrap_or(&val);
        (name.to_string(), args)
    } else if matches!(event, HookEventKind::SessionStart | HookEventKind::UserPromptSubmit)
        || obj.contains_key("prompt")
        || obj.contains_key("user_prompt")
    {
        let synthetic = match event {
            HookEventKind::SessionStart => "session_start",
            _ => "user_prompt_submit",
        };
        (synthetic.to_string(), &val)
    } else {
        return Err(JsonError {
            message: "Missing tool identifier (expected tool, tool_name, or toolCall.name)".to_string(),
        });
    };

    let command = first_str(
        input_val,
        &["command", "CommandLine", "script", "cmd", "Command"],
    );
    let file_path = first_str(
        input_val,
        &[
            "file_path",
            "path",
            "Path",
            "TargetFile",
            "AbsolutePath",
            "SearchPath",
            "SearchDirectory",
            "directory",
        ],
    );
    let pattern = first_str(input_val, &["pattern", "Query", "query"]);
    let url = first_str(input_val, &["url", "Url", "endpoint", "destination"]);

    let prompt_from_input = first_str(input_val, &["prompt", "user_prompt", "message", "text"]);
    let prompt = if !prompt_from_input.is_empty() {
        prompt_from_input
    } else {
        first_str(&val, &["prompt", "user_prompt", "message", "text"])
    };

    let mut all_strs = Vec::new();
    if !prompt.is_empty() {
        all_strs.push(prompt);
    }
    if !workspace.is_empty() {
        all_strs.push(workspace.clone());
    }
    input_val.flatten_strings(&mut all_strs);
    let raw_input_summary = all_strs.join(" ");

    Ok(NormalizedEvent {
        agent,
        event,
        session_id,
        tool,
        command,
        file_path,
        pattern,
        url,
        raw_input_summary,
        workspace,
        profile,
    })
}

fn first_str(val: &JsonValue, keys: &[&str]) -> String {
    for k in keys {
        match val.get(k) {
            Some(JsonValue::Str(s)) => return s.to_string(),
            Some(JsonValue::Array(items)) => {
                let parts: Vec<&str> = items.iter().filter_map(|i| i.as_str()).collect();
                if !parts.is_empty() {
                    return parts.join(" ");
                }
            }
            _ => {}
        }
    }
    String::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_aph_input() {
        let raw = r#"{
          "agent": "claude-code",
          "event": "pre_tool_use",
          "session_id": "local-session",
          "tool": "shell",
          "input": { "command": "cargo test" },
          "workspace": "/project",
          "profile": "research"
        }"#;
        let ev = normalize_payload(raw, AgentKind::Codex, HookEventKind::PreToolUse, "default")
            .expect("valid json");
        assert_eq!(ev.agent, AgentKind::ClaudeCode);
        assert_eq!(ev.tool, "shell");
        assert_eq!(ev.command, "cargo test");
        assert_eq!(ev.profile, "research");
    }

    #[test]
    fn parses_antigravity_camelcase_input() {
        let raw = r#"{
          "conversationId": "c1",
          "hookEventName": "PreToolUse",
          "cwd": "/repo",
          "toolCall": {
            "id": "toolu_01",
            "name": "run_command",
            "args": { "CommandLine": "npm test" }
          }
        }"#;
        let ev = normalize_payload(
            raw,
            AgentKind::Antigravity,
            HookEventKind::PreToolUse,
            "default",
        )
        .expect("valid antigravity json");
        assert_eq!(ev.agent, AgentKind::Antigravity);
        assert_eq!(ev.tool, "run_command");
        assert_eq!(ev.command, "npm test");
        assert_eq!(ev.workspace, "/repo");
    }

    #[test]
    fn fails_on_malformed_json() {
        let err = parse_json("{bad json");
        assert!(err.is_err());
    }

    #[test]
    fn rejects_excessive_json_depth() {
        let nested = format!("{}0{}", "[".repeat(2000), "]".repeat(2000));
        assert!(parse_json(&nested).is_err());
    }

    #[test]
    fn parses_domestic_opencode_and_codewhale_agents() {
        assert_eq!(AgentKind::parse("dsh").unwrap(), AgentKind::DeepSeekHarness);
        assert_eq!(AgentKind::parse("workbuddy").unwrap(), AgentKind::WorkBuddy);
        assert_eq!(AgentKind::parse("codebuddy").unwrap(), AgentKind::CodeBuddy);
        assert_eq!(AgentKind::parse("trae-solo").unwrap(), AgentKind::Trae);
        assert_eq!(AgentKind::parse("qoder-cn").unwrap(), AgentKind::Qoder);
        assert_eq!(AgentKind::parse("opencode").unwrap(), AgentKind::OpenCode);
        assert_eq!(AgentKind::parse("codewhale").unwrap(), AgentKind::CodeWhale);
        assert_eq!(AgentKind::parse("cw").unwrap(), AgentKind::CodeWhale);
        assert_eq!(AgentKind::parse("kimi-work").unwrap(), AgentKind::Kimi);
        assert_eq!(AgentKind::parse("lingma").unwrap(), AgentKind::QwenCode);
        assert_eq!(AgentKind::parse("grok").unwrap(), AgentKind::GrokBuild);
        assert_eq!(AgentKind::parse("grok-build").unwrap(), AgentKind::GrokBuild);
        assert_eq!(AgentKind::parse("generic").unwrap(), AgentKind::Generic);
    }

    #[test]
    fn codex_session_prompt_and_pretool_wire_formats() {
        // SessionStart without tool_name
        let ss = normalize_payload(
            r#"{"hook_event_name":"SessionStart","cwd":"/secure/example-lab","source":"startup"}"#,
            AgentKind::Codex,
            HookEventKind::SessionStart,
            "research",
        )
        .expect("parse SessionStart");
        assert_eq!(ss.event, HookEventKind::SessionStart);
        assert_eq!(ss.tool, "session_start");
        assert_eq!(ss.workspace, "/secure/example-lab");

        // UserPromptSubmit without tool_name
        let ups = normalize_payload(
            r#"{"hook_event_name":"UserPromptSubmit","cwd":"/other","prompt":"read /secure/example-lab"}"#,
            AgentKind::Codex,
            HookEventKind::UserPromptSubmit,
            "research",
        )
        .expect("parse UserPromptSubmit");
        assert_eq!(ups.event, HookEventKind::UserPromptSubmit);
        assert_eq!(ups.tool, "user_prompt_submit");
        assert!(ups.raw_input_summary.contains("/secure/example-lab"));

        // PreToolUse with array-form command
        let pt = normalize_payload(
            r#"{"hook_event_name":"PreToolUse","cwd":"/other","tool_name":"shell","tool_input":{"command":["powershell","-Command","Get-Content secret.md"]}}"#,
            AgentKind::Codex,
            HookEventKind::PreToolUse,
            "research",
        )
        .expect("parse PreToolUse array cmd");
        assert_eq!(pt.command, "powershell -Command Get-Content secret.md");

        let deny = PolicyDecision {
            decision: DecisionKind::Deny,
            rule_id: "VAULT-AGENT-001".to_string(),
            category: "vault_access".to_string(),
            hook_name: "vault-agent-allowlist".to_string(),
            reason: "Blocked".to_string(),
            reason_zh: "已拦截".to_string(),
            audit_id: "e1".to_string(),
        };

        let ss_json = parse_json(&deny.format_for_agent_event(AgentKind::Codex, HookEventKind::SessionStart)).unwrap();
        assert_eq!(ss_json.get("continue"), Some(&JsonValue::Bool(false)));
        assert!(ss_json.get_str("stopReason").unwrap().contains("VAULT-AGENT-001"));

        let ups_json = parse_json(&deny.format_for_agent_event(AgentKind::Codex, HookEventKind::UserPromptSubmit)).unwrap();
        assert_eq!(ups_json.get_str("decision"), Some("block"));

        let pt_json = parse_json(&deny.format_for_agent_event(AgentKind::Codex, HookEventKind::PreToolUse)).unwrap();
        let hso = pt_json.get("hookSpecificOutput").expect("hookSpecificOutput");
        assert_eq!(hso.get_str("hookEventName"), Some("PreToolUse"));
        assert_eq!(hso.get_str("permissionDecision"), Some("deny"));

        assert_eq!(
            PolicyDecision::allow("ok".into()).format_for_agent_event(AgentKind::Codex, HookEventKind::PreToolUse),
            "{}"
        );

        // to_pretty_json round-trip
        let orig = parse_json(r#"{"a":1,"b":[true,null,"x"],"c":{"nested":"hi"}}"#).unwrap();
        let pretty = orig.to_pretty_json();
        assert!(pretty.contains('\n'));
        assert_eq!(parse_json(&pretty).unwrap(), orig);
    }
}
