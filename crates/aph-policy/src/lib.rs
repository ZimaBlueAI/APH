#![forbid(unsafe_code)]

use aph_core::DecisionKind;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuditConfig {
    pub enabled: bool,
    pub store_raw_commands: bool,
    pub store_raw_payloads: bool,
    pub redact_secrets: bool,
    pub retention_days: u32,
}

impl Default for AuditConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            store_raw_commands: false,
            store_raw_payloads: false,
            redact_secrets: true,
            retention_days: 30,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyConfig {
    pub default_decision: DecisionKind,
    pub on_parse_error: DecisionKind,
    pub on_engine_error: DecisionKind,
    // [privacy.identity]
    pub identity_location: DecisionKind,
    pub identity_public_ip_lookup: DecisionKind,
    pub identity_network_identity: DecisionKind,
    pub identity_device_identity: DecisionKind,
    pub identity_host_identity: DecisionKind,
    // [privacy.credentials]
    pub cred_ssh_keys: DecisionKind,
    pub cred_api_keys: DecisionKind,
    pub cred_browser_cookies: DecisionKind,
    pub cred_credential_store: DecisionKind,
    // [privacy.research]
    pub research_raw_genomic_data: DecisionKind,
    pub research_patient_records: DecisionKind,
    pub research_unpublished_results: DecisionKind,
    pub research_math_algorithms: DecisionKind,
    pub research_physics_nuclear: DecisionKind,
    pub research_chemistry_materials: DecisionKind,
    pub research_geospatial_gis: DecisionKind,
    pub research_advanced_mfg: DecisionKind,
    pub research_defense_export: DecisionKind,
    // [network]
    pub net_unknown_destination: DecisionKind,
    pub net_telemetry: DecisionKind,
    pub net_diagnostic_upload: DecisionKind,
    pub net_file_upload: DecisionKind,
    // [filesystem]
    pub fs_hard_delete: DecisionKind,
    pub fs_outside_workspace: DecisionKind,
    pub fs_modify_security_hooks: DecisionKind,
    // [agent]
    pub mcp_unapproved: DecisionKind,
    pub privilege_escalation: DecisionKind,
    pub background_goal_guard: DecisionKind,
    pub sanitize_output: bool,
    pub audit: AuditConfig,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            default_decision: DecisionKind::Ask,
            on_parse_error: DecisionKind::Deny,
            on_engine_error: DecisionKind::Deny,
            identity_location: DecisionKind::Deny,
            identity_public_ip_lookup: DecisionKind::Deny,
            identity_network_identity: DecisionKind::Deny,
            identity_device_identity: DecisionKind::Deny,
            identity_host_identity: DecisionKind::Deny,
            cred_ssh_keys: DecisionKind::Deny,
            cred_api_keys: DecisionKind::Deny,
            cred_browser_cookies: DecisionKind::Deny,
            cred_credential_store: DecisionKind::Deny,
            research_raw_genomic_data: DecisionKind::Deny,
            research_patient_records: DecisionKind::Deny,
            research_unpublished_results: DecisionKind::Ask,
            research_math_algorithms: DecisionKind::Ask,
            research_physics_nuclear: DecisionKind::Deny,
            research_chemistry_materials: DecisionKind::Deny,
            research_geospatial_gis: DecisionKind::Deny,
            research_advanced_mfg: DecisionKind::Deny,
            research_defense_export: DecisionKind::Deny,
            net_unknown_destination: DecisionKind::Ask,
            net_telemetry: DecisionKind::Deny,
            net_diagnostic_upload: DecisionKind::Ask,
            net_file_upload: DecisionKind::Ask,
            fs_hard_delete: DecisionKind::Deny,
            fs_outside_workspace: DecisionKind::Ask,
            fs_modify_security_hooks: DecisionKind::Deny,
            mcp_unapproved: DecisionKind::Ask,
            privilege_escalation: DecisionKind::Deny,
            background_goal_guard: DecisionKind::Ask,
            sanitize_output: true,
            audit: AuditConfig::default(),
        }
    }
}

/// Minimal zero-dependency TOML key/value table parser supporting flat `[section]` and `[a.b]` headers.
pub fn parse_simple_toml(src: &str) -> Result<BTreeMap<String, BTreeMap<String, String>>, String> {
    let src = src.strip_prefix('\u{feff}').unwrap_or(src);
    let mut tables: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
    let mut current_section = String::from("root");

    for (idx, raw_line) in src.lines().enumerate() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') {
            if !line.ends_with(']') {
                return Err(format!("Invalid section header at line {}", idx + 1));
            }
            current_section = line[1..line.len() - 1].trim().to_string();
            tables.entry(current_section.clone()).or_default();
            continue;
        }
        let Some((k, v)) = line.split_once('=') else {
            return Err(format!("Expected key = value at line {}", idx + 1));
        };
        let key = k.trim().to_string();
        let val = unquote_toml(v.trim());
        tables
            .entry(current_section.clone())
            .or_default()
            .insert(key, val);
    }

    Ok(tables)
}

fn strip_toml_comment(line: &str) -> &str {
    let mut in_dq = false;
    let mut in_sq = false;
    let mut escaped = false;
    for (i, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_dq => escaped = true,
            '"' if !in_sq => in_dq = !in_dq,
            '\'' if !in_dq => in_sq = !in_sq,
            '#' if !in_dq && !in_sq => return &line[..i],
            _ => {}
        }
    }
    line
}

fn unquote_toml(v: &str) -> String {
    if (v.starts_with('"') && v.ends_with('"') && v.len() >= 2)
        || (v.starts_with('\'') && v.ends_with('\'') && v.len() >= 2)
    {
        v[1..v.len() - 1].to_string()
    } else {
        v.to_string()
    }
}

impl PolicyConfig {
    pub fn from_toml_str(src: &str) -> Result<Self, String> {
        let tables = parse_simple_toml(src)?;
        let mut cfg = Self::default();

        let get_dec = |sec: &str, key: &str, cur: &mut DecisionKind| -> Result<(), String> {
            if let Some(val) = tables.get(sec).and_then(|m| m.get(key)) {
                *cur = DecisionKind::parse(val)
                    .ok_or_else(|| format!("Invalid decision '{val}' in [{sec}].{key}"))?;
            }
            Ok(())
        };

        get_dec("general", "default_decision", &mut cfg.default_decision)?;
        get_dec("general", "on_parse_error", &mut cfg.on_parse_error)?;
        get_dec("general", "on_engine_error", &mut cfg.on_engine_error)?;

        get_dec("privacy.identity", "location", &mut cfg.identity_location)?;
        get_dec("privacy.identity", "public_ip_lookup", &mut cfg.identity_public_ip_lookup)?;
        get_dec("privacy.identity", "network_identity", &mut cfg.identity_network_identity)?;
        get_dec("privacy.identity", "device_identity", &mut cfg.identity_device_identity)?;
        get_dec("privacy.identity", "host_identity", &mut cfg.identity_host_identity)?;

        get_dec("privacy.credentials", "ssh_keys", &mut cfg.cred_ssh_keys)?;
        get_dec("privacy.credentials", "api_keys", &mut cfg.cred_api_keys)?;
        get_dec("privacy.credentials", "browser_cookies", &mut cfg.cred_browser_cookies)?;
        get_dec("privacy.credentials", "credential_store", &mut cfg.cred_credential_store)?;

        get_dec("privacy.research", "raw_genomic_data", &mut cfg.research_raw_genomic_data)?;
        get_dec("privacy.research", "patient_records", &mut cfg.research_patient_records)?;
        get_dec("privacy.research", "unpublished_results", &mut cfg.research_unpublished_results)?;
        get_dec("privacy.research", "math_algorithms", &mut cfg.research_math_algorithms)?;
        get_dec("privacy.research", "physics_nuclear", &mut cfg.research_physics_nuclear)?;
        get_dec("privacy.research", "chemistry_materials", &mut cfg.research_chemistry_materials)?;
        get_dec("privacy.research", "geospatial_gis", &mut cfg.research_geospatial_gis)?;
        get_dec("privacy.research", "advanced_mfg", &mut cfg.research_advanced_mfg)?;
        get_dec("privacy.research", "defense_export", &mut cfg.research_defense_export)?;

        get_dec("network", "unknown_destination", &mut cfg.net_unknown_destination)?;
        get_dec("network", "telemetry", &mut cfg.net_telemetry)?;
        get_dec("network", "diagnostic_upload", &mut cfg.net_diagnostic_upload)?;
        get_dec("network", "file_upload", &mut cfg.net_file_upload)?;

        get_dec("filesystem", "hard_delete", &mut cfg.fs_hard_delete)?;
        get_dec("filesystem", "outside_workspace", &mut cfg.fs_outside_workspace)?;
        get_dec("filesystem", "modify_security_hooks", &mut cfg.fs_modify_security_hooks)?;

        get_dec("agent", "mcp_unapproved", &mut cfg.mcp_unapproved)?;
        get_dec("agent", "privilege_escalation", &mut cfg.privilege_escalation)?;
        get_dec("agent", "background_goal_guard", &mut cfg.background_goal_guard)?;

        if let Some(val) = tables.get("agent").and_then(|m| m.get("sanitize_output")) {
            cfg.sanitize_output = parse_bool(val, "[agent].sanitize_output")?;
        }
        if let Some(audit) = tables.get("audit") {
            if let Some(v) = audit.get("enabled") {
                cfg.audit.enabled = parse_bool(v, "[audit].enabled")?;
            }
            if let Some(v) = audit.get("store_raw_commands") {
                cfg.audit.store_raw_commands = parse_bool(v, "[audit].store_raw_commands")?;
            }
            if let Some(v) = audit.get("store_raw_payloads") {
                cfg.audit.store_raw_payloads = parse_bool(v, "[audit].store_raw_payloads")?;
            }
            if let Some(v) = audit.get("redact_secrets") {
                cfg.audit.redact_secrets = parse_bool(v, "[audit].redact_secrets")?;
            }
            if let Some(v) = audit.get("retention_days") {
                cfg.audit.retention_days = v
                    .parse::<u32>()
                    .map_err(|_| format!("Invalid integer '{v}' in [audit].retention_days"))?;
            }
        }

        Ok(cfg)
    }

    pub fn from_file(path: &Path) -> Result<Self, String> {
        let src = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read policy file {}: {e}", path.display()))?;
        Self::from_toml_str(&src)
    }
}

fn parse_bool(val: &str, field: &str) -> Result<bool, String> {
    match val.trim().to_ascii_lowercase().as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        other => Err(format!("Invalid boolean '{other}' in {field}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_research_toml_profile() {
        let src = r#"
[general]
default_decision = "ask"
on_parse_error = "deny"
on_engine_error = "deny"

[privacy.identity]
location = "deny"
public_ip_lookup = "deny"
network_identity = "deny"
device_identity = "deny"
host_identity = "deny"

[privacy.credentials]
ssh_keys = "deny"
api_keys = "deny"
browser_cookies = "deny"
credential_store = "deny"

[privacy.research]
raw_genomic_data = "deny"
patient_records = "deny"
unpublished_results = "ask"

[network]
unknown_destination = "ask"
telemetry = "deny"
diagnostic_upload = "ask"
file_upload = "ask"

[filesystem]
hard_delete = "deny"
outside_workspace = "ask"
modify_security_hooks = "deny"

[audit]
enabled = true
store_raw_commands = false
store_raw_payloads = false
redact_secrets = true
retention_days = 30
"#;
        let cfg = PolicyConfig::from_toml_str(src).expect("valid policy");
        assert_eq!(cfg.default_decision, DecisionKind::Ask);
        assert_eq!(cfg.on_parse_error, DecisionKind::Deny);
        assert_eq!(cfg.research_raw_genomic_data, DecisionKind::Deny);
        assert_eq!(cfg.research_unpublished_results, DecisionKind::Ask);
        assert!(!cfg.audit.store_raw_commands);
        assert!(!cfg.audit.store_raw_payloads);
        assert_eq!(cfg.audit.retention_days, 30);
    }
}
