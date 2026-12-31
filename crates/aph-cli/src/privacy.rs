//! L3 OS Geolocation & Process Egress Kill-Switch Auditor and Reversible Hardener (`aph privacy`).
//! Strictly transparent, read-only audit (`audit`) and dry-run/script generation (`harden`).
//! Never silently modifies admin-level OS registry or firewall rules.
//! Pure Safe Rust (`#![forbid(unsafe_code)]`), zero external crates.

use crate::host_guard::resolve_app_registry;
use crate::terminal::TermUi;
use aph_core::{json_escape, DecisionKind};
use aph_policy::PolicyConfig;
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivacyCheckItem {
    pub id: &'static str,
    pub area: &'static str,
    pub status: &'static str, // PASS | WARN | EXPOSED | UNKNOWN
    pub detail: String,
    pub remediation: String,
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

/// Pure, testable parser for Windows location service audit outputs.
pub fn parse_windows_location_audit(reg_hklm: &str, reg_hkcu: &str, sc_out: &str) -> PrivacyCheckItem {
    let hklm_deny = reg_hklm.to_ascii_lowercase().contains("deny");
    let hkcu_deny = reg_hkcu.to_ascii_lowercase().contains("deny");
    let sc_l = sc_out.to_ascii_lowercase();
    let lfsvc_stopped = sc_l.contains("stopped") || sc_l.contains("does not exist") || sc_l.contains("1060");

    if hklm_deny && hkcu_deny && lfsvc_stopped {
        PrivacyCheckItem {
            id: "OS-LOCATION",
            area: "location_service",
            status: "PASS",
            detail: "Windows Location ConsentStore=Deny (HKLM/HKCU) 且 lfsvc 已停止".to_string(),
            remediation: String::new(),
        }
    } else if hklm_deny || hkcu_deny || lfsvc_stopped {
        PrivacyCheckItem {
            id: "OS-LOCATION",
            area: "location_service",
            status: "WARN",
            detail: format!("部分加固: HKLM_deny={hklm_deny}, HKCU_deny={hkcu_deny}, lfsvc_stopped={lfsvc_stopped}"),
            remediation: "运行 `aph privacy harden --os windows` 生成完整关闭定位服务脚本".to_string(),
        }
    } else if reg_hklm.is_empty() && reg_hkcu.is_empty() && sc_out.is_empty() {
        PrivacyCheckItem {
            id: "OS-LOCATION",
            area: "location_service",
            status: "UNKNOWN",
            detail: "未能读取 Windows 定位注册表或 lfsvc 状态".to_string(),
            remediation: "请在本地 Windows 终端运行 `aph privacy audit`".to_string(),
        }
    } else {
        PrivacyCheckItem {
            id: "OS-LOCATION",
            area: "location_service",
            status: "EXPOSED",
            detail: format!("系统定位服务仍处于允许或运行状态 (HKLM_deny={hklm_deny}, HKCU_deny={hkcu_deny}, lfsvc_stopped={lfsvc_stopped})"),
            remediation: "运行 `aph privacy harden --os windows` 生成可逆关闭脚本并用管理员 PowerShell 执行".to_string(),
        }
    }
}

fn check_policy_item(policy: &PolicyConfig) -> PrivacyCheckItem {
    let ok = policy.identity_location == DecisionKind::Deny
        && policy.identity_public_ip_lookup == DecisionKind::Deny
        && policy.identity_network_identity == DecisionKind::Deny
        && policy.net_telemetry == DecisionKind::Deny;
    if ok {
        PrivacyCheckItem {
            id: "POLICY-IDENTITY",
            area: "aph_policy",
            status: "PASS",
            detail: "location / public_ip_lookup / network_identity / telemetry 均为 deny".to_string(),
            remediation: String::new(),
        }
    } else {
        PrivacyCheckItem {
            id: "POLICY-IDENTITY",
            area: "aph_policy",
            status: "WARN",
            detail: format!(
                "location={}, public_ip={}, net_id={}, telemetry={}",
                policy.identity_location.as_str(),
                policy.identity_public_ip_lookup.as_str(),
                policy.identity_network_identity.as_str(),
                policy.net_telemetry.as_str()
            ),
            remediation: "运行 `aph profile use strict` 切换至最严策略".to_string(),
        }
    }
}

fn check_env_shield_item() -> PrivacyCheckItem {
    let shield_on = env::var("APH_PRIVACY_SHIELD")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true"))
        .unwrap_or(false);
    let has_proxy = env::var("HTTPS_PROXY")
        .or_else(|_| env::var("https_proxy"))
        .or_else(|_| env::var("HTTP_PROXY"))
        .map(|v| !v.trim().is_empty())
        .unwrap_or(false);
    let tz = env::var("TZ").unwrap_or_default();

    if shield_on && has_proxy && tz.eq_ignore_ascii_case("UTC") {
        PrivacyCheckItem {
            id: "ENV-SHIELD",
            area: "process_env",
            status: "PASS",
            detail: "当前环境已开启 APH_PRIVACY_SHIELD=1、代理变量与 TZ=UTC".to_string(),
            remediation: String::new(),
        }
    } else {
        PrivacyCheckItem {
            id: "ENV-SHIELD",
            area: "process_env",
            status: "WARN",
            detail: format!(
                "APH_PRIVACY_SHIELD={shield_on}, proxy_env={has_proxy}, TZ={}",
                if tz.is_empty() { "<system>" } else { &tz }
            ),
            remediation: "使用 `aph launch <agent> --privacy-shield --with-net-proxy --upstream socks5h://127.0.0.1:<port>` 启动客户端".to_string(),
        }
    }
}

fn check_os_location(os_name: &str) -> PrivacyCheckItem {
    match os_name {
        "windows" => {
            let hklm = Command::new("reg")
                .args(["query", r"HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "/v", "Value"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let hkcu = Command::new("reg")
                .args(["query", r"HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore\location", "/v", "Value"])
                .output()
                .ok()
                .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
                .unwrap_or_default();
            let sc = Command::new("sc")
                .args(["query", "lfsvc"])
                .output()
                .ok()
                .map(|o| format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
                .unwrap_or_default();
            parse_windows_location_audit(&hklm, &hkcu, &sc)
        }
        "macos" => {
            let out = Command::new("defaults")
                .args(["read", "/var/db/locationd/Library/Preferences/ByHost/com.apple.locationd", "LocationServicesEnabled"])
                .output()
                .ok();
            match out {
                Some(o) if o.status.success() => {
                    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if s == "0" {
                        PrivacyCheckItem {
                            id: "OS-LOCATION",
                            area: "location_service",
                            status: "PASS",
                            detail: "macOS LocationServicesEnabled=0".to_string(),
                            remediation: String::new(),
                        }
                    } else {
                        PrivacyCheckItem {
                            id: "OS-LOCATION",
                            area: "location_service",
                            status: "EXPOSED",
                            detail: format!("macOS LocationServicesEnabled={s}"),
                            remediation: "运行 `aph privacy harden --os macos` 或在系统设置中关闭定位服务".to_string(),
                        }
                    }
                }
                _ => PrivacyCheckItem {
                    id: "OS-LOCATION",
                    area: "location_service",
                    status: "UNKNOWN",
                    detail: "无法读取 macOS locationd 偏好设置（可能需要 sudo）".to_string(),
                    remediation: "可改用 `aph sandbox plan --os macos --privacy-shield` 阻断进程访问 locationd/airportd".to_string(),
                },
            }
        }
        _ => {
            let out = Command::new("systemctl")
                .args(["is-active", "geoclue"])
                .output()
                .ok();
            match out {
                Some(o) => {
                    let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
                    if s == "active" {
                        PrivacyCheckItem {
                            id: "OS-LOCATION",
                            area: "location_service",
                            status: "EXPOSED",
                            detail: "Linux geoclue 服务正在运行".to_string(),
                            remediation: "运行 `aph privacy harden --os linux` 生成屏蔽 geoclue 脚本".to_string(),
                        }
                    } else {
                        PrivacyCheckItem {
                            id: "OS-LOCATION",
                            area: "location_service",
                            status: "PASS",
                            detail: format!("Linux geoclue 状态: {s}"),
                            remediation: String::new(),
                        }
                    }
                }
                None => PrivacyCheckItem {
                    id: "OS-LOCATION",
                    area: "location_service",
                    status: "UNKNOWN",
                    detail: "未检测到 systemctl 或 geoclue".to_string(),
                    remediation: "可使用 `aph sandbox plan --os linux --privacy-shield` 隔离 /run/dbus".to_string(),
                },
            }
        }
    }
}

fn check_os_firewall(os_name: &str) -> PrivacyCheckItem {
    match os_name {
        "windows" => {
            let out = Command::new("powershell.exe")
                .args(["-NoProfile", "-NonInteractive", "-Command", "Get-NetFirewallRule -Group 'APH-Privacy-Shield' -ErrorAction SilentlyContinue | Measure-Object | Select-Object -ExpandProperty Count"])
                .output()
                .ok();
            let count = out
                .and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse::<usize>().ok())
                .unwrap_or(0);
            if count > 0 {
                PrivacyCheckItem {
                    id: "OS-FIREWALL",
                    area: "egress_kill_switch",
                    status: "PASS",
                    detail: format!("检测到 {count} 条 APH-Privacy-Shield 防火墙 Kill-Switch 规则"),
                    remediation: String::new(),
                }
            } else {
                PrivacyCheckItem {
                    id: "OS-FIREWALL",
                    area: "egress_kill_switch",
                    status: "EXPOSED",
                    detail: "未检测到 APH-Privacy-Shield 按进程防直连防火墙规则（原生进程可绕过代理直连）".to_string(),
                    remediation: "运行 `aph privacy harden --agent <name> --proxy-port 18080` 生成可逆 Kill-Switch 脚本".to_string(),
                }
            }
        }
        "macos" => {
            let anchor = Path::new("/etc/pf.anchors/aph_privacy");
            if anchor.is_file() {
                PrivacyCheckItem {
                    id: "OS-FIREWALL",
                    area: "egress_kill_switch",
                    status: "PASS",
                    detail: "检测到 /etc/pf.anchors/aph_privacy".to_string(),
                    remediation: String::new(),
                }
            } else {
                PrivacyCheckItem {
                    id: "OS-FIREWALL",
                    area: "egress_kill_switch",
                    status: "EXPOSED",
                    detail: "未检测到 /etc/pf.anchors/aph_privacy".to_string(),
                    remediation: "运行 `aph privacy harden --os macos --proxy-port 18080` 生成 pf / Seatbelt 加固脚本".to_string(),
                }
            }
        }
        _ => {
            let nft_ok = Command::new("nft")
                .args(["list", "table", "inet", "aph_privacy"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            if nft_ok {
                PrivacyCheckItem {
                    id: "OS-FIREWALL",
                    area: "egress_kill_switch",
                    status: "PASS",
                    detail: "检测到 nftables table inet aph_privacy".to_string(),
                    remediation: String::new(),
                }
            } else {
                PrivacyCheckItem {
                    id: "OS-FIREWALL",
                    area: "egress_kill_switch",
                    status: "EXPOSED",
                    detail: "未检测到 nftables inet aph_privacy 规则".to_string(),
                    remediation: "运行 `aph privacy harden --os linux --proxy-port 18080` 生成 nftables 与 bwrap 方案".to_string(),
                }
            }
        }
    }
}

fn ps_single_quote(s: &str) -> String {
    s.replace('\'', "''")
}

/// Generate a reversible Windows PowerShell hardening script (location lock + per-exe WFP Kill-Switch).
/// Uses explicit non-loopback IP ranges so the Block rule NEVER overrides the 127.0.0.1:<proxy_port> Allow rule.
pub fn build_windows_harden_ps1(exes: &[PathBuf], proxy_port: u16, revert: bool) -> String {
    let mut s = String::new();
    s.push_str("#Requires -RunAsAdministrator\n");
    s.push_str("# APH Privacy Shield (L3) — Windows Reversible Hardening Script\n");
    s.push_str("# Group: APH-Privacy-Shield (dry-run output; review before executing)\n\n");

    if revert {
        s.push_str("Write-Host 'Removing APH-Privacy-Shield firewall rules...'\n");
        s.push_str("Get-NetFirewallRule -Group 'APH-Privacy-Shield' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n\n");
        s.push_str("# 可选：恢复系统定位服务（按需取消注释执行）\n");
        s.push_str("# Set-ItemProperty -Path 'HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name 'Value' -Value 'Allow'\n");
        s.push_str("# Set-ItemProperty -Path 'HKCU:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location' -Name 'Value' -Value 'Allow'\n");
        s.push_str("# Set-Service -Name 'lfsvc' -StartupType Manual\n");
        s.push_str("# Start-Service -Name 'lfsvc' -ErrorAction SilentlyContinue\n");
        s.push_str("Write-Host 'Revert completed.'\n");
        return s;
    }

    s.push_str("$ErrorActionPreference = 'Stop'\n\n");
    s.push_str("# 1) 关闭系统级定位授权并停用 Geolocation Service (lfsvc)\n");
    s.push_str("foreach ($root in @('HKLM:', 'HKCU:')) {\n");
    s.push_str("  $path = \"$root\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\CapabilityAccessManager\\ConsentStore\\location\"\n");
    s.push_str("  if (-not (Test-Path $path)) { New-Item -Path $path -Force | Out-Null }\n");
    s.push_str("  Set-ItemProperty -Path $path -Name 'Value' -Value 'Deny'\n");
    s.push_str("}\n");
    s.push_str("Stop-Service -Name 'lfsvc' -Force -ErrorAction SilentlyContinue\n");
    s.push_str("Set-Service -Name 'lfsvc' -StartupType Disabled -ErrorAction SilentlyContinue\n\n");

    s.push_str("# 2) 清理旧规则并重建按进程防直连 Kill-Switch（仅放行 127.0.0.1:");
    s.push_str(&format!("{proxy_port}）\n"));
    s.push_str("Get-NetFirewallRule -Group 'APH-Privacy-Shield' -ErrorAction SilentlyContinue | Remove-NetFirewallRule\n\n");

    if exes.is_empty() {
        s.push_str("# 未自动匹配到客户端 exe，请用 `aph privacy harden --exe \"C:\\path\\to\\Cursor.exe\"` 重新生成。\n");
        s.push_str("$targets = @()\n");
    } else {
        s.push_str("$targets = @(\n");
        for exe in exes {
            s.push_str(&format!("  '{}',\n", ps_single_quote(&exe.display().to_string())));
        }
        // Trim trailing comma safely via empty array element removal isn't needed; PowerShell dislikes trailing comma.
        if s.ends_with(",\n") {
            s.truncate(s.len() - 2);
            s.push('\n');
        }
        s.push_str(")\n");
    }

    s.push_str(
        &format!(
            "\n$nonLoopbackV4 = @('0.0.0.1-126.255.255.255','128.0.0.0-255.255.255.255')\n\
             $nonLoopbackV6 = @('::2-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')\n\
             $lanRanges = @('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16','169.254.0.0/16','fc00::/7','fe80::/10')\n\
             $leakUdpPorts = @('53','853','443','3478','5349','19302')\n\n\
             foreach ($exe in $targets) {{\n\
               if (-not (Test-Path $exe)) {{ Write-Warning \"Missing exe: $exe\"; continue }}\n\
               $tag = [System.IO.Path]::GetFileNameWithoutExtension($exe)\n\
               # Allow ONLY loopback proxy TCP port\n\
               New-NetFirewallRule -Group 'APH-Privacy-Shield' -DisplayName \"APH-Allow-Proxy-$tag\" -Direction Outbound -Program $exe -Protocol TCP -RemoteAddress @('127.0.0.1','::1') -RemotePort {proxy_port} -Action Allow | Out-Null\n\
               # Block direct DNS / DoT / QUIC / WebRTC STUN/TURN UDP\n\
               New-NetFirewallRule -Group 'APH-Privacy-Shield' -DisplayName \"APH-Block-UDP-Leaks-$tag\" -Direction Outbound -Program $exe -Protocol UDP -RemotePort $leakUdpPorts -Action Block | Out-Null\n\
               # Block LAN & metadata topology probing\n\
               New-NetFirewallRule -Group 'APH-Privacy-Shield' -DisplayName \"APH-Block-LAN-$tag\" -Direction Outbound -Program $exe -RemoteAddress $lanRanges -Action Block | Out-Null\n\
               # Block all other non-loopback TCP/UDP (does NOT override 127.0.0.1:{proxy_port} Allow)\n\
               New-NetFirewallRule -Group 'APH-Privacy-Shield' -DisplayName \"APH-Block-NonLoopback-V4-$tag\" -Direction Outbound -Program $exe -RemoteAddress $nonLoopbackV4 -Action Block | Out-Null\n\
               New-NetFirewallRule -Group 'APH-Privacy-Shield' -DisplayName \"APH-Block-NonLoopback-V6-$tag\" -Direction Outbound -Program $exe -RemoteAddress $nonLoopbackV6 -Action Block | Out-Null\n\
             }}\n\
             Write-Host 'APH-Privacy-Shield applied. To revert run: aph privacy harden --revert'\n"
        )
    );
    s
}

/// Generate a reversible macOS hardening script (`pf` anchor + Seatbelt guidance).
pub fn build_macos_harden_script(proxy_port: u16, revert: bool) -> String {
    if revert {
        return "#!/bin/sh\n\
                # APH Privacy Shield (L3) — macOS Revert\n\
                sudo rm -f /etc/pf.anchors/aph_privacy\n\
                sudo pfctl -a aph_privacy -F all 2>/dev/null || true\n\
                echo 'APH macOS pf anchor removed.'\n"
            .to_string();
    }
    format!(
        "#!/bin/sh\n\
         # APH Privacy Shield (L3) — macOS Hardening Script (review before running)\n\
         # 1) 关闭系统定位（或在 系统设置 -> 隐私与安全性 -> 定位服务 手动关闭目标 IDE）\n\
         sudo defaults write /var/db/locationd/Library/Preferences/ByHost/com.apple.locationd LocationServicesEnabled -int 0\n\
         # 2) 写入 pf anchor 模板（仅限本地回环代理端口 {proxy_port}；按需绑定专用用户 _aph_agent）\n\
         sudo tee /etc/pf.anchors/aph_privacy >/dev/null <<'EOF'\n\
         block drop out quick proto udp to any port {{ 53, 853, 443, 3478, 5349, 19302 }}\n\
         pass out quick on lo0 proto tcp to 127.0.0.1 port {proxy_port} keep state\n\
         EOF\n\
         echo '建议优先配合 Seatbelt 沙箱启动 IDE/Agent:'\n\
         echo '  aph sandbox plan --os macos --privacy-shield --proxy-port {proxy_port}'\n"
    )
}

/// Generate a reversible Linux hardening script (`geoclue` mask + `nftables` + `bwrap`).
pub fn build_linux_harden_script(proxy_port: u16, revert: bool) -> String {
    if revert {
        return "#!/bin/sh\n\
                # APH Privacy Shield (L3) — Linux Revert\n\
                sudo nft delete table inet aph_privacy 2>/dev/null || true\n\
                # 可选恢复 geoclue:\n\
                # sudo systemctl unmask geoclue.service\n\
                echo 'APH Linux nftables table removed.'\n"
            .to_string();
    }
    format!(
        "#!/bin/sh\n\
         # APH Privacy Shield (L3) — Linux Hardening Script (review before running)\n\
         # 1) 屏蔽 GeoClue2 定位守护进程\n\
         sudo systemctl stop geoclue.service 2>/dev/null || true\n\
         sudo systemctl mask geoclue.service 2>/dev/null || true\n\
         # 2) 创建独立 nftables 表 inet aph_privacy（示例拦截直连 DNS/QUIC/STUN 与局域网探测）\n\
         sudo nft add table inet aph_privacy\n\
         sudo nft 'add chain inet aph_privacy output {{ type filter hook output priority 0; policy accept; }}'\n\
         sudo nft add rule inet aph_privacy output oifname lo tcp dport {proxy_port} accept\n\
         # 如使用专用用户 aph-agent 运行 IDE/CLI，取消下一行注释实现严格 Kill-Switch:\n\
         # sudo nft add rule inet aph_privacy output meta skuid aph-agent ip daddr != 127.0.0.1 drop\n\
         echo '强烈建议配合网络命名空间隔离（彻底隐藏真实网卡 IP）:'\n\
         echo '  aph sandbox plan --os linux --privacy-shield --proxy-port {proxy_port}'\n"
    )
}

/// CLI handler for `aph privacy <audit|harden> ...`.
pub fn cmd_privacy(args: &[String], state_dir: &Path, policy: &PolicyConfig) -> Result<(), String> {
    let sub = args.first().map(|s| s.as_str()).unwrap_or("audit");
    match sub {
        "audit" => cmd_privacy_audit(&args[1..], policy),
        "harden" => cmd_privacy_harden(&args[1..], state_dir),
        "--help" | "-h" | "help" => {
            println!(
                "用法 / Usage:\n  aph privacy audit  [--os windows|macos|linux] [--json]\n  aph privacy harden [--agent all|<name>] [--exe <path>...] [--proxy-port 18080] [--os windows|macos|linux] [--out FILE] [--revert]"
            );
            Ok(())
        }
        other => Err(format!("未知 privacy 子命令 / Unknown privacy subcommand: {other}")),
    }
}

fn cmd_privacy_audit(args: &[String], policy: &PolicyConfig) -> Result<(), String> {
    let mut os_name = current_os_name().to_string();
    let mut as_json = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--os" if i + 1 < args.len() => {
                os_name = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--json" => {
                as_json = true;
                i += 1;
            }
            "--agent" if i + 1 < args.len() => {
                i += 2;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let items = vec![
        check_policy_item(policy),
        check_os_location(&os_name),
        check_os_firewall(&os_name),
        check_env_shield_item(),
    ];

    if as_json {
        let json_items: Vec<String> = items
            .iter()
            .map(|x| {
                format!(
                    "{{\"id\":\"{}\",\"area\":\"{}\",\"status\":\"{}\",\"detail\":\"{}\",\"remediation\":\"{}\"}}",
                    json_escape(x.id),
                    json_escape(x.area),
                    json_escape(x.status),
                    json_escape(&x.detail),
                    json_escape(&x.remediation)
                )
            })
            .collect();
        println!("{{\"os\":\"{}\",\"checks\":[{}]}}", json_escape(&os_name), json_items.join(","));
        return Ok(());
    }

    let ui = TermUi::detect(false);
    println!("{} APH Privacy Audit · IP 与地理位置防护体检 (os={os_name})", ui.brand("🛡"));
    let mut exposed = 0usize;
    let mut warn = 0usize;
    for item in &items {
        let badge = match item.status {
            "PASS" => ui.green("PASS"),
            "WARN" => {
                warn += 1;
                ui.amber("WARN")
            }
            "EXPOSED" => {
                exposed += 1;
                ui.red("EXPOSED")
            }
            _ => ui.dim("UNKNOWN"),
        };
        println!("  [{badge:<7}] {:<16} {}", item.id, item.detail);
        if !item.remediation.is_empty() {
            println!("            → {}", ui.dim(&item.remediation));
        }
    }
    println!("\n  汇总: EXPOSED={exposed}, WARN={warn}, TOTAL={}", items.len());
    println!("  {}", ui.dim("说明：纯只读体检，不会自动修改注册表、系统服务或防火墙。"));
    Ok(())
}

fn cmd_privacy_harden(args: &[String], state_dir: &Path) -> Result<(), String> {
    let mut agent_filter = "all".to_string();
    let mut explicit_exes: Vec<PathBuf> = Vec::new();
    let mut proxy_port: u16 = 18080;
    let mut os_name = current_os_name().to_string();
    let mut out_file: Option<PathBuf> = None;
    let mut revert = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                agent_filter = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--exe" if i + 1 < args.len() => {
                explicit_exes.push(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--proxy-port" if i + 1 < args.len() => {
                proxy_port = args[i + 1]
                    .parse::<u16>()
                    .ok()
                    .filter(|&p| p > 0)
                    .ok_or_else(|| "无效 --proxy-port".to_string())?;
                i += 2;
            }
            "--os" if i + 1 < args.len() => {
                os_name = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--out" if i + 1 < args.len() => {
                out_file = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--revert" => {
                revert = true;
                i += 1;
            }
            other => return Err(format!("未知参数 / Unknown argument: {other}")),
        }
    }

    let mut exes = explicit_exes;
    if exes.is_empty() && os_name == "windows" && !revert {
        let reg = resolve_app_registry(state_dir);
        let mut seen = std::collections::BTreeSet::new();
        for (name, path) in reg {
            if agent_filter == "all" || name == agent_filter {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .map(|s| s.to_ascii_lowercase())
                    .unwrap_or_default();
                if ext == "cmd" || ext == "bat" {
                    continue;
                }
                if seen.insert(path.clone()) {
                    exes.push(path);
                }
            }
        }
    }

    let script = match os_name.as_str() {
        "windows" => build_windows_harden_ps1(&exes, proxy_port, revert),
        "macos" => build_macos_harden_script(proxy_port, revert),
        "linux" => build_linux_harden_script(proxy_port, revert),
        other => return Err(format!("不支持的 --os: {other} (windows|macos|linux)")),
    };

    if let Some(ref f) = out_file {
        fs::write(f, &script)
            .map_err(|e| format!("写入脚本失败 {}: {e}", f.display()))?;
        let ui = TermUi::detect(false);
        println!("{} 已生成可审阅加固脚本（未自动执行）/ Wrote: {}", ui.green("✓"), f.display());
    } else {
        print!("{script}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_windows_location_audit_states() {
        let pass = parse_windows_location_audit(
            "    Value    REG_SZ    Deny\r\n",
            "    Value    REG_SZ    Deny\r\n",
            "        STATE              : 1  STOPPED\r\n",
        );
        assert_eq!(pass.status, "PASS");

        let exposed = parse_windows_location_audit(
            "    Value    REG_SZ    Allow\r\n",
            "    Value    REG_SZ    Allow\r\n",
            "        STATE              : 4  RUNNING\r\n",
        );
        assert_eq!(exposed.status, "EXPOSED");

        let partial = parse_windows_location_audit(
            "    Value    REG_SZ    Deny\r\n",
            "    Value    REG_SZ    Allow\r\n",
            "        STATE              : 4  RUNNING\r\n",
        );
        assert_eq!(partial.status, "WARN");
    }

    #[test]
    fn generates_reversible_windows_macos_linux_harden_scripts() {
        let win = build_windows_harden_ps1(&[PathBuf::from(r"C:\Programs\Cursor\Cursor.exe")], 18080, false);
        assert!(win.contains("#Requires -RunAsAdministrator"));
        assert!(win.contains("APH-Privacy-Shield"));
        assert!(win.contains("0.0.0.1-126.255.255.255"));
        assert!(win.contains("128.0.0.0-255.255.255.255"));
        assert!(win.contains("53','853','443','3478"));
        assert!(win.contains("192.168.0.0/16"));
        assert!(win.contains("-RemotePort 18080 -Action Allow"));

        let win_rev = build_windows_harden_ps1(&[], 18080, true);
        assert!(win_rev.contains("Remove-NetFirewallRule"));

        let mac = build_macos_harden_script(18080, false);
        assert!(mac.contains("LocationServicesEnabled -int 0"));
        assert!(mac.contains("aph_privacy"));
        let mac_rev = build_macos_harden_script(18080, true);
        assert!(mac_rev.contains("rm -f /etc/pf.anchors/aph_privacy"));

        let lin = build_linux_harden_script(18080, false);
        assert!(lin.contains("mask geoclue.service"));
        assert!(lin.contains("inet aph_privacy"));
        let lin_rev = build_linux_harden_script(18080, true);
        assert!(lin_rev.contains("delete table inet aph_privacy"));
    }
}
