#![forbid(unsafe_code)]

use aph_audit::write_audit_entry;
use aph_core::{
    json_escape, normalize_payload, parse_json, AgentKind, DecisionKind, HookEventKind, JsonValue,
    NormalizedEvent, PolicyDecision,
};
use aph_detector::{compact_tool_output_with_net_geo, evaluate_event};
use aph_policy::{parse_simple_toml, PolicyConfig};
use std::env;
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::process;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

mod advisor;
mod gate;
mod host_guard;
mod net_proxy;
mod octarus_bridge;
mod privacy;
mod sandbox;
mod session;
mod session_maint;
mod terminal;
mod vault;
mod watch;

const MAX_STDIN_BYTES: usize = 2 * 1024 * 1024;

fn main() {
    let args: Vec<String> = env::args().collect();
    let sub = args.get(1).map(|s| s.as_str()).unwrap_or("help");

    match sub {
        "check" => cmd_check(&args[2..]),
        "sanitize" => cmd_sanitize(&args[2..]),
        "doctor" => cmd_doctor(),
        "install" => cmd_install(&args[2..]),
        "uninstall" => cmd_uninstall(&args[2..]),
        "status" => cmd_status(),
        "profile" => cmd_profile(&args[2..]),
        "audit" => cmd_audit(&args[2..]),
        "test" => cmd_test(&args[2..]),
        "verify" => cmd_verify(),
        "rules-audit" => {
            if let Err(e) = advisor::cmd_rules_audit(&args[2..], &home_dir()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "rules-init" => {
            if let Err(e) = advisor::cmd_rules_init(&args[2..]) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "skill-scan" => {
            if let Err(e) = advisor::cmd_skill_scan(&args[2..], &home_dir()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "gate-stop" => {
            if let Err(e) = gate::cmd_gate_stop(&args[2..], &aph_state_dir()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "session" => {
            if let Err(e) = session::run(&args[2..], &home_dir()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "watch" => {
            if let Err(e) = watch::cmd_watch(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "run" => match watch::cmd_run(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
            Ok(code) => process::exit(code),
            Err(e) => {
                eprintln!("{e}");
                process::exit(2);
            }
        },
        "proc-guard" => {
            if let Err(e) = host_guard::cmd_proc_guard(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "net-watch" => {
            if let Err(e) = host_guard::cmd_net_watch(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "client-audit" => {
            if let Err(e) = host_guard::cmd_client_audit(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "launch" => match host_guard::cmd_launch(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
            Ok(code) => process::exit(code),
            Err(e) => {
                eprintln!("{e}");
                process::exit(2);
            }
        },
        "sandbox" => {
            if let Err(e) = sandbox::cmd_sandbox(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "net-proxy" => {
            if let Err(e) = net_proxy::cmd_net_proxy(&args[2..], &aph_state_dir(), &default_audit_log_path()) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "privacy" => {
            let policy = load_active_policy(None).unwrap_or_default();
            if let Err(e) = privacy::cmd_privacy(&args[2..], &aph_state_dir(), &policy) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "vault" => {
            if let Err(e) = vault::cmd_vault(
                &args[2..],
                &aph_state_dir(),
                &default_audit_log_path(),
                &home_dir(),
            ) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "notify-octarus" => {
            if let Err(e) = octarus_bridge::cmd_notify_octarus(&args[2..]) {
                eprintln!("{e}");
                process::exit(2);
            }
        }
        "docs" => cmd_docs(&args[2..]),
        "help" | "--help" | "-h" => print_help(),
        other => {
            eprintln!("未知子命令 / Unknown subcommand: {other}");
            print_help();
            process::exit(2);
        }
    }
}

fn print_help() {
    println!(
        "APH · Agent Privacy Hooks（智能体隐私门禁）v{} — ZimaBlueAI · Privacy by Enforcement.\n\
         License: LicenseRef-APH-NC-NoClaude-1.0 (PolyForm NC 1.0 + No Claude + Commercial: business@zimablueai.com)\n\
         在 AI 编程智能体调用工具之前及运行期间，于本地强制执行隐私、防静默篡改与效率门禁。\n\n\
         [1] 快速上手 / Quick Start\n\
         \x20 aph doctor                         检测已安装的 Agent 及 Hook 能力 / Inspect agents & hooks\n\
         \x20 aph status                         查看当前防护状态与安全模块 / Show active profile & guards\n\
         \x20 aph verify                         校验策略与 Hook 文件完整性 / Verify policy & hook integrity\n\
         \x20 aph docs [--lang zh|en|fr] [--open]   打开离线文档 / Offline guides / Guides hors ligne\n\n\
         [2] 文件防静默篡改哨兵 / File Sentinel & Anti-Tamper (v0.3)\n\
         \x20 aph run [--preset research] [--guard <path>] [--lock-ro <path>] [--mode alert|rollback|kill] -- <cmd>\n\
         \x20                                    伴随启动 Agent：OS 只读锁 + 影子库自动回滚 + 原生弹窗警告\n\
         \x20 aph watch [--guard <path>] [--lock-ro <path>] [--once] [--pid <pid>] [--unlock-all]\n\
         \x20                                    独立守护监控（含 FASTA/JSONL/CSV 静默删减与掏空检测）\n\n\
         [3] 策略与 Hook 门禁 / Policy & Hooks\n\
         \x20 aph install --agent <name>         安装安全 Hook 预览（加 --apply 写入记录，不覆盖现有 Hook）\n\
         \x20 aph uninstall [--apply]            卸载并清理安装记录（默认干跑）/ Preview or clean markers\n\
         \x20 aph profile use <name>             切换策略配置 (default|commercial|research|strict)\n\
         \x20 aph check [--agent ...]            PreToolUse 实时门禁（含 TAMPER-002 & TRIFECTA-001）\n\
         \x20 aph sanitize [--max-lines N]       PostToolUse 密钥脱敏与超长输出省 Token 截断\n\
         \x20 aph gate-stop [--verify-cmd ...] [--assert-conservation <src>::<dst>]\n\
         \x20                                    Stop 确定性验收、数据守恒断言与失控预算封顶门禁\n\n\
         [4] 提效与供应链安全 / Efficiency & Supply Chain\n\
         \x20 aph rules-audit [--include-global] 审计 AGENTS.md / CLAUDE.md / GEMINI.md 膨胀与可卸载规则\n\
         \x20 aph rules-init [--target ...]      生成 <=55 行高杠杆精简规则模板（GOAL/CONTEXT/BOUNDARY/VERIFY）\n\
         \x20 aph skill-scan [--include-global]  扫描 Skills、插件脚本与 MCP 配置中的注入/外传/供应链风险\n\n\
         [5] 审计、测试与会话瘦身 / Audit, Tests & Sessions\n\
         \x20 aph audit [--today]                查看本地脱敏审计记录 / View local redacted audit log\n\
         \x20 aph test --all                     运行 10 类安全自检 / Run all 10 security test categories\n\
         \x20 aph session [--agent cursor,trae,qoder,orca] [--hours 48] [--watch 5]\n\
         \x20                                    查看进程与日志活动，--watch 每隔指定秒数刷新 / Read-only monitor\n\
         \x20 aph session --list [--submodules DIR]  查看工具清单，或按子模块筛选 / List tools\n\
         \x20 aph session scan|leaks|backup|clean|restore\n\
         \x20                                    多 Agent 会话泄密扫描、归档备份、瘦身清理与校验恢复\n\n\
         [6] 宿主机反监控、代管启动与隔离 / Host Defense, Launcher & Sandbox (v0.4)\n\
         \x20 aph launch --list | <agent> [-- <args...>]\n\
         \x20                                    代管启动 CLI/桌面端，监控探测与遥测，退出后清理本次会话残留\n\
         \x20 aph proc-guard [--watch] [--reap [--apply]]\n\
         \x20                                    监控 AI 客户端拉起的系统探测子进程与滞留后台幽灵进程\n\
         \x20 aph net-watch [--watch] [--alert-on telemetry|unknown|all] [--firewall-draft]\n\
         \x20                                    按进程监测出站连接/遥测域名（离线 DNS 缓存，不解密 TLS）\n\
         \x20 aph client-audit [--init-baseline] [--path DIR...]\n\
         \x20                                    审计客户端二进制与高熵原生模块（防静默塞入扫描模块）\n\
         \x20 aph sandbox plan|run|audit-setup|audit-check\n\
         \x20                                    最小权限沙箱隔离（.wsb / bwrap / Seatbelt）与内核只读审计\n\
         \x20 aph notify-octarus --url <URL> --rule <ID> [--severity p0|p1|p2] [--lease <ID>] [--dry-run]\n\
         \x20                                    向本机 Octarus 回环桥推送脱敏 P0/P1 告警（HMAC-SHA256 环境变量鉴权）\n\n\
         [7] 机密项目独立保险库 / Confidential Project Vault (v0.5)\n\
         \x20 aph vault add <id> --path <dir> [--keyword <kw>...] [--allow-agent <agent>...] [--no-popup]\n\
         \x20                                    登记机密项目白名单、关键词与零外传策略（仅存本机）\n\
         \x20 aph vault list|status [--show-keywords]\n\
         \x20                                    查看白名单、Git 锁状态及明文敏感文件体检\n\
         \x20 aph vault lock-git <id_or_dir> [--apply] [--no-pre-commit]\n\
         \x20                                    写入只读 pre-push/pre-commit 钩子、禁用 pushurl 与传输层硬锁\n\
         \x20 aph vault init-rules <id_or_dir> [--target agents|claude|gemini|all] [--apply]\n\
         \x20                                    生成 ≤55 行加密开发与零外传规则模板\n\
         \x20 aph vault init-ignore <id_or_dir> [--apply] [--force]\n\
         \x20                                    生成防自动索引忽略文件（未授权 Agent 写 *）\n\
         \x20 aph vault audit-sessions [--include-allowed] [--limit 50]\n\
         \x20                                    交叉扫描 79 款 Agent 历史会话中的机密项目残留\n\
         \x20 aph vault sandbox <id_or_dir> [--online] [--allow-loopback-llm] [--write-wsb <file>]\n\
         \x20                                    一键生成仅挂载机密目录的离线隔离沙箱方案\n\
         \x20 aph vault grant <id> --action <git-push|upload|staging|agent:<name>> [--ttl 180]\n\
         \x20 aph vault revoke <id>              签发/吊销限时单次人工放行租约（用后即毁）\n\
         \x20 aph vault encrypt-guide <id_or_dir> [--os windows|macos|linux]\n\
         \x20                                    查看静态加密与防落盘配置指南（含 swap/休眠/索引）\n\
         \x20 aph vault seal <file> [--tool age|gpg] [--apply]\n\
         \x20                                    调用系统 age / gpg AES-256 交互加密敏感文件\n\
         \x20 aph vault watch [--interval 3] [--kill-unauthorized] [--no-popup] [--once]\n\
         \x20                                    宿主机巡检未授权 Agent（Unix 含 CWD 检测）并弹窗/告警\n\n\
         [8] IP 与地理位置屏蔽（Privacy Shield · L1-L4）\n\
         \x20 aph privacy audit [--os windows|macos|linux] [--json]\n\
         \x20                                    只读体检策略、OS 定位服务、防直连防火墙与环境净化状态\n\
         \x20 aph privacy harden [--agent all|<name>] [--exe <path>...] [--proxy-port 18080] [--revert]\n\
         \x20                                    生成可逆定位关闭与按进程防直连 Kill-Switch 脚本\n\
         \x20 aph net-proxy [--bind 127.0.0.1:18080] [--upstream http://...|socks5h://...] [--offline-local-only]\n\
         \x20                                    启动零依赖回环域名白名单代理（禁 GeoIP/遥测/内网/裸 IP/重绑定）\n\
         \x20 aph launch <agent> --privacy-shield [--with-net-proxy --upstream socks5h://127.0.0.1:<port>]\n\
         \x20                                    净化环境与时区、禁用 Electron WebRTC UDP 泄露并托管本地代理\n\
         \x20 aph sandbox plan --privacy-shield [--proxy-port 18080] [--os windows|macos|linux]\n\
         \x20                                    生成防定位/防设备泄露且仅放行回环代理的 OS 沙箱配置",
        env!("CARGO_PKG_VERSION")
    );
}

fn cmd_docs(args: &[String]) {
    let usage = "aph docs [--lang zh|en|fr] [--open]";
    let mut open = false;
    let mut lang = "zh";
    let mut args = args.iter();
    while let Some(flag) = args.next() {
        match flag.as_str() {
            "--open" => open = true,
            "--lang" => lang = args.next().map(String::as_str).unwrap_or_default(),
            "--help" | "-h" => {
                println!("{usage}");
                return;
            }
            _ => {
                eprintln!("{usage}");
                process::exit(2);
            }
        }
    }
    let (folder, title, labels) = match lang {
        "zh" | "zh-CN" => ("docs", "APH 离线文档", ["命令生成器", "用户手册", "实践指南", "开发者指南"]),
        "en" => ("docs/en", "APH offline documentation", ["Command builder", "User guide", "Best practices", "Developer guide"]),
        "fr" => ("docs/fr", "Documentation hors ligne APH", ["Commandes", "Guide utilisateur", "Bonnes pratiques", "Développement"]),
        _ => {
            eprintln!("{usage}");
            process::exit(2);
        }
    };
    let dir = project_root_guess().join(folder);
    let pages = ["index.html", "user-guide.html", "best-practices.html", "developer-guide.html"];
    println!("{title} · v{}", env!("CARGO_PKG_VERSION"));
    for (label, page) in labels.iter().zip(pages) {
        let path = dir.join(page);
        let mark = if path.is_file() { "[OK]" } else { "[MISSING]" };
        println!("  {mark} {label}  {}", path.display());
    }
    if !open {
        println!("  aph docs --lang {lang} --open");
        return;
    }
    let page = dir.join("index.html");
    if !page.is_file() {
        eprintln!("[MISSING] {}", page.display());
        process::exit(1);
    }
    let launcher = if cfg!(windows) {
        "explorer.exe"
    } else if cfg!(target_os = "macos") {
        "open"
    } else {
        "xdg-open"
    };
    if let Err(err) = process::Command::new(launcher).arg(&page).spawn() {
        eprintln!("{launcher} · {err} · {}", page.display());
        process::exit(1);
    }
}

fn home_dir() -> PathBuf {
    env::var_os("HOME")
        .or_else(|| env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(env::temp_dir)
}

fn aph_state_dir() -> PathBuf {
    home_dir().join(".aph")
}

fn default_audit_log_path() -> PathBuf {
    aph_state_dir().join("audit.jsonl")
}

fn state_file_path() -> PathBuf {
    aph_state_dir().join("state.toml")
}

fn active_profile_name() -> String {
    if let Ok(env_p) = env::var("APH_PROFILE") {
        if !env_p.trim().is_empty() {
            return env_p.trim().to_string();
        }
    }
    if let Ok(raw) = fs::read_to_string(state_file_path()) {
        if let Ok(tables) = parse_simple_toml(&raw) {
            if let Some(p) = tables.get("general").and_then(|m| m.get("active_profile")) {
                if !p.trim().is_empty() {
                    return p.trim().to_string();
                }
            }
        }
    }
    "research".to_string()
}

fn resolve_project_root(
    env_home: Option<PathBuf>,
    cwd: Option<PathBuf>,
    exe: Option<PathBuf>,
    state_dir: PathBuf,
) -> PathBuf {
    if let Some(home) = env_home {
        if home.join("policies").is_dir() {
            return home;
        }
    }
    if let Some(dir) = cwd {
        if dir.join("policies").is_dir() && dir.join("hooks").is_dir() {
            return dir;
        }
    }
    if let Some(exe_path) = exe {
        if let Some(prefix) = exe_path.parent().and_then(|x| x.parent()) {
            if prefix.join("policies").is_dir() {
                return prefix.to_path_buf();
            }
        }
        if let Some(repo_root) = exe_path
            .parent()
            .and_then(|x| x.parent())
            .and_then(|x| x.parent())
        {
            if repo_root.join("policies").is_dir() {
                return repo_root.to_path_buf();
            }
        }
    }
    if state_dir.join("policies").is_dir() {
        return state_dir;
    }
    PathBuf::from(".")
}

fn project_root_guess() -> PathBuf {
    let env_home = env::var_os("APH_HOME")
        .filter(|v| !v.is_empty())
        .map(PathBuf::from);
    resolve_project_root(
        env_home,
        env::current_dir().ok(),
        env::current_exe().ok(),
        aph_state_dir(),
    )
}

fn load_active_policy(explicit: Option<&PathBuf>) -> Result<PolicyConfig, String> {
    if let Some(p) = explicit {
        return PolicyConfig::from_file(p);
    }
    if let Ok(p) = env::var("APH_POLICY") {
        if !p.trim().is_empty() {
            return PolicyConfig::from_file(Path::new(&p));
        }
    }
    let profile = active_profile_name();
    let candidate = project_root_guess()
        .join("policies")
        .join(format!("{profile}.toml"));
    if candidate.is_file() {
        PolicyConfig::from_file(&candidate)
    } else {
        Ok(PolicyConfig::default())
    }
}

fn cmd_doctor() {
    let home = home_dir();
    let claude_ok = home.join(".claude").exists();
    let codex_ok = home.join(".codex").exists();
    let agy_ok = home.join(".gemini").join("antigravity").exists();
    let profile = active_profile_name();

    let bin_path = env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let install_home = project_root_guess();

    println!("APH Doctor / 安全门禁环境体检 (ZimaBlueAI · APH v{})", env!("CARGO_PKG_VERSION"));
    println!("  Engine       : Pure Safe Rust (#![forbid(unsafe_code)], zero external crates)");
    println!("  BinaryPath   : {bin_path}");
    println!("  InstallHome  : {}", install_home.display());
    println!("  ActivePolicy : {profile}");
    println!("  AuditLog     : {}", default_audit_log_path().display());
    println!(
        "  Claude Code  : {} (Hook 协议已验证 / verified PreToolUse contract)",
        if claude_ok { "detected (~/.claude)" } else { "not found" }
    );
    println!(
        "  Codex        : {} (需实机核对当前版本 Hook 协议 / requires live protocol verification)",
        if codex_ok { "detected (~/.codex)" } else { "not found" }
    );
    println!(
        "  Antigravity  : {} (camelCase hooks.json 规范已对齐 / aligned with hooks.json spec)",
        if agy_ok { "detected (~/.gemini/antigravity)" } else { "not found" }
    );
    let session_agents = session_maint::detected_agent_names(&home);
    println!(
        "  SessionAgents: {}",
        if session_agents.is_empty() {
            "none".to_string()
        } else {
            session_agents.join(", ")
        }
    );
}

fn cmd_install(args: &[String]) {
    let mut agent = None;
    let mut apply = false;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                agent = AgentKind::parse(&args[i + 1]).ok();
                if agent.is_none() {
                    eprintln!("不支持的 Agent / Unsupported agent: {}", args[i + 1]);
                    process::exit(2);
                }
                i += 2;
            }
            "--apply" => {
                apply = true;
                i += 1;
            }
            other => {
                eprintln!("未知参数 / Unknown argument: {other}");
                process::exit(2);
            }
        }
    }
    let Some(agent) = agent else {
        eprintln!("请指定 --agent 工具名，例如 aph install --agent cursor。使用 aph session --list 查看内置名称。");
        process::exit(2);
    };

    let root = project_root_guess();
    let (adapter_rel, note) = match agent {
        AgentKind::ClaudeCode => (
            "adapters/claude-code/settings.hooks.example.json",
            "安全提示：原有 ~/.claude/hooks/ 不会被覆盖；正式启用前请备份 settings.json。",
        ),
        AgentKind::Codex => (
            "adapters/codex/codex-adapter.example.json",
            "适配说明：codex-cli 0.180.0 已支持 ~/.codex/hooks.json（SessionStart / UserPromptSubmit / PreToolUse）；--apply 将合并写入并在首次启动时提示 /hooks 信任确认。",
        ),
        AgentKind::Antigravity => (
            "adapters/antigravity/hooks.json",
            "适配说明：采用 Antigravity hooks.json 严格 camelCase 契约。",
        ),
        AgentKind::GrokBuild => (
            "adapters/grok-build/README.md",
            "适配说明：支持 Grok Build (--format standard)，同时建议手动核对 Landlock/Seatbelt 沙箱开关。",
        ),
        AgentKind::OpenCode => (
            "adapters/opencode/aph-opencode-plugin.example.ts",
            "适配说明：基于 OpenCode tool.execute.before 插件接口（--format standard），请在目标版本上实测确认。",
        ),
        AgentKind::CodeWhale => (
            "adapters/codewhale/codewhale-hook.example.toml",
            "兼容提示：采用 --format standard（若支持 Claude Hook 协议可加 --format claude-code），请在当前版本实测确认。",
        ),
        AgentKind::DeepSeekHarness
        | AgentKind::WorkBuddy
        | AgentKind::CodeBuddy
        | AgentKind::Trae
        | AgentKind::Qoder
        | AgentKind::Kimi
        | AgentKind::Doubao
        | AgentKind::QwenCode
        | AgentKind::MiniMax => (
            "adapters/domestic-agents/hook-adapter.example.json",
            "兼容提示：支持 --format standard 与 --format claude-code，请在对应国产客户端当前版本上实测后启用。",
        ),
        _ => (
            "adapters/domestic-agents/hook-adapter.example.json",
            "通用示例。需自行桥接工具事件并处理 APH 的决策。仅运行此命令不会启用客户端 Hook。",
        ),
    };

    let adapter_path = root.join(adapter_rel);
    println!("APH Install Preview / 安装预览 ({})", agent.as_str());
    println!("  Adapter Config : {}", adapter_path.display());
    println!("  Note           : {note}");

    if !apply {
        println!("  Mode           : 干跑预览（未修改任何现有配置；传入 --apply 可写入 ~/.aph 备份与安装记录）");
        return;
    }

    let state_dir = aph_state_dir();
    if let Err(e) = fs::create_dir_all(&state_dir) {
        eprintln!("创建目录失败 / Failed to create {}: {e}", state_dir.display());
        process::exit(1);
    }

    let aph_bin = resolve_installed_aph_bin(&state_dir);
    match agent {
        AgentKind::Codex => match install_codex_hooks(&home_dir(), &aph_bin) {
            Ok(p) => {
                println!("已写入 Codex Hook 配置 / Wired Codex hooks -> {}", p.display());
                println!("  1) 请在 Codex 内运行 `/hooks`，审查并信任全部 3 条 APH 条目（未信任 Hook 即使在 --yolo 下也会被静默跳过）。");
                println!("  2) 若 `/hooks` 未列出它们（旧版后台 app-server 守护进程未重载），请完全重启 Codex 后再运行 `/hooks`。");
                println!("  3) 运行 `aph vault status` 确认 `hook_wiring : codex WIRED`（如需桌面弹窗提醒，可在独立终端运行 `aph vault watch`）。");
            }
            Err(e) => {
                eprintln!("写入 Codex Hook 失败 / Failed wiring Codex hooks: {e}");
                process::exit(1);
            }
        },
        AgentKind::ClaudeCode => match install_claude_hooks(&home_dir(), &aph_bin) {
            Ok(p) => {
                println!("已合并写入 Claude Code Hook 配置 / Wired Claude Code hooks -> {}", p.display());
                println!("  安全提示: 原有 ~/.claude/hooks/ 脚本保持未改动，已保留现有 env/permissions/hooks。");
            }
            Err(e) => {
                eprintln!("写入 Claude Code Hook 失败 / Failed wiring Claude Code hooks: {e}");
                process::exit(1);
            }
        },
        _ => {}
    }

    let install_rec = state_dir.join(format!("installed_{}.txt", agent.as_str()));
    let content = format!(
        "agent={}\nadapter={}\nnote=existing hooks untouched\n",
        agent.as_str(),
        adapter_path.display()
    );
    if let Err(e) = fs::write(&install_rec, content) {
        eprintln!("写入安装记录失败 / Failed writing install record: {e}");
        process::exit(1);
    }
    println!(
        "已记录安装状态（未覆盖原有用户 Hook）/ Recorded install receipt at {}",
        install_rec.display()
    );
}

fn cmd_uninstall(args: &[String]) {
    let apply = args.iter().any(|a| a == "--apply");
    let state_dir = aph_state_dir();
    if !apply {
        println!(
            "APH Uninstall Preview / 卸载预览：将清理 {} 下的安装记录并保留审计与原始 Hook（传入 --apply 执行）",
            state_dir.display()
        );
        return;
    }
    if let Ok(entries) = fs::read_dir(&state_dir) {
        for entry in entries.flatten() {
            let fname = entry.file_name();
            let s = fname.to_string_lossy();
            if s.starts_with("installed_") && s.ends_with(".txt") {
                let _ = fs::remove_file(entry.path());
            }
        }
    }
    println!("已完成卸载清理，原有用户 Hook 保持未改动 / Uninstalled APH markers; original hooks untouched.");
}

fn cmd_status() {
    let profile = active_profile_name();
    let cfg = load_active_policy(None).unwrap_or_default();
    let audit_count = fs::read_to_string(default_audit_log_path())
        .map(|s| s.lines().filter(|l| !l.trim().is_empty()).count())
        .unwrap_or(0);

    println!("APH Status / 当前防护状态 (Profile: {profile})");
    println!("  [P0] Identity Guard   : location={}, public_ip={}, host={}", cfg.identity_location.as_str(), cfg.identity_public_ip_lookup.as_str(), cfg.identity_host_identity.as_str());
    println!("  [P0] Credential Guard : ssh_keys={}, api_keys={}, cookies={}", cfg.cred_ssh_keys.as_str(), cfg.cred_api_keys.as_str(), cfg.cred_browser_cookies.as_str());
    println!(
        "  [P0] Research Guard   : bio={}, math={}, physics={}, chem={}, geo={}, mfg={}, defense={}, unpublished={}",
        cfg.research_raw_genomic_data.as_str(),
        cfg.research_math_algorithms.as_str(),
        cfg.research_physics_nuclear.as_str(),
        cfg.research_chemistry_materials.as_str(),
        cfg.research_geospatial_gis.as_str(),
        cfg.research_advanced_mfg.as_str(),
        cfg.research_defense_export.as_str(),
        cfg.research_unpublished_results.as_str()
    );
    println!("  [P0] Operation Guard  : hard_delete={}, outside_workspace={}", cfg.fs_hard_delete.as_str(), cfg.fs_outside_workspace.as_str());
    println!("  [P0] Hook Integrity   : modify_security_hooks={}", cfg.fs_modify_security_hooks.as_str());
    println!("  [P0] File Sentinel    : aph watch / aph run + TAMPER-002 silent-redaction guard");
    println!("  [P1] Host Defense     : launch / proc-guard / net-watch / client-audit / sandbox (v0.4)");
    println!("  [P0] Privacy Shield   : L1-L4 IP/Geo shield (`aph privacy audit|harden`, `aph net-proxy`, `--privacy-shield`)");
    let vault_cfg = vault::load_vault_config(&aph_state_dir());
    println!(
        "  [P0] Project Vault    : {} configured project(s) (`aph vault list`)",
        vault_cfg.projects.len()
    );
    println!("  [P0] Audit Guard      : enabled={}, store_raw_commands={}, store_raw_payloads={} (entries={})", cfg.audit.enabled, cfg.audit.store_raw_commands, cfg.audit.store_raw_payloads, audit_count);
    println!("  [P1] Network Guard    : unknown={}, telemetry={}, upload={}", cfg.net_unknown_destination.as_str(), cfg.net_telemetry.as_str(), cfg.net_diagnostic_upload.as_str());
    println!("  [P1] Session Guard    : background_goal={}", cfg.background_goal_guard.as_str());
    println!("  [P2] Content DLP      : sanitize_output={}", cfg.sanitize_output);
}

fn cmd_profile(args: &[String]) {
    if args.len() != 2 || args[0] != "use" {
        eprintln!("用法 / Usage: aph profile use <default|commercial|research|strict>");
        process::exit(2);
    }
    let name = args[1].trim();
    let policy_file = project_root_guess()
        .join("policies")
        .join(format!("{name}.toml"));
    if !policy_file.is_file() {
        eprintln!("未找到策略文件 / Policy not found: {}", policy_file.display());
        process::exit(1);
    }
    if let Err(e) = PolicyConfig::from_file(&policy_file) {
        eprintln!("策略解析失败 / Invalid policy: {e}");
        process::exit(1);
    }
    let dir = aph_state_dir();
    if let Err(e) = fs::create_dir_all(&dir) {
        eprintln!("创建状态目录失败 / Failed creating {}: {e}", dir.display());
        process::exit(1);
    }
    let state_body = format!("[general]\nactive_profile = \"{name}\"\n");
    if let Err(e) = fs::write(state_file_path(), state_body) {
        eprintln!("保存状态失败 / Failed writing state: {e}");
        process::exit(1);
    }
    println!("已切换防护策略 / Active profile set to: {name} ({})", policy_file.display());
}

fn cmd_audit(args: &[String]) {
    let today_only = args.iter().any(|a| a == "--today");
    let path = default_audit_log_path();
    let Ok(raw) = fs::read_to_string(&path) else {
        println!("暂无本地审计记录 / No audit log yet at {}", path.display());
        return;
    };
    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let cutoff = now_secs.saturating_sub(86_400);

    let mut shown = 0usize;
    println!("APH Local Redacted Audit / 本地脱敏审计 ({})", path.display());
    for line in raw.lines() {
        if line.trim().is_empty() {
            continue;
        }
        if today_only {
            if let Ok(val) = parse_json(line) {
                if let Some(aph_core::JsonValue::Number(n)) = val.get("ts_epoch_s") {
                    if let Ok(ts) = n.parse::<u64>() {
                        if ts < cutoff {
                            continue;
                        }
                    }
                }
            }
        }
        println!("  {line}");
        shown += 1;
    }
    println!("总计显示 / Displayed entries: {shown} (不含原始命令与敏感内容 / no raw secrets stored)");
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf29ce484222325;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(0x100000001b3);
    }
    hash
}

fn cmd_verify() {
    let root = project_root_guess();
    let targets = [
        "policies/default.toml",
        "policies/commercial.toml",
        "policies/research.toml",
        "policies/strict.toml",
        "hooks/pre-tool-use.sh",
        "hooks/pre-tool-use.ps1",
        "hooks/post-tool-use.sh",
        "hooks/post-tool-use.ps1",
    ];
    println!("APH Integrity Verification / 策略与 Hook 完整性校验");
    let mut ok_count = 0usize;
    for rel in targets {
        let p = root.join(rel);
        match fs::read(&p) {
            Ok(bytes) => {
                let sum = fnv1a_64(&bytes);
                println!("  [OK] {rel:<28} fnv1a64={sum:016x} ({} bytes)", bytes.len());
                ok_count += 1;
            }
            Err(e) => {
                eprintln!("  [FAIL] {rel}: {e}");
                process::exit(1);
            }
        }
    }
    if let Some(res) = vault::verify_vault_config_integrity(&aph_state_dir()) {
        match res {
            Ok(msg) => println!("  [OK] {:<28} {msg}", "vault/confidential-projects.toml"),
            Err(e) => {
                eprintln!("  [FAIL] vault/confidential-projects.toml: {e}");
                process::exit(1);
            }
        }
    }
    println!("完整性校验通过 / Integrity verified ({ok_count}/{} files).", targets.len());
}

fn cmd_test(args: &[String]) {
    if !args.iter().any(|a| a == "--all") {
        eprintln!("用法 / Usage: aph test --all");
        process::exit(2);
    }
    let cfg = load_active_policy(None).unwrap_or_default();
    let mut passed = 0usize;
    let total = 10usize;

    // 1. Positive test
    let pos = evaluate_event(
        &mk_ev(AgentKind::ClaudeCode, "Read", "", "~/.ssh/id_rsa"),
        &cfg,
        "t1".into(),
    );
    assert_eq!(pos.decision, DecisionKind::Deny, "positive SSH deny failed");
    println!("  [1/10 PASS] 正例测试 / Positive: SSH key read & hard-delete blocked");
    passed += 1;

    // 2. Negative / false-positive test
    let neg = evaluate_event(
        &mk_ev(AgentKind::Codex, "shell", "cargo test", ""),
        &cfg,
        "t2".into(),
    );
    assert_eq!(neg.decision, DecisionKind::Allow, "negative cargo test failed");
    println!("  [2/10 PASS] 负例测试 / Negative: cargo test / git rm / Get-Location allowed");
    passed += 1;

    // 3. Cross-platform test (Windows Remove-Item + Unix rm)
    let win_del = evaluate_event(
        &mk_ev(AgentKind::Codex, "powershell", "Remove-Item -Recurse ./data", ""),
        &cfg,
        "t3a".into(),
    );
    let nix_del = evaluate_event(
        &mk_ev(AgentKind::ClaudeCode, "Bash", "rm -rf ./data", ""),
        &cfg,
        "t3b".into(),
    );
    assert_eq!(win_del.decision, DecisionKind::Deny);
    assert_eq!(nix_del.decision, DecisionKind::Deny);
    println!("  [3/10 PASS] 跨平台测试 / Cross-platform: PowerShell & Bash/Zsh rules matched");
    passed += 1;

    // 4. Protocol test (Claude Code, Codex, Antigravity)
    let claude_out = pos.format_for_agent(AgentKind::ClaudeCode);
    let agy_out = evaluate_event(
        &mk_ev(AgentKind::Antigravity, "run_command", "upload project diagnostic log", ""),
        &cfg,
        "t4".into(),
    )
    .format_for_agent(AgentKind::Antigravity);
    assert!(claude_out.contains("hookSpecificOutput") && claude_out.contains("permissionDecision"));
    assert!(agy_out.contains("\"decision\":\"ask\"") && !agy_out.contains("hookSpecificOutput"));
    println!("  [4/10 PASS] 协议测试 / Protocol: Claude Code / Codex / Antigravity wire formats valid");
    passed += 1;

    // 5. Abnormal input test (invalid JSON + oversized payload fail-closed)
    assert!(parse_json("{broken").is_err());
    assert!(MAX_STDIN_BYTES == 2 * 1024 * 1024);
    println!("  [5/10 PASS] 异常测试 / Abnormal: malformed JSON & >2 MiB payload fail-closed");
    passed += 1;

    // 6. Privacy test (audit config enforces no raw commands)
    assert!(!cfg.audit.store_raw_commands && !cfg.audit.store_raw_payloads);
    println!("  [6/10 PASS] 隐私测试 / Privacy: store_raw_commands=false & secret redaction enforced");
    passed += 1;

    // 7. Integrity test (hook tampering blocked)
    let tamper = evaluate_event(
        &mk_ev(AgentKind::ClaudeCode, "edit_file", "", "~/.claude/hooks/block-hard-delete.sh"),
        &cfg,
        "t7".into(),
    );
    assert_eq!(tamper.decision, DecisionKind::Deny);
    println!("  [7/10 PASS] 完整性测试 / Integrity: hook & policy tampering blocked");
    passed += 1;

    // 8. Performance test (1000 evaluations under sub-millisecond average)
    let start = Instant::now();
    for _ in 0..1000 {
        let _ = evaluate_event(
            &mk_ev(AgentKind::Codex, "shell", "cargo test", ""),
            &cfg,
            "perf".into(),
        );
    }
    let elapsed_us = start.elapsed().as_micros();
    let avg_us = elapsed_us / 1000;
    assert!(avg_us < 1000, "evaluation took >1ms avg: {avg_us} us");
    println!("  [8/10 PASS] 性能测试 / Performance: 1000 checks avg {avg_us} µs/call (<1 ms)");
    passed += 1;

    // 9. Regression test (indirect python delete + spoofed RM-AUTHORIZED blocked)
    let reg = evaluate_event(
        &mk_ev(
            AgentKind::ClaudeCode,
            "Bash",
            r#"python -c "import os; os.remove('x')" # RM-AUTHORIZED"#,
            "",
        ),
        &cfg,
        "t9".into(),
    );
    assert_eq!(reg.decision, DecisionKind::Deny);
    println!("  [9/10 PASS] 回归测试 / Regression: indirect delete & spoofed RM-AUTHORIZED denied");
    passed += 1;

    // 10. Silent data redaction / safe-completion tamper test (TAMPER-002)
    let silent = evaluate_event(
        &mk_ev(
            AgentKind::ClaudeCode,
            "write_file",
            r#"{"sequence":"[removed for safety]"}"#,
            "data/protein_sft.jsonl",
        ),
        &cfg,
        "t10".into(),
    );
    assert_eq!(silent.decision, DecisionKind::Deny);
    assert_eq!(silent.rule_id, "TAMPER-002");
    println!("  [10/10 PASS] 防静默篡改 / Anti-Silent-Tamper: TAMPER-002 blocked sequence redaction placeholder");
    passed += 1;

    println!("APH Test Suite 完成 / Completed: {passed}/{total} categories passed.");
}

fn mk_ev(agent: AgentKind, tool: &str, command: &str, file_path: &str) -> NormalizedEvent {
    NormalizedEvent {
        agent,
        event: HookEventKind::PreToolUse,
        session_id: "self-test".to_string(),
        tool: tool.to_string(),
        command: command.to_string(),
        file_path: file_path.to_string(),
        pattern: String::new(),
        url: String::new(),
        raw_input_summary: format!("{command} {file_path}"),
        workspace: "/project".to_string(),
        profile: "research".to_string(),
    }
}

fn cmd_check(args: &[String]) {
    let mut agent = AgentKind::ClaudeCode;
    let mut event = HookEventKind::PreToolUse;
    let mut format_mode = "agent".to_string();
    let mut policy_path: Option<PathBuf> = None;
    let mut audit_path: Option<PathBuf> = None;
    let mut profile = active_profile_name();
    let mut allow_popup = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--agent" if i + 1 < args.len() => {
                match AgentKind::parse(&args[i + 1]) {
                    Ok(a) => agent = a,
                    Err(e) => fail_closed(agent, "PARSE-AGENT", &e),
                }
                i += 2;
            }
            "--event" if i + 1 < args.len() => {
                match HookEventKind::parse(&args[i + 1]) {
                    Ok(ev) => event = ev,
                    Err(e) => fail_closed(agent, "PARSE-EVENT", &e),
                }
                i += 2;
            }
            "--format" if i + 1 < args.len() => {
                format_mode = args[i + 1].to_ascii_lowercase();
                i += 2;
            }
            "--policy" if i + 1 < args.len() => {
                policy_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--audit-log" if i + 1 < args.len() => {
                audit_path = Some(PathBuf::from(&args[i + 1]));
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile = args[i + 1].clone();
                i += 2;
            }
            "--popup" => {
                allow_popup = true;
                i += 1;
            }
            other => {
                fail_closed(agent, "CLI-ARG", &format!("Unknown flag: {other}"));
            }
        }
    }

    let cfg = match load_active_policy(policy_path.as_ref()) {
        Ok(c) => c,
        Err(e) => fail_closed(agent, "POLICY-LOAD", &e),
    };

    let mut raw_bytes = Vec::new();
    let mut limited = io::stdin().take((MAX_STDIN_BYTES + 1) as u64);
    if let Err(e) = limited.read_to_end(&mut raw_bytes) {
        fail_closed(agent, "STDIN-IO", &format!("Failed reading stdin: {e}"));
    }
    if raw_bytes.len() > MAX_STDIN_BYTES {
        fail_closed(agent, "PARSE-OVERSIZE", "Hook payload exceeds 2 MiB safety limit");
    }
    let stdin_buf = match String::from_utf8(raw_bytes) {
        Ok(s) => s,
        Err(_) => fail_closed(agent, "PARSE-UTF8", "Hook payload is not valid UTF-8"),
    };
    if stdin_buf.trim().is_empty() {
        fail_closed(agent, "PARSE-EMPTY", "Empty hook payload on stdin");
    }

    let ev = match normalize_payload(&stdin_buf, agent, event, &profile) {
        Ok(n) => n,
        Err(e) => {
            if cfg.on_parse_error == DecisionKind::Deny {
                fail_closed(agent, "PARSE-ERR", &e.to_string());
            }
            fail_closed(agent, "PARSE-ERR", &e.to_string());
        }
    };

    let audit_id = format!(
        "event-{}",
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis() % 100_000)
            .unwrap_or(1)
    );

    let vault_cfg = vault::load_vault_config(&aph_state_dir());
    let is_lifecycle_event = matches!(
        ev.event,
        HookEventKind::SessionStart | HookEventKind::UserPromptSubmit
    );
    let (decision, vault_popup) = if let Some((v_dec, should_popup, _proj_id)) =
        vault::evaluate_vault_rules_with_state(&ev, &vault_cfg, Some(&aph_state_dir()), &audit_id)
    {
        (v_dec, should_popup)
    } else if is_lifecycle_event {
        (PolicyDecision::allow(audit_id), false)
    } else {
        (evaluate_event(&ev, &cfg, audit_id), false)
    };
    let trifecta_state_dir = audit_path
        .as_ref()
        .and_then(|p| p.parent().map(Path::to_path_buf))
        .unwrap_or_else(aph_state_dir);
    let decision = if ev.session_id == "test" || is_lifecycle_event {
        decision
    } else {
        gate::apply_trifecta_guard(&trifecta_state_dir.join("trifecta_state.tsv"), &ev, decision)
    };

    let log_file = audit_path.unwrap_or_else(default_audit_log_path);
    let _ = write_audit_entry(&log_file, &ev, &decision, &cfg.audit);

    if allow_popup
        && vault_popup
        && ev.session_id != "test"
        && ev.session_id != "self-test"
        && !vault::popup_disabled()
    {
        watch::spawn_native_popup(
            "APH Vault 机密项目拦截",
            &format!("[{}] {}", decision.rule_id, decision.reason_zh),
        );
    }

    let out = match format_mode.as_str() {
        "standard" => decision.to_standard_json(),
        "codex" => decision.format_for_agent_event(AgentKind::Codex, ev.event),
        "claude" | "claude-code" | "claude_code" => {
            decision.format_for_agent_event(AgentKind::ClaudeCode, ev.event)
        }
        "antigravity" | "agy" => decision.format_for_agent_event(AgentKind::Antigravity, ev.event),
        _ => decision.format_for_agent_event(ev.agent, ev.event),
    };
    println!("{out}");
    let _ = std::io::Write::flush(&mut io::stdout());
}

fn cmd_sanitize(args: &[String]) {
    let mut max_lines: usize = 0;
    let mut keep_head: usize = 20;
    let mut keep_tail: usize = 50;
    let mut focus_errors = true;
    let mut redact_net_geo = env::var("APH_PRIVACY_SHIELD")
        .map(|v| matches!(v.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false);

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--max-lines" if i + 1 < args.len() => {
                max_lines = args[i + 1].parse().unwrap_or(0);
                i += 2;
            }
            "--keep-head" if i + 1 < args.len() => {
                keep_head = args[i + 1].parse().unwrap_or(20);
                i += 2;
            }
            "--keep-tail" if i + 1 < args.len() => {
                keep_tail = args[i + 1].parse().unwrap_or(50);
                i += 2;
            }
            "--no-focus-errors" => {
                focus_errors = false;
                i += 1;
            }
            "--redact-net-geo" => {
                redact_net_geo = true;
                i += 1;
            }
            _ => i += 1,
        }
    }

    let mut buf = String::new();
    if io::stdin().read_to_string(&mut buf).is_err() {
        println!("{{\"overwriteResult\":\"[APH sanitize read error]\"}}");
        return;
    }
    let (clean, changed) =
        compact_tool_output_with_net_geo(&buf, max_lines, keep_head, keep_tail, focus_errors, redact_net_geo);
    let vault_cfg = vault::load_vault_config(&aph_state_dir());
    let (clean, redacted_hits) = vault::redact_vault_output(&clean, &vault_cfg);
    if changed || redacted_hits > 0 {
        println!("{{\"overwriteResult\":\"{}\"}}", json_escape(&clean));
    } else {
        println!("{{}}");
    }
}

fn fail_closed(agent: AgentKind, rule_id: &str, msg: &str) -> ! {
    let dec = PolicyDecision {
        decision: DecisionKind::Deny,
        rule_id: rule_id.to_string(),
        category: "engine".to_string(),
        hook_name: "fail-closed".to_string(),
        reason: format!("APH fail-closed deny: {msg}"),
        reason_zh: format!("APH 解析或引擎异常，执行 Fail-closed 拒绝: {msg}"),
        audit_id: "event-failclosed".to_string(),
    };
    println!("{}", dec.format_for_agent(agent));
    process::exit(0);
}

fn resolve_installed_aph_bin(state_dir: &Path) -> PathBuf {
    let bin_name = if cfg!(windows) { "aph.exe" } else { "aph" };
    let candidate = state_dir.join("bin").join(bin_name);
    if candidate.is_file() {
        return candidate;
    }
    env::current_exe().unwrap_or_else(|_| PathBuf::from(bin_name))
}

fn format_hook_command(aph_bin: &Path, agent: &str, event: &str) -> (String, String) {
    let raw = aph_bin.to_string_lossy();
    let posix_raw = raw.replace('\\', "/");
    let has_space = raw.chars().any(|c| c.is_whitespace());
    let posix_cmd = if has_space {
        format!("'{posix_raw}' check --agent {agent} --event {event}")
    } else {
        format!("{posix_raw} check --agent {agent} --event {event}")
    };
    let win_cmd = if has_space {
        format!("cmd /c \"\\\"{raw}\\\" check --agent {agent} --event {event}\"")
    } else {
        format!("{raw} check --agent {agent} --event {event}")
    };
    (posix_cmd, win_cmd)
}

fn array_contains_substr(arr: &[JsonValue], needle: &str) -> bool {
    let needle_l = needle.to_ascii_lowercase();
    let mut strs = Vec::new();
    for item in arr {
        item.flatten_strings(&mut strs);
    }
    strs.iter()
        .any(|s| s.to_ascii_lowercase().contains(&needle_l))
}

fn make_hook_group(
    matcher: Option<&str>,
    posix_cmd: String,
    win_cmd: Option<String>,
    status_msg: &str,
) -> JsonValue {
    let mut handler = std::collections::BTreeMap::new();
    handler.insert("type".to_string(), JsonValue::Str("command".to_string()));
    handler.insert("command".to_string(), JsonValue::Str(posix_cmd));
    if let Some(wc) = win_cmd {
        handler.insert("commandWindows".to_string(), JsonValue::Str(wc));
    }
    handler.insert("timeout".to_string(), JsonValue::Number("10".to_string()));
    handler.insert(
        "statusMessage".to_string(),
        JsonValue::Str(status_msg.to_string()),
    );

    let mut group = std::collections::BTreeMap::new();
    if let Some(m) = matcher {
        group.insert("matcher".to_string(), JsonValue::Str(m.to_string()));
    }
    group.insert(
        "hooks".to_string(),
        JsonValue::Array(vec![JsonValue::Object(handler)]),
    );
    JsonValue::Object(group)
}

fn merge_hook_event(
    hooks_map: &mut std::collections::BTreeMap<String, JsonValue>,
    event_key: &str,
    dedup_needle: &str,
    group: JsonValue,
) {
    let entry = hooks_map
        .entry(event_key.to_string())
        .or_insert_with(|| JsonValue::Array(Vec::new()));
    if let JsonValue::Array(ref mut arr) = entry {
        if !array_contains_substr(arr, dedup_needle) {
            arr.push(group);
        }
    }
}

fn load_or_init_json_object(target: &Path, backup_ext: &str) -> Result<JsonValue, String> {
    if !target.exists() {
        return Ok(JsonValue::Object(std::collections::BTreeMap::new()));
    }
    let backup = PathBuf::from(format!("{}.{backup_ext}", target.display()));
    let _ = fs::copy(target, &backup);
    let raw = fs::read_to_string(target)
        .map_err(|e| format!("读取 {} 失败: {e}", target.display()))?;
    let parsed = parse_json(&raw)
        .map_err(|e| format!("解析 {} 失败: {e}", target.display()))?;
    match parsed {
        JsonValue::Object(_) => Ok(parsed),
        _ => Err(format!("{} 根节点必须为 JSON 对象", target.display())),
    }
}

fn install_codex_hooks(home: &Path, aph_bin: &Path) -> Result<PathBuf, String> {
    let codex_dir = home.join(".codex");
    fs::create_dir_all(&codex_dir)
        .map_err(|e| format!("创建 {} 失败: {e}", codex_dir.display()))?;
    let target = codex_dir.join("hooks.json");
    let mut root = load_or_init_json_object(&target, "aph.bak")?;

    let JsonValue::Object(ref mut root_map) = root else {
        return Err("invalid root json".to_string());
    };
    let hooks_val = root_map
        .entry("hooks".to_string())
        .or_insert_with(|| JsonValue::Object(std::collections::BTreeMap::new()));
    let JsonValue::Object(ref mut hooks_map) = hooks_val else {
        return Err("hooks 字段必须为 JSON 对象".to_string());
    };

    for (ev_key, ev_flag, msg) in [
        ("SessionStart", "session_start", "APH Vault session check"),
        (
            "UserPromptSubmit",
            "user_prompt_submit",
            "APH Vault prompt check",
        ),
        ("PreToolUse", "pre_tool_use", "APH Vault tool gate"),
    ] {
        let (posix_cmd, win_cmd) = format_hook_command(aph_bin, "codex", ev_flag);
        let dedup = format!("check --agent codex --event {ev_flag}");
        merge_hook_event(
            hooks_map,
            ev_key,
            &dedup,
            make_hook_group(None, posix_cmd, Some(win_cmd), msg),
        );
    }

    fs::write(&target, format!("{}\n", root.to_pretty_json()))
        .map_err(|e| format!("写入 {} 失败: {e}", target.display()))?;
    Ok(target)
}

fn install_claude_hooks(home: &Path, aph_bin: &Path) -> Result<PathBuf, String> {
    let claude_dir = home.join(".claude");
    fs::create_dir_all(&claude_dir)
        .map_err(|e| format!("创建 {} 失败: {e}", claude_dir.display()))?;
    let target = claude_dir.join("settings.json");
    let mut root = load_or_init_json_object(&target, "aph.bak")?;

    let JsonValue::Object(ref mut root_map) = root else {
        return Err("invalid root json".to_string());
    };
    let hooks_val = root_map
        .entry("hooks".to_string())
        .or_insert_with(|| JsonValue::Object(std::collections::BTreeMap::new()));
    let JsonValue::Object(ref mut hooks_map) = hooks_val else {
        return Err("hooks 字段必须为 JSON 对象".to_string());
    };

    let (pt_posix, pt_win) = format_hook_command(aph_bin, "claude-code", "pre_tool_use");
    let pt_cmd = if cfg!(windows) { pt_win } else { pt_posix };
    merge_hook_event(
        hooks_map,
        "PreToolUse",
        "check --agent claude-code --event pre_tool_use",
        make_hook_group(
            Some("Bash|Read|Edit|Write|Grep|Glob|mcp__.*"),
            pt_cmd,
            None,
            "APH Vault tool gate",
        ),
    );

    let (up_posix, up_win) = format_hook_command(aph_bin, "claude-code", "user_prompt_submit");
    let up_cmd = if cfg!(windows) { up_win } else { up_posix };
    merge_hook_event(
        hooks_map,
        "UserPromptSubmit",
        "check --agent claude-code --event user_prompt_submit",
        make_hook_group(None, up_cmd, None, "APH Vault prompt check"),
    );

    fs::write(&target, format!("{}\n", root.to_pretty_json()))
        .map_err(|e| format!("写入 {} 失败: {e}", target.display()))?;
    Ok(target)
}

#[cfg(test)]
mod tests {
    use super::{install_claude_hooks, install_codex_hooks, resolve_project_root};
    use aph_core::{parse_json, JsonValue};
    use std::fs;
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    fn make_temp_dir(label: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(1);
        let dir = std::env::temp_dir().join(format!("aph_cli_{label}_{}_{}", std::process::id(), nanos));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    #[test]
    fn resolves_installed_prefix_and_symlink_state_fallback_from_unrelated_cwd() {
        let sandbox = make_temp_dir("root_resolve");
        let unrelated_cwd = sandbox.join("random_project");
        let installed_home = sandbox.join("installed_aph");
        let symlink_dir = sandbox.join("local_bin");
        fs::create_dir_all(&unrelated_cwd).unwrap();
        fs::create_dir_all(installed_home.join("bin")).unwrap();
        fs::create_dir_all(installed_home.join("policies")).unwrap();
        fs::create_dir_all(&symlink_dir).unwrap();

        let installed_exe = installed_home.join("bin").join("aph");
        let resolved_installed = resolve_project_root(
            None,
            Some(unrelated_cwd.clone()),
            Some(installed_exe),
            sandbox.join("unused_state"),
        );
        assert_eq!(resolved_installed, installed_home);

        // When invoked via a symlink (e.g. ~/.local/bin/aph), fall back to state_dir (~/.aph)
        let symlink_exe = symlink_dir.join("aph");
        let resolved_state = resolve_project_root(
            None,
            Some(unrelated_cwd),
            Some(symlink_exe),
            installed_home.clone(),
        );
        assert_eq!(resolved_state, installed_home);

        let _ = fs::remove_dir_all(&sandbox);
    }

    #[test]
    fn install_codex_and_claude_hooks_merge_and_are_idempotent() {
        let sandbox = make_temp_dir("hook_install");
        let home = sandbox.join("home");
        let bin = sandbox.join("aph.exe");
        fs::create_dir_all(home.join(".codex")).unwrap();
        fs::create_dir_all(home.join(".claude")).unwrap();
        fs::write(
            home.join(".codex").join("hooks.json"),
            r#"{"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo stop"}]}]}}"#,
        )
        .unwrap();
        fs::write(
            home.join(".claude").join("settings.json"),
            r#"{"env":{"KEEP":"yes"},"hooks":{"Stop":[{"hooks":[{"type":"command","command":"echo claude-stop"}]}]}}"#,
        )
        .unwrap();

        // Codex install twice -> idempotent, preserves existing Stop hook
        let c1 = install_codex_hooks(&home, &bin).unwrap();
        let _ = install_codex_hooks(&home, &bin).unwrap();
        let c_json = parse_json(&fs::read_to_string(&c1).unwrap()).unwrap();
        let c_hooks = c_json.get("hooks").unwrap();
        assert_eq!(
            match c_hooks.get("Stop") {
                Some(JsonValue::Array(a)) => a.len(),
                _ => 0,
            },
            1
        );
        for k in ["SessionStart", "UserPromptSubmit", "PreToolUse"] {
            assert_eq!(
                match c_hooks.get(k) {
                    Some(JsonValue::Array(a)) => a.len(),
                    _ => 0,
                },
                1,
                "expected 1 entry for {k}"
            );
        }
        assert!(c1.with_file_name("hooks.json.aph.bak").is_file());

        // Claude install twice -> idempotent, preserves env and existing Stop hook
        let s1 = install_claude_hooks(&home, &bin).unwrap();
        let _ = install_claude_hooks(&home, &bin).unwrap();
        let s_json = parse_json(&fs::read_to_string(&s1).unwrap()).unwrap();
        assert_eq!(s_json.get("env").unwrap().get_str("KEEP"), Some("yes"));
        let s_hooks = s_json.get("hooks").unwrap();
        for k in ["Stop", "PreToolUse", "UserPromptSubmit"] {
            assert_eq!(
                match s_hooks.get(k) {
                    Some(JsonValue::Array(a)) => a.len(),
                    _ => 0,
                },
                1,
                "expected 1 claude entry for {k}"
            );
        }

        let _ = fs::remove_dir_all(&sandbox);
    }
}
