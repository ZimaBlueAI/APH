<p align="center">
  <a href="assets/aph-logo.svg"><img src="https://cdn.jsdelivr.net/gh/ZimaBlueAI/APH@f62c6a0cb8313bce49580c9d03a1ccca9ad3ad7d/assets/aph-banner.svg" width="100%" alt="APH · Agent Privacy Hooks"></a>
</p>

<p align="center">
  <a href="README.md" lang="zh-CN">中文</a> &nbsp;·&nbsp; <strong>English</strong> &nbsp;·&nbsp; <a href="README.fr.md" lang="fr">Français</a>
</p>

# APH · Privacy for coding agents

**Which coding assistants are running? What happens if one tries to read an SSH private key?** APH shows local activity, checks tool calls against your policy and alerts you when files change. A single Rust binary runs on Windows, macOS and Linux without calling a language model.

<p align="center">
  <a href="#quick-start">Start</a> &nbsp;·&nbsp; <a href="#inspect-activity">Activity</a> &nbsp;·&nbsp; <a href="#connect-a-client">Hooks</a> &nbsp;·&nbsp; <a href="#watch-files">Files</a> &nbsp;·&nbsp; <a href="#offline-docs">Docs</a>
</p>

<p align="center">
  <a href="assets/aph-architecture.en.svg"><img src="https://cdn.jsdelivr.net/gh/ZimaBlueAI/APH@f62c6a0cb8313bce49580c9d03a1ccca9ad3ad7d/assets/aph-architecture.en.svg" width="840" alt="Process and log activity produces snapshots. Tool calls receive a policy decision. File changes can trigger alerts."></a>
</p>

**To inspect activity, run `aph session` after installation.** To block a tool call, the client must invoke `aph check` before execution and enforce the returned decision.

## Quick start

With Rust and Cargo installed, run the command for your platform from the repository root. The installer copies the binary, settings and offline guides to `~/.aph/` and adds `~/.aph/bin` to your user `PATH`.

**Windows · PowerShell**

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

**macOS / Linux**

```sh
bash ./scripts/install.sh
```

If you already have a binary package, extract it and run `.\deploy.ps1` or `bash ./deploy.sh`. Open a new terminal to check your setup, see the active policy and inspect seven assistants.

```sh
aph doctor
aph status
aph session --agent cursor,trae,qodor,orca,codewhale,deepseek-harness,opencode
```

The last command shows matching processes and recent log files. If nothing shows up, check tool names and available sources with `aph session --list`.

## Inspect activity

The v0.3.0 catalog covers **79 coding assistants and CLI tools**. APH checks process names and candidate log directories for 49 tools. For the other 30, it checks process names only. The catalog lists supported tools regardless of what you have installed.

```sh
aph session --list
aph session --watch 5
```

By default, APH looks for files updated in the last 48 hours. With `--watch 5`, it waits five seconds after each check. Interactive terminals show progress and a countdown. Press **Ctrl+C** to stop monitoring and leave the assistants running. Use `--no-color` or set `NO_COLOR` for plain output.

| Task | Command |
| --- | --- |
| Follow Cursor, TRAE and Qoder | `aph session --agent cursor,trae,qoder --watch 5` |
| Check the last two hours of Orca and OpenCode logs | `aph session --agent orca,opencode --hours 2` |
| Inspect Codex Goal and quota events | `aph session --agent codex` |

APH groups aliases by tool. Use `qodor` for Qoder, `codew` or `deepseek-tui` for CodeWhale, and `dsh` for DeepSeek Harness.

### Filter by submodule

Replace `./submodules` with the parent directory of your local submodules. List the matches, then collect three snapshots.

```sh
aph session --list --submodules "./submodules"
aph session --submodules "./submodules" --watch 5 --count 3 --format json
```

APH matches immediate subdirectory names against the catalog, including Gemini CLI, Pi, ForgeCode, OpenHands and Hermes Agent. It never reads submodule source code or registers hooks during this check. Each JSON line contains one snapshot. If `partial: true`, the data is incomplete and an empty result cannot rule out activity.

Process names and log changes are clues. APH may miss short commands, interpreter processes and remote jobs. Only the Codex monitor also reads the ends of recent logs for Goal and quota events.

## Connect a client

Try a simulated request in PowerShell or Bash. Only the path string goes to the policy engine. APH never opens the private key in this example.

```sh
echo '{"tool_name":"Read","tool_input":{"file_path":"~/.ssh/id_rsa"}}' | aph check --agent cursor --format standard
```

With the bundled policies, expect `deny` in `decision` and `CRED-001` in `rule_id`. Try `./README.md` to see an allowed read. Run `aph audit --today` to review local decisions.

1. Run `aph install --agent cursor` to preview the integration. Adding `--apply` writes an installation record. You still need to configure the hook in the client.
2. Have the client send event JSON to APH on standard input before each call. Run the tool on `allow`, wait for user confirmation on `ask` and cancel the call on `deny`.
3. Test all three outcomes with synthetic data in your client version. Check that a denied operation never runs. Hook protocols can vary between versions.

### Adapter examples

[Claude Code](adapters/claude-code/README.md) · [Antigravity](adapters/antigravity/README.md) · [Codex](adapters/codex/README.md) · [Grok Build](adapters/grok-build/README.md) · [OpenCode](adapters/opencode/README.md) · [CodeWhale](adapters/codewhale/README.md) · [TRAE, Qoder, DeepSeek Harness](adapters/domestic-agents/README.md)

<details>
<summary>Profiles, redaction and additional checks</summary>

Use `aph status` to see the active policy and `aph profile use research` to select the research profile. Available profiles are `default`, `commercial`, `research` and `strict`. By default the audit log omits raw commands and payloads.

| When | What to use |
| --- | --- |
| Before a tool runs | `aph check` evaluates identity probes, credentials, sensitive files, irreversible operations, policy changes and network requests. |
| When a tool returns output | `aph sanitize --max-lines 80` reads standard input, redacts secrets and limits line count. |
| Before a task ends | `aph gate-stop --verify-cmd "cargo test"` executes the supplied check. Use only trusted commands. |
| Inspecting the setup | `aph verify` lists file fingerprints. `aph test --all` runs ten categories of self-checks. |
| Reviewing rules and extensions | `aph rules-audit` reviews project instructions. `aph skill-scan` flags suspicious content in extensions. |

Research rules cover biological and clinical data, geospatial data, manufacturing, physics simulations, chemistry and materials, mathematics and algorithms, and defense and export controls. Compare the [research](policies/research.toml) and [default](policies/default.toml) policies.

</details>

## Watch files

Replace `./data` with a test directory. Choose the first command to watch it independently or the second to start Codex with monitoring enabled.

```sh
aph watch --guard ./data --mode alert
aph run --guard ./data --mode alert -- codex
```

In `alert` mode APH only reports detected changes. Before trying `rollback`, verify that a baseline and snapshots are available on a test copy. For data that must remain local, use OS isolation and local inference.

## IP & geolocation privacy shield (L1–L4)

Pure Safe Rust protection (zero third-party crates, no client binary patching, no TLS interception) against local IP probing, LAN scans, OS geolocation, WebRTC/DNS leaks, and GeoIP/telemetry calls:

```sh
# L1: redact local/public IPv4, MAC/BSSID, and GPS (auto-enabled when APH_PRIVACY_SHIELD=1)
echo 'ip=192.168.1.42 mac=aa:bb:cc:dd:ee:ff' | aph sanitize --redact-net-geo

# L2 + L4: cloud API mode (keeps ChatGPT/Codex/Claude working; blocks GeoIP/telemetry/LAN)
aph launch cursor --privacy-shield --with-net-proxy --upstream socks5h://127.0.0.1:1080
aph launch codex --privacy-shield --with-net-proxy --upstream socks5h://127.0.0.1:1080

# Local-model-only offline mode (blocks ALL external hosts, including chatgpt.com)
aph launch codex --privacy-shield --with-net-proxy --offline-local-only

# L3: read-only audit & reversible OS location/kill-switch hardening scripts
aph privacy audit
aph privacy harden --agent cursor --proxy-port 18080 --out aph-harden.ps1
aph privacy harden --revert --out aph-revert.ps1

# L4: standalone loopback allowlist proxy & hardened OS sandbox configs
aph net-proxy --bind 127.0.0.1:18080 --upstream socks5h://127.0.0.1:1080 --require-upstream
aph sandbox plan --workspace . --privacy-shield --proxy-port 18080
```

> **TCP/IP boundary:** Cloud APIs always see the source IP at the transport layer. To hide your real egress IP, route via `--upstream socks5h://...` with `--require-upstream` and the L3 kill-switch, or use local models with `--offline-local-only`.

## Review and maintain session logs

The first command lists the five largest files and skips secret detection. The second reports potential leaks rated high or above.

```sh
aph session scan --no-secrets --top 5
aph session leaks --min-severity high
```

<details>
<summary>Preview a backup, cleanup or restore</summary>

These are separate previews. For a restore, point to an existing backup. Check the paths and file list before adding `--apply` to the chosen command.

```sh
aph session backup --to ./aph-backup --redact-backup
aph session clean --mode slim --min-size-mb 100 --keep-tail-mb 4
aph session restore --from ./aph-backup
```

A redacted backup cannot recover the original secrets. Newly added read-only sources stay outside backup and cleanup by default. Custom sources in `~/.aph/session-sources.toml` can participate in maintenance, so use dedicated log directories only. See [session-sources.example.toml](policies/session-sources.example.toml).

</details>

## Offline docs

```sh
aph docs --lang en --open
```

This opens the local guides in your browser. Build a command on the home page or switch between English, Chinese and French at the top of any page. You can also open `docs/en/index.html` from a local copy of the repository.

[Command builder](docs/en/index.html) · [User guide](docs/en/user-guide.html) · [Best practices](docs/en/best-practices.html) · [Developer guide](docs/en/developer-guide.html) · [Build matrix](docs/en/BUILD-MATRIX.md)

## Build and contribute

The Rust workspace forbids `unsafe` code and uses no third-party crates. For each new rule, test both a match and an allowed case. Use synthetic data when reporting false positives or missed detections. See [CONTRIBUTING.md](CONTRIBUTING.md).

```sh
cargo test --workspace
cargo build --release --workspace
```

## License and citation

APH is source-available under `LicenseRef-APH-NC-NoClaude-1.0`. Eligible noncommercial use is free. Section 2B of the [license](LICENSE) sets out the Anthropic / Claude exclusions. Section 2B(d) lets independent users protect their own Claude Code sessions locally. Commercial use requires [prior written authorization](COMMERCIAL-LICENSE.md). Contact [business@zimablueai.com](mailto:business@zimablueai.com).

[v0.3.0](https://github.com/ZimaBlueAI/APH/tree/v0.3.0) · [CI](https://github.com/ZimaBlueAI/APH/actions/workflows/ci.yml) · [CITATION.cff](CITATION.cff) · [robots.txt](robots.txt) · [TDM-RESERVATION.json](TDM-RESERVATION.json)
