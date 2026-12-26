<p align="center"><img src="assets/aph-logo.svg" width="108" alt="APH"></p>

# APH · Agent Privacy Hooks

[中文](README.md) · [English](README.en.md) · [Français](README.fr.md)

APH lets you inspect local coding assistants, check tool calls against a policy and watch selected files for changes. It runs locally, without calling a language model. The Rust workspace uses no third-party crates.

[Command builder](docs/en/index.html) · [User guide](docs/en/user-guide.html) · [Best practices](docs/en/best-practices.html) · [Developer guide](docs/en/developer-guide.html) · [Build matrix](docs/en/BUILD-MATRIX.md)

## First run

From the repository root with Rust and Cargo installed, choose the command for your system. The installers copy the program, configuration and offline guides to `~/.aph/` and add the binary directory to PATH.

Windows · PowerShell

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\install.ps1
```

macOS / Linux

```sh
bash ./scripts/install.sh
```

With a prebuilt package, extract it and run `.\deploy.ps1` or `bash ./deploy.sh`. Open a new terminal and check the installation.

```sh
aph doctor
aph status
aph verify
aph test --all
aph docs --lang en --open
```

## Inspect local activity

```sh
aph session --list
aph session --agent cursor,trae,qodor,orca,codewhale,deepseek-harness,opencode
aph session --watch 5
```

The default lookback is 48 hours. The last command waits five seconds between checks. Ctrl+C stops monitoring. Aliases are deduplicated, including `qodor` for Qoder, `codew` and `deepseek-tui` for CodeWhale, and `dsh` for DeepSeek Harness.

To select agents and CLIs by local submodule name, replace the example path. APH uses immediate directory names and does not inspect repository contents.

```sh
aph session --list --submodules "./submodules"
aph session --submodules "./submodules" --watch 5 --count 3 --format json
```

Each JSON line is one snapshot. Process names and log changes are indications only. Short-lived processes, commands hosted by interpreters and remote jobs may be missed. Only Codex receives additional checks for Goal and quota events. Set `NO_COLOR` or add `--no-color` for plain text.

## Connect a client

```sh
aph install --agent cursor
aph install --agent orca
aph profile use research
aph audit --today
```

Installation previews show templates. The host must forward events to `aph check` and enforce allow, ask or deny. Review the [Claude Code](adapters/claude-code/README.md), [Antigravity](adapters/antigravity/README.md), [Codex](adapters/codex/README.md), [OpenCode](adapters/opencode/README.md) and [CodeWhale](adapters/codewhale/README.md) examples before integrating. Test the installed client with synthetic data.

Profiles include `default`, `commercial`, `research` and `strict`. The engine checks access to credentials, identity data and sensitive research files, risky operations, policy tampering and network requests. Raw command and payload logging is off by default. Use OS isolation for network restrictions.

## Protect files and review logs

Run each example separately. Replace the file paths with a test directory.

```sh
aph watch --guard ./data --mode alert
aph run --guard ./data --mode alert -- codex
aph session scan --no-secrets --top 5
aph session leaks --min-severity high
aph session backup --to ./aph-backup --redact-backup
aph session clean --mode slim --min-size-mb 100 --keep-tail-mb 4
aph session restore --from ./aph-backup
```

Alert mode reports changes. Rollback needs a baseline and available snapshots. Backup, cleanup and restore are previews until you add `--apply`. Redacted backups cannot recover original secrets. Custom sources in `~/.aph/session-sources.toml` can be included in maintenance. Point them only at dedicated log folders.

## Build and contribute

```sh
cargo test --workspace
cargo build --release --workspace
```

Pair new detection rules with positive and negative tests. Use synthetic fixtures and keep local logs, credentials and build outputs out of commits. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

See [LICENSE](LICENSE) and [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md) for the full English and Chinese terms. The project uses `LicenseRef-APH-NC-NoClaude-1.0`. Section 2B includes exclusions and an independent-user exception in section 2B(d). For commercial licensing contact business@zimablueai.com.
