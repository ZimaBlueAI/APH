[中文](../BUILD-MATRIX.md) · [English](../en/BUILD-MATRIX.md) · [Français](../fr/BUILD-MATRIX.md)

# APH v0.3.0 build matrix

These are packaging targets. Check the actual release for available builds. APH uses safe Rust and no third-party crates.

| Package | Rust target |
|---|---|
| `aph-v0.3.0-windows-x86_64.zip` | `x86_64-pc-windows-msvc` |
| `aph-v0.3.0-windows-aarch64.zip` | `aarch64-pc-windows-msvc` |
| `aph-v0.3.0-linux-x86_64.tar.gz` | `x86_64-unknown-linux-musl` |
| `aph-v0.3.0-linux-aarch64.tar.gz` | `aarch64-unknown-linux-musl` |
| `aph-v0.3.0-darwin-x86_64.tar.gz` | `x86_64-apple-darwin` |
| `aph-v0.3.0-darwin-aarch64.tar.gz` | `aarch64-apple-darwin` |

## Build from the repository root

Install Rust and Cargo. Windows needs the matching MSVC toolchain. On macOS install the Xcode command line tools. Run the script on the target OS.

Windows

```powershell
powershell -ExecutionPolicy Bypass -File .\scripts\package-release.ps1
```

Linux / macOS

```sh
bash ./scripts/package-release.sh
```

For an Intel build on Apple Silicon, add the Intel target and select it explicitly. Linux uses musl when installed and otherwise selects the GNU target. Check the build log to identify the actual target.

```sh
rustup target add x86_64-apple-darwin
bash ./scripts/package-release.sh --target x86_64-apple-darwin
```

Archives and corresponding SHA-256 files appear in `dist/`. Test on the target architecture. A cross-build alone cannot verify execution.

## Deploy a binary

Extract the package matching the host. Run `.\deploy.ps1` on Windows or `bash ./deploy.sh` on Linux and macOS from the extracted folder. Rust is unnecessary on the destination computer. Check the deployment from a different directory.

```sh
aph doctor
aph verify
aph test --all
aph docs --lang en
```

For offline bootstrap from a local package, use `scripts/bootstrap-install.ps1 -Bundle PATH` or `bash ./scripts/bootstrap-install.sh --bundle PATH`. The release tag options are `-Tag` and `--tag`, respectively.

## Assemble a release

Collect six platform archives in `dist/`. The PowerShell script `scripts/collect-and-release.ps1` uses `git archive` for the two source archives. Review all eight files and the signed checksum list. Tag signing and external publication are separate steps. Verify a signed tag with `git verify-tag v0.3.0`.

[Developer guide](developer-guide.html#d6)
