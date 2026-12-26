[中文](BUILD-MATRIX.md) · [English](en/BUILD-MATRIX.md) · [Français](fr/BUILD-MATRIX.md)

# APH v0.3.0 多平台构建、零编译部署与 Release 收集指南

APH 全量使用 Pure Safe Rust（`#![forbid(unsafe_code)]`，零第三方 crate），不依赖 OpenSSL 或任何 C 库，各架构可独立编出极小、便携的单文件原生二进制（Linux 使用 `musl` 静态链接后可通吃 CentOS/Ubuntu/Debian/Alpine/昇腾/VOLC 等不同 glibc 环境）。

---

## 一、全平台架构矩阵（6 大代表制品）

| 制品文件名 | 目标 Rust Triple | 代表设备 / 系统 | 链接方式 | 负责编译 |
|---|---|---|---|---|
| `aph-v0.3.0-windows-x86_64.zip` | `x86_64-pc-windows-msvc` | 普通 x64 Windows | 原生 MSVC | 本机 Windows |
| `aph-v0.3.0-windows-aarch64.zip` | `aarch64-pc-windows-msvc` | **Surface Pro 11 (ARM64)** | 原生 MSVC | 本机编译 |
| `aph-v0.3.0-linux-x86_64.tar.gz` | `x86_64-unknown-linux-musl` | WSL / VOLC / 各 x64 Linux | 静态链接（不挑 glibc） | WSL（并在 VOLC 无 Rust 实测） |
| `aph-v0.3.0-linux-aarch64.tar.gz` | `aarch64-unknown-linux-musl` | **Spark / HW910B2 / 鲲鹏 / ARM64** | 静态链接（不挑 glibc） | Spark ARM64 实机 |
| `aph-v0.3.0-darwin-x86_64.tar.gz` | `x86_64-apple-darwin` | **Mac Intel** | 原生 Mach-O | 本机编译（或 Mac M 交叉编译） |
| `aph-v0.3.0-darwin-aarch64.tar.gz` | `aarch64-apple-darwin` | **Mac M 系列 (Apple Silicon)** | 原生 Mach-O | 本机编译 |

每个压缩包内均包含**零编译一键部署包**：
- `bin/aph`（或 `bin\aph.exe`）
- `deploy.sh`（或 `deploy.ps1`）：无需安装 Rust，一键安装二进制到 `~/.aph/bin/`、同步 `policies/` `rules/` `hooks/` `adapters/` `docs/` `assets/`、自动配置用户 `PATH`、保留已有 `audit.jsonl` / `state.toml` / `~/.claude/hooks/` 并立刻执行 `aph doctor` / `verify` / `test --all`。

---

## 二、按平台打包

请先在每台机器同步最新源码：
```bash
git clone https://github.com/ZimaBlueAI/APH.git
cd APH
# 若之前已克隆：git pull origin main
```

### 1. Surface Pro 11（Windows ARM64）
> 前置：安装 Rust MSVC（`winget install Rustlang.Rustup` 或官网 `rustup-init.exe`，勾选 ARM64 MSVC / Visual Studio Build Tools C++ 桌面组件）。

```powershell
rustup target add aarch64-pc-windows-msvc
powershell -ExecutionPolicy Bypass -File .\scripts\package-release.ps1
```
产物位于 `dist\aph-v0.3.0-windows-aarch64.zip` 与 `dist\aph-v0.3.0-windows-aarch64.zip.sha256`。

### 2. Mac M 系列（Apple Silicon `darwin-aarch64`）
> 前置：`xcode-select --install`（仅需 CLT）及 `rustup`。

```bash
rustup target add aarch64-apple-darwin
bash ./scripts/package-release.sh
```
产物位于 `dist/aph-v0.3.0-darwin-aarch64.tar.gz` 与 `.sha256`。

### 3. Mac Intel（`darwin-x86_64`）
- **方案 A（在 Mac Intel 本机原生编译）**：
  ```bash
  rustup target add x86_64-apple-darwin
  bash ./scripts/package-release.sh
  ```
- **方案 B（直接在 Mac M 上顺手交叉编译 Mac Intel 版，Xcode CLT 已自带通用链接器）**：
  ```bash
  rustup target add x86_64-apple-darwin
  bash ./scripts/package-release.sh --target x86_64-apple-darwin --skip-tests
  ```
产物位于 `dist/aph-v0.3.0-darwin-x86_64.tar.gz` 与 `.sha256`。

---

## 三、目标机器“无 Rust 零编译”一键部署方式

拿到对应平台的发布包（或直接从 GitHub Release 拉取）后：

### 离线解包一键部署（适用于无外网/服务器，如 VOLC / 昇腾节点 / 实验室机器）
- **Linux / macOS**：
  ```bash
  tar -xzf aph-v0.3.0-linux-x86_64.tar.gz
  cd aph-v0.3.0-linux-x86_64
  bash ./deploy.sh
  ```
- **Windows**：
  解压 zip 后在解压目录内执行：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\deploy.ps1
  ```

### 在线 / 离线引导脚本一键安装（自动识别 OS + 架构 + 校验 SHA-256）
- **Linux / macOS**：
  ```bash
  # 在线从 GitHub Release 安装：
  bash ./scripts/bootstrap-install.sh --tag v0.3.0
  # 或指定本地压缩包离线安装：
  bash ./scripts/bootstrap-install.sh --bundle ./aph-v0.3.0-linux-aarch64.tar.gz
  ```
- **Windows**：
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\scripts\bootstrap-install.ps1 -Tag v0.3.0
  # 或指定本地压缩包：
  powershell -ExecutionPolicy Bypass -File .\scripts\bootstrap-install.ps1 -Bundle .\aph-v0.3.0-windows-aarch64.zip
  ```

---

## 四、源码归档与全平台收集：GPG 签名 Tag 与上传 Release

`scripts\collect-and-release.ps1` 会自动从当前提交通过 `git archive` 生成干净源码归档（自动剔除 `.git/`、`target/`、`dist/` 及任何本地状态与隐私文件）：
- `dist\aph-v0.3.0-source.tar.gz`（离线编译示例：`tar -xzf aph-v0.3.0-source.tar.gz && cd aph-v0.3.0-src && bash ./scripts/package-release.sh`）
- `dist\aph-v0.3.0-source.zip`

请将各目标平台生成的压缩包和校验文件复制到仓库的 `dist/` 目录，再运行以下命令。

```powershell
# 1. 先核验 8/8（6 平台二进制包 + 2 源码归档）全齐，自动生成并 GPG 签名 SHA256SUMS.txt + SHA256SUMS.txt.asc
powershell -ExecutionPolicy Bypass -File .\scripts\collect-and-release.ps1

# 2. 确认全为 [READY] 后，执行 git tag -s v0.3.0 + 推送 + 发布 GitHub Release：
powershell -ExecutionPolicy Bypass -File .\scripts\collect-and-release.ps1 -SignTag -PublishGithub
```
> 若当前未安装 `gh` CLI，可设置 `$env:GITHUB_TOKEN` 让脚本自动通过 GitHub REST API 上传，或在 `git push origin v0.3.0` 后直接在 GitHub Releases 页面上传 `dist\` 下的压缩包、`.sha256` 与 `SHA256SUMS.txt(.asc)`。
