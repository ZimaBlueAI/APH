param(
  [switch]$Confirm,
  [switch]$CleanBuild,
  [string]$InstallDir = (Join-Path $env:USERPROFILE '.aph')
)

$ErrorActionPreference = 'Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
$binDir = Join-Path $InstallDir 'bin'

if (-not $Confirm) {
  Write-Host "演习模式：不会删除任何文件或修改 PATH。传入 -Confirm 可卸载全局命令并保留 audit.jsonl / state.toml。"
  Write-Host "Dry-run: pass -Confirm to uninstall global APH CLI and remove $binDir from User PATH (audit.jsonl & state.toml preserved)."
  Write-Host "可选参数 -CleanBuild 可同时清理仓库 target/ 目录。 / Pass -CleanBuild to also run cargo clean."
  exit 0
}

# Remove $InstallDir\bin from User PATH
$normBin = $binDir.TrimEnd('\', '/').ToLowerInvariant()
$userPathRaw = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPathRaw) {
  $remaining = @()
  foreach ($entry in ($userPathRaw -split ';')) {
    $trimmed = $entry.Trim()
    if (-not $trimmed) { continue }
    if ($trimmed.TrimEnd('\', '/').ToLowerInvariant() -ne $normBin) {
      $remaining += $trimmed
    }
  }
  [Environment]::SetEnvironmentVariable('Path', ($remaining -join ';'), 'User')
  Write-Host "已从用户 PATH 移除 / Removed from User PATH: $binDir"
}

# Remove installed runtime files while preserving audit.jsonl, state.toml, and ~/.claude/hooks/
foreach ($dirName in @('bin', 'policies', 'rules', 'hooks', 'adapters')) {
  $dst = Join-Path $InstallDir $dirName
  if (Test-Path $dst) {
    Remove-Item -Path $dst -Recurse -Force
    Write-Host "已移除 / Removed: $dst"
  }
}

if ($CleanBuild) {
  Push-Location $rootDir
  try {
    cargo clean
    Write-Host "已清理编译产物 / Cleaned Cargo build artifacts."
  } finally {
    Pop-Location
  }
}

Write-Host "卸载完成（已保留审计日志 audit.jsonl、策略状态 state.toml 与原有 ~/.claude/hooks/）。"
Write-Host "Uninstall complete (audit.jsonl, state.toml, and ~/.claude/hooks/ preserved)."
