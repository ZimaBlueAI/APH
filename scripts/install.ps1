param([switch]$Release,[string]$Profile='research')
$ErrorActionPreference='Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
Write-Host "正在编译 Agent Privacy Hooks (APH) / Building APH Rust workspace..."
Push-Location $rootDir
try {
  if ($Release) {
    cargo build --release --workspace
    $binPath = Join-Path $rootDir 'target\release\aph.exe'
  } else {
    cargo build --workspace
    $binPath = Join-Path $rootDir 'target\debug\aph.exe'
  }
  Write-Host "编译完成 / Build succeeded: $binPath"
  & $binPath doctor
  Write-Host ""
  Write-Host "说明：本安装脚本默认不自动改写现有的 ~/.claude/hooks/。请参考 adapters/ 下示例接入对应客户端。"
  Write-Host "Note: Live ~/.claude/hooks/ scripts are left untouched. Wire your client using adapters/."
} finally {
  Pop-Location
}
