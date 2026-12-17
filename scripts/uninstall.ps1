param([switch]$Confirm)
$ErrorActionPreference='Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
if (-not $Confirm) {
  Write-Host "演习模式：不会删除任何文件。加 -Confirm 可清理编译产物 target/。 / Dry-run: pass -Confirm to clean target/."
  exit 0
}
Push-Location $rootDir
try {
  cargo clean
  Write-Host "已清理编译产物 / Cleaned Cargo build artifacts."
} finally {
  Pop-Location
}
