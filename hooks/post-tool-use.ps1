# Thin PowerShell PostToolUse sanitizer adapter invoking `aph sanitize`.
$ErrorActionPreference = 'Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
$aphBin = @(
  $env:APH_BIN,
  (Join-Path $rootDir 'bin\aph.exe'),
  (Join-Path $rootDir 'target\release\aph.exe'),
  (Join-Path $rootDir 'target\debug\aph.exe')
) | Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1

if (-not $aphBin) {
  $cmd = Get-Command aph -ErrorAction SilentlyContinue
  if ($cmd) { $aphBin = $cmd.Source }
}

if (-not $aphBin) {
  Write-Output '{}'
  exit 0
}

$stdinText = [Console]::In.ReadToEnd()
$stdinText | & $aphBin sanitize
exit $LASTEXITCODE
