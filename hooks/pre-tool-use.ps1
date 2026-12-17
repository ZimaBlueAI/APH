# Thin PowerShell PreToolUse adapter invoking Pure Safe Rust `aph check` (fail-closed).
param([Parameter(ValueFromRemainingArguments = $true)][string[]]$ForwardArgs)
$ErrorActionPreference = 'Stop'

$rootDir = Split-Path -Parent $PSScriptRoot
$candidates = @(
  $env:APH_BIN,
  (Join-Path $rootDir 'bin\aph.exe'),
  (Join-Path $rootDir 'target\release\aph.exe'),
  (Join-Path $rootDir 'target\debug\aph.exe')
) | Where-Object { $_ -and (Test-Path $_) }

$aphBin = $candidates | Select-Object -First 1
if (-not $aphBin) {
  $cmd = Get-Command aph -ErrorAction SilentlyContinue
  if ($cmd) { $aphBin = $cmd.Source }
}

if (-not $aphBin) {
  Write-Output '{"systemMessage":"🚫 未找到 aph 策略引擎，执行 Fail-closed 拦截 / APH binary missing: fail-closed deny","hookSpecificOutput":{"hookEventName":"PreToolUse","permissionDecision":"deny","permissionDecisionReason":"APH binary missing (fail-closed)"},"decision":"deny","reason":"APH binary missing (fail-closed)"}'
  exit 0
}

$policyFile = if ($env:APH_POLICY) { $env:APH_POLICY } else { Join-Path $rootDir 'policies\research.toml' }
$stdinText = [Console]::In.ReadToEnd()
$stdinText | & $aphBin check --policy $policyFile @ForwardArgs
exit $LASTEXITCODE
