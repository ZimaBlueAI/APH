param(
  [string]$InstallDir = (Join-Path $env:USERPROFILE '.aph'),
  [string]$Profile = 'research',
  [switch]$NoPath
)

$ErrorActionPreference = 'Stop'

$binCandidates = @(
  (Join-Path $PSScriptRoot 'bin\aph.exe'),
  (Join-Path $PSScriptRoot '..\bin\aph.exe'),
  (Join-Path $PSScriptRoot '..\target\release\aph.exe')
)
$srcBin = $binCandidates | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $srcBin) {
  throw "未找到预编译 aph.exe / Prebuilt aph.exe not found near $PSScriptRoot"
}

$bundleRoot = if (Test-Path (Join-Path $PSScriptRoot 'policies')) {
  $PSScriptRoot
} elseif (Test-Path (Join-Path $PSScriptRoot '..\policies')) {
  Split-Path -Parent $PSScriptRoot
} else {
  throw "未找到 policies/ 资产目录 / Could not locate policies/ directory near $PSScriptRoot"
}

Write-Host "正在零编译一键部署 APH / Deploying prebuilt APH binary + configs..."
$binDir = Join-Path $InstallDir 'bin'
New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
New-Item -ItemType Directory -Force -Path $binDir | Out-Null

$targetBin = Join-Path $binDir 'aph.exe'
Copy-Item -Path $srcBin -Destination $targetBin -Force

# Sync runtime assets without touching audit.jsonl, state.toml, session-sources.toml, or ~/.claude/hooks/
foreach ($dirName in @('policies', 'rules', 'hooks', 'adapters')) {
  $src = Join-Path $bundleRoot $dirName
  $dst = Join-Path $InstallDir $dirName
  if (Test-Path $src) {
    if (Test-Path $dst) {
      Remove-Item -Path $dst -Recurse -Force
    }
    Copy-Item -Path $src -Destination $dst -Recurse -Force
  }
}

foreach ($doc in @('LICENSE', 'COMMERCIAL-LICENSE.md', 'NOTICE')) {
  $docSrc = Join-Path $bundleRoot $doc
  if (Test-Path $docSrc) {
    Copy-Item -Path $docSrc -Destination (Join-Path $InstallDir $doc) -Force
  }
}

$stateFile = Join-Path $InstallDir 'state.toml'
$profileFile = Join-Path $InstallDir "policies\$Profile.toml"
if ((-not (Test-Path $stateFile)) -and (Test-Path $profileFile)) {
  Set-Content -Path $stateFile -Value "[general]`nactive_profile = `"$Profile`"`n" -Encoding UTF8
}

if (-not $NoPath) {
  $normBin = $binDir.TrimEnd('\', '/')
  $userPathRaw = [Environment]::GetEnvironmentVariable('Path', 'User')
  $parts = @()
  if ($userPathRaw) {
    $parts = $userPathRaw -split ';' | Where-Object { $_ -and $_.Trim() -ne '' }
  }
  $deduped = New-Object System.Collections.Generic.List[string]
  $seen = @{}
  $alreadyInUserPath = $false
  foreach ($entry in $parts) {
    $trimmed = $entry.Trim()
    $norm = $trimmed.TrimEnd('\', '/').ToLowerInvariant()
    if ($norm -and (-not $seen.ContainsKey($norm))) {
      $seen[$norm] = $true
      $deduped.Add($trimmed)
      if ($norm -eq $normBin.ToLowerInvariant()) {
        $alreadyInUserPath = $true
      }
    }
  }
  if (-not $alreadyInUserPath) {
    $deduped.Add($binDir)
    [Environment]::SetEnvironmentVariable('Path', ($deduped -join ';'), 'User')
    Write-Host "已将 APH 加入用户 PATH / Added to User PATH: $binDir"
  } else {
    Write-Host "用户 PATH 已包含 APH / User PATH already contains: $binDir"
  }

  $currentParts = ($env:Path -split ';') | Where-Object { $_ -and $_.Trim() -ne '' }
  $inSession = $currentParts | Where-Object { $_.Trim().TrimEnd('\', '/').ToLowerInvariant() -eq $normBin.ToLowerInvariant() }
  if (-not $inSession) {
    $env:Path = "$binDir;$env:Path"
  }
}

Write-Host ""
Write-Host "正在仓库外目录验证全局命令 / Verifying deployed aph from $env:USERPROFILE..."
Push-Location $env:USERPROFILE
try {
  & $targetBin doctor
  if ($LASTEXITCODE -ne 0) { throw "aph doctor failed ($LASTEXITCODE)" }
  Write-Host ""
  & $targetBin verify
  if ($LASTEXITCODE -ne 0) { throw "aph verify failed ($LASTEXITCODE)" }
  Write-Host ""
  & $targetBin test --all
  if ($LASTEXITCODE -ne 0) { throw "aph test --all failed ($LASTEXITCODE)" }
} finally {
  Pop-Location
}

Write-Host ""
Write-Host "零编译部署完成 / Prebuilt deployment complete: $targetBin"
Write-Host "原有 ~/.claude/hooks/、audit.jsonl 与 state.toml 均未被覆盖。"
