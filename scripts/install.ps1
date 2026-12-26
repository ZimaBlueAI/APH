param(
  [switch]$Release,
  [switch]$DebugBuild,
  [string]$InstallDir = (Join-Path $env:USERPROFILE '.aph'),
  [switch]$NoPath,
  [string]$Profile = 'research'
)

$ErrorActionPreference = 'Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
$useRelease = if ($DebugBuild) { $false } else { $true }
if ($Release) { $useRelease = $true }

Write-Host "正在编译 Agent Privacy Hooks (APH) / Building APH Rust workspace..."
Push-Location $rootDir
try {
  if ($useRelease) {
    cargo build --release --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build --release failed ($LASTEXITCODE)" }
    $builtBin = Join-Path $rootDir 'target\release\aph.exe'
  } else {
    cargo build --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed ($LASTEXITCODE)" }
    $builtBin = Join-Path $rootDir 'target\debug\aph.exe'
  }

  $binDir = Join-Path $InstallDir 'bin'
  New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
  New-Item -ItemType Directory -Force -Path $binDir | Out-Null

  $targetBin = Join-Path $binDir 'aph.exe'
  Copy-Item -Path $builtBin -Destination $targetBin -Force

  # Sync runtime assets without touching audit.jsonl, state.toml, or ~/.claude/hooks/
  foreach ($dirName in @('policies', 'rules', 'hooks', 'adapters', 'docs')) {
    $src = Join-Path $rootDir $dirName
    if (Test-Path $src) {
      # Merge shipped files, preserving user-added files in existing directories.
      Copy-Item -LiteralPath $src -Destination $InstallDir -Recurse -Force
    }
  }
  $publicAssets = New-Item -ItemType Directory -Force -Path (Join-Path $InstallDir 'assets')
  foreach ($image in @(
    'aph-logo.svg', 'aph-banner.svg',
    'aph-architecture.svg', 'aph-architecture.en.svg', 'aph-architecture.fr.svg'
  )) {
    Copy-Item -LiteralPath (Join-Path $rootDir "assets\$image") -Destination $publicAssets.FullName -Force
  }
  foreach ($fileName in @('LICENSE', 'COMMERCIAL-LICENSE.md', 'robots.txt', 'TDM-RESERVATION.json')) {
    $src = Join-Path $rootDir $fileName
    if (Test-Path $src) {
      Copy-Item -Path $src -Destination (Join-Path $InstallDir $fileName) -Force
    }
  }

  # Initialize default state.toml only if it does not already exist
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
      $newUserPath = ($deduped -join ';')
      [Environment]::SetEnvironmentVariable('Path', $newUserPath, 'User')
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
} finally {
  Pop-Location
}

Write-Host ""
Write-Host "正在仓库外目录验证全局命令 / Verifying installed aph from $env:USERPROFILE..."
Push-Location $env:USERPROFILE
try {
  & $targetBin doctor
  if ($LASTEXITCODE -ne 0) { throw "aph doctor failed ($LASTEXITCODE)" }
  Write-Host ""
  & $targetBin verify
  if ($LASTEXITCODE -ne 0) { throw "aph verify failed ($LASTEXITCODE)" }
} finally {
  Pop-Location
}

Write-Host ""
Write-Host "安装完成 / Installation complete: $targetBin"
Write-Host "现在起，新开任意 PowerShell、CMD 或 Git Bash 终端都可以随处直接运行 aph（例如 aph doctor、aph status、aph session --agent all）。"
Write-Host "Any new PowerShell, CMD, or Git Bash terminal can now run aph from any directory."
Write-Host "说明：原有的 ~/.claude/hooks/ 脚本保持未改动；请参考 $InstallDir\adapters\ 按需接入各客户端。"
Write-Host "Note: Existing ~/.claude/hooks/ scripts remain untouched. Wire agents via $InstallDir\adapters\."
