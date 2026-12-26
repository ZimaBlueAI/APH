param(
  [string]$Target = '',
  [string]$OutDir = '',
  [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
if (-not $OutDir) { $OutDir = Join-Path $rootDir 'dist' }

$cargoRaw = Get-Content (Join-Path $rootDir 'Cargo.toml') -Raw -Encoding UTF8
if ($cargoRaw -match '(?m)^version\s*=\s*"([^"]+)"') {
  $version = $Matches[1]
} else {
  throw "Could not read workspace version from Cargo.toml"
}

$hostEnum = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$hostArch = switch ($hostEnum) {
  'arm64' { 'aarch64' }
  'x64' { 'x86_64' }
  default {
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
  }
}

if (-not $Target) {
  $Target = if ($hostArch -eq 'aarch64') { 'aarch64-pc-windows-msvc' } else { 'x86_64-pc-windows-msvc' }
}

$pkgArch = if ($Target -like 'aarch64-*') { 'aarch64' } elseif ($Target -like 'x86_64-*') { 'x86_64' } else { $hostArch }
$bundleName = "aph-v$version-windows-$pkgArch"
# Stage each build independently under the ignored Cargo target directory.
$archiveDir = Join-Path $rootDir ("target\package\" + [guid]::NewGuid().ToString('N'))
$stageDir = Join-Path $archiveDir $bundleName
$zipPath = Join-Path $OutDir "$bundleName.zip"
$shaPath = Join-Path $OutDir "$bundleName.zip.sha256"

Push-Location $rootDir
try {
  if (-not $SkipTests) {
    Write-Host "Running workspace unit tests..."
    cargo test --workspace
    if ($LASTEXITCODE -ne 0) { throw "cargo test failed ($LASTEXITCODE)" }
  }

  Write-Host "Building release binary for $Target..."
  cargo build --release --target $Target --bin aph
  if ($LASTEXITCODE -ne 0) { throw "cargo build --release --target $Target failed ($LASTEXITCODE)" }

  $builtExe = Join-Path $rootDir "target\$Target\release\aph.exe"
  if (-not (Test-Path $builtExe)) {
    throw "Missing built executable: $builtExe"
  }

  New-Item -ItemType Directory -Force -Path $OutDir | Out-Null
  New-Item -ItemType Directory -Force -Path (Join-Path $stageDir 'bin') | Out-Null

  Copy-Item -Path $builtExe -Destination (Join-Path $stageDir 'bin\aph.exe') -Force
  Copy-Item -Path (Join-Path $PSScriptRoot 'deploy-binary.ps1') -Destination (Join-Path $stageDir 'deploy.ps1') -Force

  foreach ($d in @('policies', 'rules', 'hooks', 'adapters', 'docs')) {
    $src = Join-Path $rootDir $d
    if (Test-Path $src) {
      Copy-Item -Path $src -Destination (Join-Path $stageDir $d) -Recurse -Force
    }
  }
  $publicAssets = New-Item -ItemType Directory -Path (Join-Path $stageDir 'assets')
  foreach ($image in @(
    'aph-logo.svg', 'aph-banner.svg',
    'aph-architecture.svg', 'aph-architecture.en.svg', 'aph-architecture.fr.svg'
  )) {
    Copy-Item -LiteralPath (Join-Path $rootDir "assets\$image") -Destination $publicAssets.FullName
  }
  foreach ($f in @('LICENSE', 'COMMERCIAL-LICENSE.md', 'NOTICE', 'README.md', 'README.en.md', 'README.fr.md', 'CONTRIBUTING.md', 'CITATION.cff', 'robots.txt', 'TDM-RESERVATION.json')) {
    $src = Join-Path $rootDir $f
    if ($f -like 'README*.md') {
      # Use the bundled SVGs when reading the package offline.
      $readme = [System.IO.File]::ReadAllText($src) -creplace 'src="https://cdn\.jsdelivr\.net/gh/ZimaBlueAI/APH@[0-9a-f]{40}/assets/', 'src="assets/'
      [System.IO.File]::WriteAllText((Join-Path $stageDir $f), $readme)
    } elseif (Test-Path $src) {
      Copy-Item -Path $src -Destination (Join-Path $stageDir $f) -Force
    }
  }

  if ($pkgArch -eq $hostArch) {
    Write-Host "Running native bundle smoke test (bin\aph.exe test --all)..."
    & (Join-Path $stageDir 'bin\aph.exe') test --all
    if ($LASTEXITCODE -ne 0) { throw "smoke test failed ($LASTEXITCODE)" }
  }

  foreach ($oldFile in @($zipPath, $shaPath)) {
    if (Test-Path -LiteralPath $oldFile -PathType Leaf) {
      Move-Item -LiteralPath $oldFile -Destination $archiveDir
    }
  }
  Compress-Archive -Path $stageDir -DestinationPath $zipPath -CompressionLevel Optimal

  $hash = (Get-FileHash -Path $zipPath -Algorithm SHA256).Hash.ToLowerInvariant()
  Set-Content -Path $shaPath -Value "$hash  $bundleName.zip`n" -NoNewline -Encoding ASCII

  Write-Host "Packaged Windows bundle: $zipPath"
  Write-Host "SHA-256 ($bundleName.zip): $hash"
} finally {
  Pop-Location
}
