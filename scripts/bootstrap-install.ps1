param(
  [string]$Tag = 'v0.2.0',
  [string]$Bundle = '',
  [string]$InstallDir = (Join-Path $env:USERPROFILE '.aph'),
  [string]$Profile = 'research',
  [switch]$NoPath
)

$ErrorActionPreference = 'Stop'

$archEnum = [System.Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString().ToLowerInvariant()
$arch = switch ($archEnum) {
  'arm64' { 'aarch64' }
  'x64' { 'x86_64' }
  default {
    if ($env:PROCESSOR_ARCHITECTURE -eq 'ARM64') { 'aarch64' } else { 'x86_64' }
  }
}

$workTmp = Join-Path ([System.IO.Path]::GetTempPath()) ("aph-bootstrap-" + [System.Guid]::NewGuid().ToString('N').Substring(0, 8))
New-Item -ItemType Directory -Force -Path $workTmp | Out-Null

try {
  $archivePath = $Bundle
  if (-not $archivePath) {
    $fileName = "aph-$Tag-windows-$arch.zip"
    $baseUrl = "https://github.com/ZimaBlueAI/APH/releases/download/$Tag"
    $archivePath = Join-Path $workTmp $fileName
    $shaPath = Join-Path $workTmp "$fileName.sha256"

    Write-Host "正在下载发布包 / Downloading $baseUrl/$fileName ..."
    Invoke-WebRequest -Uri "$baseUrl/$fileName" -OutFile $archivePath
    Invoke-WebRequest -Uri "$baseUrl/$fileName.sha256" -OutFile $shaPath

    $expected = ((Get-Content $shaPath -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
    $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) {
      throw "SHA-256 校验失败 / Checksum mismatch: expected $expected, got $actual"
    }
    Write-Host "SHA-256 校验通过 / Verified: $actual"
  } else {
    $shaSidecar = "$archivePath.sha256"
    if (Test-Path $shaSidecar) {
      $expected = ((Get-Content $shaSidecar -Raw).Trim() -split '\s+')[0].ToLowerInvariant()
      $actual = (Get-FileHash -Path $archivePath -Algorithm SHA256).Hash.ToLowerInvariant()
      if ($actual -ne $expected) {
        throw "SHA-256 校验失败 / Checksum mismatch: expected $expected, got $actual"
      }
      Write-Host "本地离线包 SHA-256 校验通过 / Verified offline bundle: $actual"
    }
  }

  $extractDir = Join-Path $workTmp 'extracted'
  Expand-Archive -Path $archivePath -DestinationPath $extractDir -Force
  $deployScript = Get-ChildItem -Path $extractDir -Recurse -Filter 'deploy.ps1' | Select-Object -First 1
  if (-not $deployScript) {
    throw "压缩包中缺少 deploy.ps1 / deploy.ps1 missing inside archive"
  }

  & $deployScript.FullName -InstallDir $InstallDir -Profile $Profile -NoPath:$NoPath
  if ($LASTEXITCODE -ne 0) { throw "deploy.ps1 failed ($LASTEXITCODE)" }
} finally {
  if (Test-Path $workTmp) {
    Remove-Item -Path $workTmp -Recurse -Force -ErrorAction SilentlyContinue
  }
}
