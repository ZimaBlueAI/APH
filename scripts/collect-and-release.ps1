param(
  [string]$Version = '0.2.0',
  [switch]$SignTag,
  [switch]$PublishGithub,
  [switch]$AllowPartial
)

$ErrorActionPreference = 'Stop'
$rootDir = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $rootDir 'dist'
$tagName = "v$Version"

$expected = @(
  @{ File = "aph-v$Version-windows-x86_64.zip"; Role = "Windows x86_64" },
  @{ File = "aph-v$Version-windows-aarch64.zip"; Role = "Surface Pro 11 (Windows ARM64)" },
  @{ File = "aph-v$Version-linux-x86_64.tar.gz"; Role = "Linux x86_64 (WSL / VOLC / musl)" },
  @{ File = "aph-v$Version-linux-aarch64.tar.gz"; Role = "Linux ARM64 (Spark / HW910B2 / musl)" },
  @{ File = "aph-v$Version-darwin-x86_64.tar.gz"; Role = "macOS Intel (x86_64)" },
  @{ File = "aph-v$Version-darwin-aarch64.tar.gz"; Role = "macOS Apple Silicon (M-series)" },
  @{ File = "aph-v$Version-source.tar.gz"; Role = "Clean Source Tarball (git archive HEAD)" },
  @{ File = "aph-v$Version-source.zip"; Role = "Clean Source Zip (git archive HEAD)" }
)

if (-not (Test-Path $distDir)) {
  New-Item -ItemType Directory -Force -Path $distDir | Out-Null
}

# Package clean source archives from git HEAD (excludes .git/, target/, dist/, local state/secrets)
$srcTarGz = Join-Path $distDir "aph-v$Version-source.tar.gz"
$srcZip = Join-Path $distDir "aph-v$Version-source.zip"
Push-Location $rootDir
try {
  git archive --format=tar.gz --prefix="aph-v$Version-src/" -o $srcTarGz HEAD
  if ($LASTEXITCODE -ne 0) { throw "git archive tar.gz failed ($LASTEXITCODE)" }
  git archive --format=zip --prefix="aph-v$Version-src/" -o $srcZip HEAD
  if ($LASTEXITCODE -ne 0) { throw "git archive zip failed ($LASTEXITCODE)" }
} finally {
  Pop-Location
}

$present = @()
$missing = @()
$sumLines = New-Object System.Collections.Generic.List[string]

Write-Host "APH $tagName Release Collector / 全平台制品收集核验 ($distDir)"
Write-Host ("-" * 88)

foreach ($item in $expected) {
  $fName = $item.File
  $fPath = Join-Path $distDir $fName
  if (Test-Path $fPath) {
    $lenMb = [Math]::Round(((Get-Item $fPath).Length / 1MB), 2)
    $sha = (Get-FileHash -Path $fPath -Algorithm SHA256).Hash.ToLowerInvariant()
    Set-Content -Path "$fPath.sha256" -Value "$sha  $fName`n" -NoNewline -Encoding ASCII
    $sumLines.Add("$sha  $fName")
    $present += $fPath
    Write-Host ("[READY  ] {0,-38} | {1,6} MB | {2} | {3}" -f $fName, $lenMb, $sha.Substring(0, 12), $item.Role)
  } else {
    $missing += $fName
    Write-Host ("[MISSING] {0,-38} |    ---    | ------------ | {1}" -f $fName, $item.Role)
  }
}

Write-Host ("-" * 88)
Write-Host ("Ready: {0}/{1} | Missing: {2}" -f $present.Count, $expected.Count, $missing.Count)

if ($sumLines.Count -gt 0) {
  $sumsPath = Join-Path $distDir 'SHA256SUMS.txt'
  $ascPath = Join-Path $distDir 'SHA256SUMS.txt.asc'
  Set-Content -Path $sumsPath -Value (($sumLines -join "`n") + "`n") -NoNewline -Encoding ASCII
  Write-Host "Wrote checksums: $sumsPath"

  if (Get-Command gpg -ErrorAction SilentlyContinue) {
    if (Test-Path $ascPath) { Remove-Item -Path $ascPath -Force }
    & gpg --batch --yes --armor --detach-sign -o $ascPath $sumsPath
    if ($LASTEXITCODE -eq 0) {
      Write-Host "GPG signed checksums: $ascPath"
      $present += $sumsPath
      $present += $ascPath
    }
  }
}

if (($missing.Count -gt 0) -and (-not $AllowPartial) -and ($SignTag -or $PublishGithub)) {
  throw "Still missing $($missing.Count) platform archives ($($missing -join ', ')). Place them in $distDir or pass -AllowPartial."
}

if ($SignTag) {
  Push-Location $rootDir
  try {
    $dirty = git status --porcelain
    if ($dirty) { throw "Working tree is not clean. Commit/stash changes before tagging $tagName." }
    git tag -s $tagName -m "APH $tagName — Cross-Platform Release"
    if ($LASTEXITCODE -ne 0) { throw "git tag -s failed" }
    git verify-tag $tagName
    if ($LASTEXITCODE -ne 0) { throw "git verify-tag failed" }
    git push origin main
    git push origin $tagName
    if ($LASTEXITCODE -ne 0) { throw "git push $tagName failed" }
    Write-Host "GPG-signed tag $tagName verified and pushed."
  } finally {
    Pop-Location
  }
}

if ($PublishGithub) {
  $uploadList = @()
  foreach ($item in $expected) {
    $p = Join-Path $distDir $item.File
    if (Test-Path $p) {
      $uploadList += $p
      if (Test-Path "$p.sha256") { $uploadList += "$p.sha256" }
    }
  }
  foreach ($extra in @('SHA256SUMS.txt', 'SHA256SUMS.txt.asc')) {
    $ep = Join-Path $distDir $extra
    if (Test-Path $ep) { $uploadList += $ep }
  }

  if (Get-Command gh -ErrorAction SilentlyContinue) {
    & gh release create $tagName @uploadList --title "APH $tagName" --notes "Signed release $tagName with prebuilt zero-Rust deployment bundles and GPG-verified SHA256SUMS."
    if ($LASTEXITCODE -ne 0) { throw "gh release create failed" }
  } elseif ($env:GITHUB_TOKEN) {
    Write-Host "Uploading via GitHub REST API (GITHUB_TOKEN)..."
    $headers = @{
      Authorization = "Bearer $($env:GITHUB_TOKEN)"
      Accept = "application/vnd.github+json"
      "X-GitHub-Api-Version" = "2022-11-28"
    }
    $body = @{ tag_name = $tagName; name = "APH $tagName"; draft = $false; prerelease = $false } | ConvertTo-Json
    $rel = Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/ZimaBlueAI/APH/releases" -Headers $headers -Body $body -ContentType "application/json"
    $uploadBase = $rel.upload_url -replace '\{\?name,label\}$',''
    foreach ($asset in $uploadList) {
      $name = [System.IO.Path]::GetFileName($asset)
      $ct = if ($name.EndsWith('.zip')) { 'application/zip' } elseif ($name.EndsWith('.gz')) { 'application/gzip' } else { 'text/plain' }
      Invoke-RestMethod -Method Post -Uri "${uploadBase}?name=$name" -Headers $headers -InFile $asset -ContentType $ct | Out-Null
      Write-Host "Uploaded: $name"
    }
  } else {
    Write-Host "未检测到 gh CLI 或 GITHUB_TOKEN；请在 GitHub Releases 页面手工上传 $($uploadList.Count) 个制品文件（含 SHA256SUMS.txt 与 SHA256SUMS.txt.asc）。"
  }
}
