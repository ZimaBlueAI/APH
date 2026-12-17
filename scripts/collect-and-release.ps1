param(
  [string]$Version = '0.2.0',
  [switch]$SignTag,
  [switch]$PublishGithub,
  [switch]$AllowPartial
)

$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$rootDir = Split-Path -Parent $PSScriptRoot
$distDir = Join-Path $rootDir 'dist'
$tagName = "v$Version"

function Get-GithubToken {
  if ($env:GITHUB_TOKEN) { return $env:GITHUB_TOKEN }
  if ($env:GH_TOKEN) { return $env:GH_TOKEN }
  try {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = 'git'
    $psi.Arguments = 'credential fill'
    $psi.RedirectStandardInput = $true
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true
    $proc = [System.Diagnostics.Process]::Start($psi)
    $payload = [System.Text.Encoding]::ASCII.GetBytes("protocol=https`nhost=github.com`n`n")
    $proc.StandardInput.BaseStream.Write($payload, 0, $payload.Length)
    $proc.StandardInput.BaseStream.Close()
    $out = $proc.StandardOutput.ReadToEnd()
    $proc.WaitForExit()
    foreach ($line in ($out -split "`r?`n")) {
      if ($line -match '^password=(.+)$') {
        return $Matches[1].Trim()
      }
    }
  } catch {}
  return $null
}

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
    $existingTag = git tag -l $tagName
    if ($existingTag) {
      git verify-tag $tagName
      if ($LASTEXITCODE -ne 0) { throw "Existing tag $tagName failed GPG verification" }
      Write-Host "Existing GPG-signed tag $tagName verified."
    } else {
      git tag -s $tagName -m "APH $tagName — Cross-Platform Release"
      if ($LASTEXITCODE -ne 0) { throw "git tag -s failed" }
      git verify-tag $tagName
      if ($LASTEXITCODE -ne 0) { throw "git verify-tag failed" }
    }
    git push origin main
    if ($LASTEXITCODE -ne 0) { throw "git push origin main failed" }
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

  $notes = @"
## APH $tagName — Privacy by Enforcement (Cross-Platform Binary Release)

Zero-dependency Pure Safe Rust (``#![forbid(unsafe_code)]``) execution-time privacy, safety, token-efficiency & session maintenance suite for AI coding agents and harnesses.

### Included Artifacts (6 Platforms + Clean Source + GPG-Signed Checksums)
- **Windows x64**: ``aph-$tagName-windows-x86_64.zip``
- **Windows ARM64 (Surface Pro 11)**: ``aph-$tagName-windows-aarch64.zip``
- **Linux x86_64 (static musl — WSL / VOLC / universal)**: ``aph-$tagName-linux-x86_64.tar.gz``
- **Linux ARM64 (static musl — Spark / HW910B2 / universal)**: ``aph-$tagName-linux-aarch64.tar.gz``
- **macOS Intel (x86_64)**: ``aph-$tagName-darwin-x86_64.tar.gz``
- **macOS Apple Silicon (M-series)**: ``aph-$tagName-darwin-aarch64.tar.gz``
- **Clean Source Archives**: ``aph-$tagName-source.tar.gz`` & ``aph-$tagName-source.zip``
- **Checksums & Signature**: ``SHA256SUMS.txt`` + ``SHA256SUMS.txt.asc``

### Zero-Rust One-Click Binary Deployment
- **Linux / macOS**: extract archive and run ``bash ./deploy.sh``
- **Windows**: extract zip and run ``powershell -ExecutionPolicy Bypass -File .\deploy.ps1``

### Key Capabilities in $tagName
- **7-Domain Research Guard & Leak Scanner**: Biology, Mathematics/Crypto, Physics/Nuclear, Chemistry/Materials, Geospatial/GIS/Precise GPS, Advanced Mfg/EDA/CAD, and Defense/Export Control.
- **Broad Agent Coverage**: Claude Code, Codex, Antigravity, Grok Build, OpenCode, CodeWhale, Cursor, Windsurf, Cline, Roo Code, DeepSeek Harness, WorkBuddy, CodeBuddy, TRAE, Qoder, Kimi, Doubao, Qwen Code, MiniMax.
- **v0.2 Efficiency & Runtime Gates**: ``aph rules-audit``, ``aph rules-init``, ``aph skill-scan``, ``aph gate-stop``, ``aph sanitize --max-lines``, stateful Lethal Trifecta escalation (``TRIFECTA-001``), and ``aph session scan|leaks|backup|clean|restore``.
- **License**: Bilingual CN/EN dual license supporting PRC & US law ([PolyForm Noncommercial 1.0.0](LICENSE) free for noncommercial use; commercial use requires written authorization via ``business@zimablueai.com``).
"@

  if (Get-Command gh -ErrorAction SilentlyContinue) {
    & gh release create $tagName @uploadList --title "APH $tagName" --notes $notes
    if ($LASTEXITCODE -ne 0) { throw "gh release create failed" }
  } else {
    $ghToken = Get-GithubToken
    if ($ghToken) {
      Write-Host "Publishing GitHub Release via REST API..."
      $headers = @{
        Authorization = "Bearer $ghToken"
        Accept = "application/vnd.github+json"
        "X-GitHub-Api-Version" = "2022-11-28"
        "User-Agent" = "APH-Release-Script"
      }

      $rel = $null
      try {
        $rel = Invoke-RestMethod -Method Get -Uri "https://api.github.com/repos/ZimaBlueAI/APH/releases/tags/$tagName" -Headers $headers
        Write-Host "Found existing release $($rel.id) for $tagName; updating metadata..."
        $patchJson = @{ name = "APH $tagName"; body = $notes; draft = $false; prerelease = $false } | ConvertTo-Json -Depth 4
        $patchBytes = [System.Text.Encoding]::UTF8.GetBytes($patchJson)
        $rel = Invoke-RestMethod -Method Patch -Uri "https://api.github.com/repos/ZimaBlueAI/APH/releases/$($rel.id)" -Headers $headers -Body $patchBytes -ContentType "application/json; charset=utf-8"
      } catch {
        $postJson = @{ tag_name = $tagName; target_commitish = "main"; name = "APH $tagName"; body = $notes; draft = $false; prerelease = $false } | ConvertTo-Json -Depth 4
        $postBytes = [System.Text.Encoding]::UTF8.GetBytes($postJson)
        $rel = Invoke-RestMethod -Method Post -Uri "https://api.github.com/repos/ZimaBlueAI/APH/releases" -Headers $headers -Body $postBytes -ContentType "application/json; charset=utf-8"
      }

      $existingAssets = @{}
      if ($rel.assets) {
        foreach ($a in $rel.assets) { $existingAssets[$a.name] = $a.id }
      }

      $uploadBase = $rel.upload_url -replace '\{\?name,label\}$',''
      foreach ($asset in $uploadList) {
        $name = [System.IO.Path]::GetFileName($asset)
        if ($existingAssets.ContainsKey($name)) {
          Invoke-RestMethod -Method Delete -Uri "https://api.github.com/repos/ZimaBlueAI/APH/releases/assets/$($existingAssets[$name])" -Headers $headers | Out-Null
        }
        $ct = if ($name.EndsWith('.zip')) { 'application/zip' } elseif ($name.EndsWith('.gz')) { 'application/gzip' } else { 'text/plain; charset=utf-8' }
        Invoke-RestMethod -Method Post -Uri "${uploadBase}?name=$([uri]::EscapeDataString($name))" -Headers $headers -InFile $asset -ContentType $ct | Out-Null
        Write-Host "Uploaded: $name"
      }
      Write-Host "GitHub Release published: $($rel.html_url)"
    } else {
      Write-Host "未检测到 gh CLI 或可用 GitHub 凭据；请在 GitHub Releases 页面手工上传 $($uploadList.Count) 个制品文件（含 SHA256SUMS.txt 与 SHA256SUMS.txt.asc）。"
    }
  }
}
