# Build and package Wovra Desktop for Windows (x64 NSIS installer + latest.yml)
# with bundled `wovrad.exe`, `wovra.exe`, and `local.proto` inside resources/bin/.
$ErrorActionPreference = "Stop"

$Root = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$Desktop = Join-Path $Root "desktop"
$Dist = Join-Path $Desktop "dist"

Write-Host "=== Wovra Windows Packaging (x64 NSIS + latest.yml) ==="

# 1. Build Rust release binaries unless skipped with prebuilt binaries present.
$WovradExe = Join-Path $Root "target\release\wovrad.exe"
$WovraExe = Join-Path $Root "target\release\wovra.exe"
if ($env:WOVRA_SKIP_CARGO_BUILD -eq "1" -and (Test-Path $WovradExe) -and (Test-Path $WovraExe)) {
  Write-Host "[1/5] Using existing wovrad.exe & wovra.exe (WOVRA_SKIP_CARGO_BUILD=1)"
} else {
  Write-Host "[1/5] Building Rust release binaries (wovrad + wovra-cli)..."
  Push-Location $Root
  try {
    cargo build --release -p wovrad -p wovra-cli
    if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
  } finally {
    Pop-Location
  }
}

foreach ($bin in @($WovradExe, $WovraExe)) {
  if (-not (Test-Path $bin)) {
    throw "Expected Windows binary not found: $bin"
  }
}

# 2. Ensure icons exist (icon.ico + icon.png).
Write-Host "[2/5] Ensuring application icons..."
$IconIco = Join-Path $Desktop "build\icon.ico"
$IconPng = Join-Path $Desktop "build\icon.png"
if (-not (Test-Path $IconIco) -or -not (Test-Path $IconPng)) {
  node (Join-Path $Desktop "scripts\gen-icons.mjs")
  if ($LASTEXITCODE -ne 0) { throw "gen-icons.mjs failed with exit code $LASTEXITCODE" }
}

# 3. Typecheck and build desktop main + renderer.
Write-Host "[3/5] Typechecking and building desktop..."
Push-Location $Desktop
try {
  npm run typecheck
  if ($LASTEXITCODE -ne 0) { throw "npm run typecheck failed" }
  npm run build
  if ($LASTEXITCODE -ne 0) { throw "npm run build failed" }

  # 4. Run electron-builder NSIS x64 packaging.
  if ($env:CSC_LINK -or $env:WIN_CSC_LINK) {
    Write-Host "[4/5] Windows code signing env detected; packaging signed NSIS installer..."
  } else {
    Write-Host "[4/5] No CSC_LINK/WIN_CSC_LINK detected; packaging unsigned local Windows installer..."
    $env:CSC_IDENTITY_AUTO_DISCOVERY = "false"
  }

  if (Test-Path $Dist) {
    Remove-Item -Recurse -Force $Dist
  }
  # Use `npm run pack:win` instead of passing `-c.generateUpdatesFilesForAllChannels=true` directly
  # in PowerShell, because PowerShell splits unquoted `-flag.prop=val` tokens at `.`.
  npm run pack:win
  if ($LASTEXITCODE -ne 0) { throw "electron-builder (npm run pack:win) failed with exit code $LASTEXITCODE" }
} finally {
  Pop-Location
}

# 5. Verify packaged outputs and embedded binaries.
Write-Host "[5/5] Verifying packaged artifacts..."
$Pkg = Get-Content (Join-Path $Desktop "package.json") -Raw | ConvertFrom-Json
$Version = $Pkg.version
$Installer = Join-Path $Dist ("Wovra-Setup-{0}.exe" -f $Version)
$LatestYml = Join-Path $Dist "latest.yml"
$Unpacked = Join-Path $Dist "win-unpacked"
$ResWovrad = Join-Path $Unpacked "resources\bin\wovrad.exe"
$ResWovra = Join-Path $Unpacked "resources\bin\wovra.exe"
$ResProto = Join-Path $Unpacked "resources\proto\wovra\local\v1\local.proto"

foreach ($f in @($Installer, $LatestYml, $ResWovrad, $ResWovra, $ResProto)) {
  if (-not (Test-Path $f) -or ((Get-Item $f).Length -eq 0)) {
    throw "Expected non-empty artifact missing: $f"
  }
}

# Verify latest.yml: exact version, referenced installer filename, byte size, and computed SHA-512!
$YmlLines = @(Get-Content -Path $LatestYml -Encoding UTF8)
$YmlVersion = $null
$TopPath = $null
$TopSha512 = $null
$Files = @()
$Cur = $null
$InFiles = $false

function Unquote-Yaml([string]$s) {
  $t = $s.Trim()
  if ($t.Length -ge 2 -and (($t.StartsWith("'") -and $t.EndsWith("'")) -or ($t.StartsWith('"') -and $t.EndsWith('"')))) {
    return $t.Substring(1, $t.Length - 2)
  }
  return $t
}

foreach ($line in $YmlLines) {
  if ($line -match '^files:\s*$') {
    $InFiles = $true
    continue
  }
  if ($line -match '^\S') {
    $InFiles = $false
    $Cur = $null
    if ($line -match '^([A-Za-z0-9_]+):\s*(.+)$') {
      if ($Matches[1] -eq "version") { $YmlVersion = Unquote-Yaml $Matches[2] }
      if ($Matches[1] -eq "path") { $TopPath = Unquote-Yaml $Matches[2] }
      if ($Matches[1] -eq "sha512") { $TopSha512 = Unquote-Yaml $Matches[2] }
    }
    continue
  }
  if (-not $InFiles) { continue }
  if ($line -match '^\s+-\s+([A-Za-z0-9_]+):\s*(.+)$') {
    $Cur = @{ $Matches[1] = (Unquote-Yaml $Matches[2]) }
    $Files += $Cur
    continue
  }
  if ($Cur -and $line -match '^\s+([A-Za-z0-9_]+):\s*(.+)$') {
    $Cur[$Matches[1]] = Unquote-Yaml $Matches[2]
  }
}

if ($YmlVersion -cne $Version) {
  throw "latest.yml version mismatch: got '$YmlVersion', expected '$Version'"
}
if (-not $TopPath -or -not $TopSha512 -or $Files.Count -eq 0) {
  throw "latest.yml missing required path, sha512, or files entries"
}

function Verify-YmlArtifact([string]$RelName, [string]$ExpectedSha512, [Nullable[long]]$ExpectedSize) {
  if ($RelName -match '\.\.|[/\\]') {
    throw "Unsafe filename in latest.yml: $RelName"
  }
  $Full = Join-Path $Dist $RelName
  if (-not (Test-Path $Full)) {
    throw "Artifact referenced in latest.yml not found: $Full"
  }
  $Item = Get-Item $Full
  if ($null -ne $ExpectedSize -and $Item.Length -ne $ExpectedSize) {
    throw "${RelName}: size mismatch (yml=$ExpectedSize, disk=$($Item.Length))"
  }
  $Sha = [System.Security.Cryptography.SHA512]::Create()
  try {
    $Stream = [System.IO.File]::OpenRead($Full)
    try {
      $ActualSha512 = [Convert]::ToBase64String($Sha.ComputeHash($Stream))
    } finally {
      $Stream.Dispose()
    }
  } finally {
    $Sha.Dispose()
  }
  if ($ActualSha512 -cne $ExpectedSha512) {
    throw "${RelName}: sha512 mismatch (yml=$ExpectedSha512, actual=$ActualSha512)"
  }
}

Verify-YmlArtifact $TopPath $TopSha512 $null
$ExpectedInstallerName = "Wovra-Setup-{0}.exe" -f $Version
$SawInstaller = $false
foreach ($Entry in $Files) {
  if (-not $Entry["url"] -or -not $Entry["sha512"] -or -not $Entry["size"]) {
    throw "Incomplete file entry in latest.yml"
  }
  $EntrySize = [long]$Entry["size"]
  if ($EntrySize -le 0) {
    throw "Invalid size in latest.yml for $($Entry['url']): $($Entry['size'])"
  }
  Verify-YmlArtifact $Entry["url"] $Entry["sha512"] $EntrySize
  if ($Entry["url"] -ceq $ExpectedInstallerName) { $SawInstaller = $true }
}
if (-not $SawInstaller) {
  throw "latest.yml did not reference expected installer: $ExpectedInstallerName"
}
Write-Host ("latest.yml verified: version={0}, {1} artifact(s) matched exact size & SHA-512" -f $YmlVersion, $Files.Count)

# Smoke-test embedded binaries.
& $ResWovrad --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Embedded wovrad.exe --help failed" }
& $ResWovra --help | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Embedded wovra.exe --help failed" }

Write-Host "=== Windows packaging succeeded ==="
Get-Item $Installer, $LatestYml, $ResWovrad, $ResWovra | Format-Table Name, Length, FullName -AutoSize
