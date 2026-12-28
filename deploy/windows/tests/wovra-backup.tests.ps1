<#
    Self-contained tests for the watermark logic in ../wovra-backup.ps1. No Pester, no network:

        pwsh -NoProfile -File deploy/windows/tests/wovra-backup.tests.ps1

    The script's own functions are loaded and run against temporary directories. Only the wovra
    CLI is replaced. On Windows the real ACL code runs too; elsewhere it is stubbed, so a pass on
    macOS or Linux says nothing about ACLs.
#>
Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$source = [System.IO.Path]::GetFullPath([System.IO.Path]::Combine($PSScriptRoot, '..', 'wovra-backup.ps1'))
$tokens = $null
$errors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($source, [ref]$tokens, [ref]$errors)
if ($errors) { throw "syntax errors: $errors" }
foreach ($statement in $ast.EndBlock.Statements) {
    if ($statement -is [System.Management.Automation.Language.FunctionDefinitionAst] -or
        $statement.Extent.Text -match '\A\$(PassphraseVar|ManifestSuffix|ManifestFormat|WatermarkFormat) =') {
        . ([scriptblock]::Create($statement.Extent.Text))
    }
}

if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
    function Assert-OwnerOnly([string]$Path) { [void](Get-PathInfo $Path) }
    function Protect-Path([string]$Path) { Assert-OwnerOnly $Path }
    function Initialize-PrivateDirectory([string]$Path) { [void][System.IO.Directory]::CreateDirectory($Path) }
}

# Stands in for the wovra CLI. A "backup" is random text plus the Home identity.
$HomeEpoch = 7
function Invoke-WovraJson([string[]]$Arguments) {
    if ($Arguments[1] -eq 'create') {
        [System.IO.File]::WriteAllText($Arguments[5], "$([guid]::NewGuid())|home-1|$HomeEpoch")
        return [pscustomobject]@{ sha256 = Get-FileSha256 $Arguments[5] }
    }
    $parts = [System.IO.File]::ReadAllText($Arguments[3]).Split('|')
    return [pscustomobject]@{ ok = $true; old_home_id = $parts[1]; old_home_epoch = [int]$parts[2] }
}

$Passphrase = 'test passphrase'
$root = [System.IO.Path]::Combine([System.IO.Path]::GetTempPath(), "wovra-backup-tests-$([guid]::NewGuid())")
$script:Failures = 0

function Reset-Options {
    $script:ExitCode = 1
    $script:ManifestPath = ''
    $script:InitializeWatermark = $false
    $script:TrustedFloorSeq = [long]0
    $script:TrustedFloorSha256 = ''
    $script:TrustedFloorCheckpointPath = ''
}

function New-Case {
    Reset-Options
    $base = [System.IO.Path]::Combine($root, [guid]::NewGuid().ToString())
    $script:HomeDir = [System.IO.Path]::Combine($base, 'home')
    $script:BackupDir = [System.IO.Path]::Combine($base, 'backups')
    $script:WatermarkDir = [System.IO.Path]::Combine($base, 'watermark')
    $script:Checkpoint = [System.IO.Path]::Combine($base, 'checkpoint.json')
    $script:WatermarkPath = [System.IO.Path]::Combine($WatermarkDir, 'watermark.json')
    [void][System.IO.Directory]::CreateDirectory($HomeDir)
    [System.IO.File]::WriteAllText([System.IO.Path]::Combine($HomeDir, 'home.db'), '')
    Initialize-PrivateDirectory $BackupDir
    Initialize-PrivateDirectory $WatermarkDir
}

# A Home whose backups 41 and 42 exist, with a checkpoint of 42 kept elsewhere. The watermark is lost.
function New-LostWatermarkCase {
    New-Case
    $script:InitializeWatermark = $true
    $script:TrustedFloorSeq = [long]40
    $script:TrustedFloorSha256 = 'a' * 64
    [void](Invoke-Backup $Passphrase)
    Reset-Options
    $script:Last = Invoke-Backup $Passphrase
    [System.IO.File]::Copy($WatermarkPath, $Checkpoint)
    [System.IO.File]::Delete($WatermarkPath)
}

function Remove-Backup42 {
    foreach ($file in [System.IO.Directory]::GetFiles($BackupDir, '*-00000042.*')) { [System.IO.File]::Delete($file) }
}

function Get-Manifest([int]$Sequence) {
    return [System.IO.Directory]::GetFiles($BackupDir, ('*-{0:d8}.wovrabk.manifest.json' -f $Sequence))[0]
}

function Test-Case([string]$Name, [scriptblock]$Body) {
    try { & $Body; Write-Output "ok    $Name" }
    catch { $script:Failures++; Write-Output "FAIL  ${Name}: $($_.Exception.Message)" }
}

function Assert-Equal($Actual, $Expected) {
    if ($Actual -cne $Expected) { throw "expected '$Expected', got '$Actual'" }
}

function Assert-Fails([string]$Pattern, [int]$ExitCode, [scriptblock]$Body) {
    $before = [System.IO.Directory]::GetFiles($BackupDir).Length
    $hadWatermark = [System.IO.File]::Exists($WatermarkPath)
    $script:ExitCode = 1
    $message = $null
    try { [void](& $Body) } catch { $message = $_.Exception.Message }
    if ($null -eq $message) { throw "expected a failure matching '$Pattern'" }
    if ($message -notmatch $Pattern) { throw "expected '$Pattern', got '$message'" }
    Assert-Equal $script:ExitCode $ExitCode
    Assert-Equal ([System.IO.Directory]::GetFiles($BackupDir).Length) $before
    Assert-Equal ([System.IO.File]::Exists($WatermarkPath)) $hadWatermark
}

try {
    Test-Case 'fresh Home needs -InitializeWatermark, then counts 1, 2' {
        New-Case
        Assert-Fails 'no watermark' 1 { Invoke-Backup $Passphrase }
        $script:InitializeWatermark = $true
        Assert-Equal (Invoke-Backup $Passphrase).backup_seq 1
        Assert-Fails 'only for a missing watermark' 1 { Invoke-Backup $Passphrase }
        Reset-Options
        Assert-Equal (Invoke-Backup $Passphrase).backup_seq 2
        Assert-Equal (Invoke-VerifyWatermark $Passphrase).backup_seq 2
    }
    Test-Case 'lost watermark after 42 never restarts at 1' {
        New-LostWatermarkCase
        Assert-Fails 'no watermark' 1 { Invoke-Backup $Passphrase }
        $script:InitializeWatermark = $true
        Assert-Fails 'needs a trusted floor' 1 { Invoke-Backup $Passphrase }
    }
    Test-Case 'recovery from checkpoint 42 resumes at 43' {
        New-LostWatermarkCase
        $script:InitializeWatermark = $true
        $script:TrustedFloorCheckpointPath = $Checkpoint
        Assert-Equal (Invoke-Backup $Passphrase).backup_seq 43
        Reset-Options
        Assert-Equal (Read-Record $WatermarkPath $WatermarkFormat).backup_seq 43
        Assert-Equal (Invoke-VerifyWatermark $Passphrase).backup_seq 43
    }
    Test-Case 'recovery from sequence and hash 42 resumes at 43' {
        New-LostWatermarkCase
        $script:InitializeWatermark = $true
        $script:TrustedFloorSeq = [long]42
        $script:TrustedFloorSha256 = $Last.backup_sha256.ToUpperInvariant()
        Assert-Equal (Invoke-Backup $Passphrase).backup_seq 43
    }
    Test-Case 'floor 42 rejects authentic manifest 41, in audit and in recovery' {
        New-LostWatermarkCase
        $script:TrustedFloorCheckpointPath = $Checkpoint
        Assert-Equal (Invoke-VerifyWatermark $Passphrase).backup_seq 42
        $script:ManifestPath = Get-Manifest 41
        Assert-Fails 'ROLLBACK.*41 is below watermark 42' 3 { Invoke-VerifyWatermark $Passphrase }
        $script:ManifestPath = ''
        Remove-Backup42
        Assert-Fails 'ROLLBACK.*41 is below watermark 42' 3 { Invoke-VerifyWatermark $Passphrase }
        $script:InitializeWatermark = $true
        Assert-Fails 'ROLLBACK.*41 is below watermark 42' 3 { Invoke-Backup $Passphrase }
    }
    Test-Case 'backups newer than the floor are kept: floor 41, newest 42, next 43' {
        New-LostWatermarkCase
        $script:InitializeWatermark = $true
        $script:TrustedFloorSeq = [long]41
        $script:TrustedFloorSha256 = (Read-Record (Get-Manifest 41) $ManifestFormat).backup_sha256
        Assert-Equal (Invoke-Backup $Passphrase).backup_seq 43
    }
    Test-Case 'empty BackupDir with floor 42 resumes at 43' {
        New-LostWatermarkCase
        foreach ($file in [System.IO.Directory]::GetFiles($BackupDir)) { [System.IO.File]::Delete($file) }
        $script:InitializeWatermark = $true
        $script:TrustedFloorCheckpointPath = $Checkpoint
        Assert-Equal (Invoke-Backup $Passphrase).backup_seq 43
    }
    Test-Case 'same sequence with a different hash is a rollback' {
        New-LostWatermarkCase
        $script:InitializeWatermark = $true
        $script:TrustedFloorSeq = [long]42
        $script:TrustedFloorSha256 = 'b' * 64
        Assert-Fails 'ROLLBACK.*different backup' 3 { Invoke-Backup $Passphrase }
    }
    Test-Case 'relabelled manifest 41 -> 99 is not authentic' {
        New-LostWatermarkCase
        $path = Get-Manifest 41
        $text = [System.IO.File]::ReadAllText($path) -replace '("backup_seq":\s*)41', '${1}99'
        [System.IO.File]::WriteAllText($path, $text)
        $script:InitializeWatermark = $true
        $script:TrustedFloorCheckpointPath = $Checkpoint
        Assert-Fails 'not authentic' 1 { Invoke-Backup $Passphrase }
    }
    Test-Case 'Home older than the checkpoint epoch is a rollback' {
        New-LostWatermarkCase
        $script:InitializeWatermark = $true
        $script:TrustedFloorCheckpointPath = $Checkpoint
        $script:HomeEpoch = 6
        try { Assert-Fails 'ROLLBACK.*epoch 6' 3 { Invoke-Backup $Passphrase } }
        finally { $script:HomeEpoch = 7 }
    }
    Test-Case 'incomplete or conflicting floors are refused' {
        New-LostWatermarkCase
        $script:InitializeWatermark = $true
        $script:TrustedFloorSeq = [long]42
        Assert-Fails 'given together' 1 { Invoke-Backup $Passphrase }
        $script:TrustedFloorCheckpointPath = $Checkpoint
        Assert-Fails 'use either' 1 { Invoke-Backup $Passphrase }
        Reset-Options
        $script:TrustedFloorSha256 = 'c' * 64
        Assert-Fails 'given together' 1 { Invoke-VerifyWatermark $Passphrase }
    }
    Test-Case 'a floor cannot override an existing watermark' {
        New-LostWatermarkCase
        [System.IO.File]::Copy($Checkpoint, $WatermarkPath)
        $script:TrustedFloorSeq = [long]41
        $script:TrustedFloorSha256 = 'd' * 64
        Assert-Fails 'only for a missing watermark' 1 { Invoke-VerifyWatermark $Passphrase }
        Assert-Fails 'only for a missing watermark' 1 { Invoke-Backup $Passphrase }
    }
}
finally {
    if ([System.IO.Directory]::Exists($root)) { [System.IO.Directory]::Delete($root, $true) }
}
if ($script:Failures) { Write-Output "$script:Failures failed"; exit 1 }
Write-Output 'all passed'
