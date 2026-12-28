<#
.SYNOPSIS
    Daily encrypted Wovra Home backup with an independent anti-rollback watermark (Windows).

.DESCRIPTION
    Implements ADR-002 section 3.1 (docs/adr-002-unified-core-acp-relay.md): daily encrypted
    backup, verification, and rollback protection based on a trusted latest watermark that is
    independent of the backup target.

    -Mode Backup (default)
      1. wovra backup create, then wovra backup verify (a full decrypt and restore drill).
      2. Publishes <name>.wovrabk and <name>.wovrabk.manifest.json in BackupDir. The manifest is
         authenticated with a key derived from the backup passphrase, so whoever controls the
         offsite copy cannot relabel an old backup as a new one.
      3. Advances watermark.json in WatermarkDir. That directory must be outside BackupDir and
         HomeDir. Do NOT copy it to the offsite target: its independence is the protection.

    -Mode VerifyWatermark
      Checks a manifest and its ciphertext against the local watermark. Run it for audits, and
      ALWAYS before "wovra backup restore" on a copy fetched from offsite. It checks the newest
      manifest in BackupDir, or the one given with -ManifestPath. It never changes the watermark.

    Exit codes: 0 = OK, 1 = failure, 3 = rollback detected.

    BackupDir, WatermarkDir and every file written are restricted to the SID of the account
    running the script: that account owns them, inheritance is off, and there is no other ACE.
    An offsite sync job must therefore run as the same account.

    FIRST RUN: pass -InitializeWatermark once. Without a trusted floor (below) this only works
    while BackupDir holds no backups, and numbering starts at 1.

    LOST WATERMARK: numbering never restarts while backups exist. Give the script a trusted floor,
    meaning the newest backup you can prove from a source independent of the backup target:

      -TrustedFloorCheckpointPath <file>    an independent copy of watermark.json, or
      -TrustedFloorSeq <N> -TrustedFloorSha256 <hex>    as printed by an earlier Backup run

      1. -Mode VerifyWatermark with the floor checks a backup without changing the watermark.
         Use this on a replacement PC before "wovra backup restore".
      2. -Mode Backup -InitializeWatermark with the floor recovers. The newest manifest in
         BackupDir must be authentic and at or above the floor; the next backup is numbered after
         it. If those backups are really gone, use a new, empty BackupDir: numbering then resumes
         after the floor.

    So keep a copy of watermark.json (or the printed values) somewhere independent of both this
    PC and the backup target, and refresh it regularly. A floor is only as recent as that copy.

.NOTES
    TASK SCHEDULER: UNATTENDED DAILY RUN, NO INTERACTIVE LOGIN

    Use the same Windows account that runs Wovra Home. It needs "Log on as a batch job".

    1. As that account, create a passphrase file only it can read (never pass the passphrase on
       a command line). The script refuses a file with any wider permission:

         $f = "$env:LOCALAPPDATA\Wovra\backup.passphrase"
         [IO.File]::WriteAllText($f, '')
         icacls $f /inheritance:r /grant:r "*$([Security.Principal.WindowsIdentity]::GetCurrent().User.Value):F"
         notepad $f

       Keep another copy of the passphrase off this PC. Without it no backup can be restored.

    2. From an elevated PowerShell, register the task (adjust the account and paths):

         $user    = 'WOVRA-PC\wovra'
         $script  = 'C:\Program Files\Wovra\deploy\wovra-backup.ps1'
         $options = '-WovraExe "C:\Program Files\Wovra\wovra.exe" -HomeDir "D:\Wovra\home"' +
                    ' -BackupDir "E:\WovraBackups" -WatermarkDir "D:\Wovra\backup-watermark"' +
                    ' -PassphraseFile "C:\Users\wovra\AppData\Local\Wovra\backup.passphrase"'
         $action = New-ScheduledTaskAction -Execute 'powershell.exe' -Argument `
             "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File `"$script`" $options"
         $trigger   = New-ScheduledTaskTrigger -Daily -At 03:15 -RandomDelay (New-TimeSpan -Minutes 15)
         $principal = New-ScheduledTaskPrincipal -UserId $user -LogonType S4U -RunLevel Limited
         $settings  = New-ScheduledTaskSettingsSet -StartWhenAvailable -MultipleInstances IgnoreNew `
             -ExecutionTimeLimit (New-TimeSpan -Hours 2)
         Register-ScheduledTask -TaskName 'Wovra Daily Backup' -Action $action -Trigger $trigger `
             -Principal $principal -Settings $settings

       S4U runs without a logged-on user and stores no password, but has no network credentials.
       If BackupDir is a network share, use -LogonType Password and give Register-ScheduledTask
       -User and -Password instead of -Principal.

    3. Run the script once by hand with the same options plus -InitializeWatermark. Do not put
       that switch in the task.

    4. Test it: Start-ScheduledTask 'Wovra Daily Backup', then check that
       (Get-ScheduledTaskInfo 'Wovra Daily Backup').LastTaskResult is 0.

    Requires Windows PowerShell 5.1 with .NET Framework 4.7.2+, or PowerShell 7+.
    Keep this file ASCII: Windows PowerShell 5.1 reads scripts without a BOM as ANSI.
#>
[CmdletBinding()]
param(
    [ValidateSet('Backup', 'VerifyWatermark')]
    [string]$Mode = 'Backup',
    [string]$WovraExe = $(if ($env:WOVRA_BIN) { $env:WOVRA_BIN } else { 'wovra.exe' }),
    [string]$HomeDir = $env:WOVRA_HOME_DIR,
    [string]$BackupDir = $env:WOVRA_BACKUP_DIR,
    [string]$WatermarkDir = $env:WOVRA_WATERMARK_DIR,
    # Optional when WOVRA_BACKUP_PASSPHRASE is already set in the environment.
    [string]$PassphraseFile = $env:WOVRA_BACKUP_PASSPHRASE_FILE,
    # VerifyWatermark only: the manifest to check. Its backup file must be in the same directory.
    [string]$ManifestPath,
    # Backup only: create the missing watermark (first run, or recovery with a trusted floor).
    [switch]$InitializeWatermark,
    # Trusted floor for a lost watermark. See LOST WATERMARK above.
    [long]$TrustedFloorSeq,
    [string]$TrustedFloorSha256,
    [string]$TrustedFloorCheckpointPath
)

Set-StrictMode -Version 2
$ErrorActionPreference = 'Stop'

$PassphraseVar = 'WOVRA_BACKUP_PASSPHRASE'
$ManifestSuffix = '.manifest.json'
$ManifestFormat = 'wovra-backup-manifest-v1'
$WatermarkFormat = 'wovra-backup-watermark-v1'
$script:ExitCode = 1

function Stop-Rollback([string]$Message) {
    $script:ExitCode = 3
    throw "ROLLBACK DETECTED: $Message"
}

# --- Paths -------------------------------------------------------------------------------------

function Resolve-SafePath([string]$Path, [string]$Name) {
    if ([string]::IsNullOrEmpty($Path)) { throw "$Name is required" }
    # Verbatim, relative and 8.3 short paths could hide that two directories overlap.
    if ($Path -match '^\\\\[?.]\\' -or $Path -match '~\d' -or
        -not ($Path -match '^[A-Za-z]:[\\/]' -or $Path -match '^\\\\[^\\]')) {
        throw "$Name must be a plain absolute path: $Path"
    }
    $full = [System.IO.Path]::GetFullPath($Path)
    if ($full.Length -gt [System.IO.Path]::GetPathRoot($full).Length) { $full = $full.TrimEnd('\', '/') }
    Assert-NoReparsePoint $full
    return $full
}

function Assert-NoReparsePoint([string]$Path) {
    $current = $Path
    while ($current) {
        if ([System.IO.Directory]::Exists($current) -or [System.IO.File]::Exists($current)) {
            $attributes = [System.IO.File]::GetAttributes($current)
            if (($attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "refusing a path through a junction, symlink or cloud placeholder: $current"
            }
        }
        $current = [System.IO.Path]::GetDirectoryName($current)
    }
}

function Assert-Disjoint([string]$A, [string]$NameA, [string]$B, [string]$NameB) {
    $separator = [string][System.IO.Path]::DirectorySeparatorChar
    $a1 = $A.TrimEnd('\', '/') + $separator
    $b1 = $B.TrimEnd('\', '/') + $separator
    $ignoreCase = [System.StringComparison]::OrdinalIgnoreCase
    if ($a1.StartsWith($b1, $ignoreCase) -or $b1.StartsWith($a1, $ignoreCase)) {
        throw "$NameA ($A) and $NameB ($B) must not contain each other"
    }
}

# --- Owner-only access control (pure .NET BCL; no Get-Acl/Set-Acl) -------------------------------

function Get-CurrentSid {
    if ([System.Environment]::OSVersion.Platform -ne [System.PlatformID]::Win32NT) {
        throw 'this script enforces Windows ACLs and only runs on Windows'
    }
    return [System.Security.Principal.WindowsIdentity]::GetCurrent().User
}

# PowerShell 7 (.NET) offers these as FileSystemAclExtensions; .NET Framework has the same
# operations as instance methods.
function Get-AclExtensions { return ('System.IO.FileSystemAclExtensions' -as [type]) }

function Get-PathInfo([string]$Path) {
    if ([System.IO.Directory]::Exists($Path)) { return [System.IO.DirectoryInfo]::new($Path) }
    if ([System.IO.File]::Exists($Path)) { return [System.IO.FileInfo]::new($Path) }
    throw "not found: $Path"
}

function Read-PathSecurity($Info) {
    $sections = [System.Security.AccessControl.AccessControlSections]'Access, Owner'
    $extensions = Get-AclExtensions
    if ($extensions) { return $extensions::GetAccessControl($Info, $sections) }
    return $Info.GetAccessControl($sections)
}

function New-OwnerOnlySecurity([bool]$IsDirectory, $Sid) {
    $inherit = [System.Security.AccessControl.InheritanceFlags]::None
    $security = [System.Security.AccessControl.FileSecurity]::new()
    if ($IsDirectory) {
        $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
        $security = [System.Security.AccessControl.DirectorySecurity]::new()
    }
    $security.SetAccessRuleProtection($true, $false)
    $security.AddAccessRule([System.Security.AccessControl.FileSystemAccessRule]::new(
            $Sid,
            [System.Security.AccessControl.FileSystemRights]::FullControl,
            $inherit,
            [System.Security.AccessControl.PropagationFlags]::None,
            [System.Security.AccessControl.AccessControlType]::Allow))
    return $security
}

function Assert-OwnerOnly([string]$Path) {
    $sidType = [System.Security.Principal.SecurityIdentifier]
    $sid = Get-CurrentSid
    $security = Read-PathSecurity (Get-PathInfo $Path)
    $owner = $security.GetOwner($sidType)
    if ($owner -ne $sid) { throw "unsafe ACL on ${Path}: owned by $owner, expected $sid" }
    if (-not $security.AreAccessRulesProtected) { throw "unsafe ACL on ${Path}: inheritance is enabled" }
    $full = [System.Security.AccessControl.FileSystemRights]::FullControl
    $granted = $false
    foreach ($rule in $security.GetAccessRules($true, $true, $sidType)) {
        if ($rule.IdentityReference -ne $sid -or
            $rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
            throw "unsafe ACL on ${Path}: unexpected entry for $($rule.IdentityReference)"
        }
        if (($rule.FileSystemRights -band $full) -eq $full) { $granted = $true }
    }
    if (-not $granted) { throw "unsafe ACL on ${Path}: $sid lacks FullControl" }
}

function Protect-Path([string]$Path) {
    $administrators = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $sid = Get-CurrentSid
    $info = Get-PathInfo $Path
    $security = New-OwnerOnlySecurity ($info -is [System.IO.DirectoryInfo]) $sid
    $owner = (Read-PathSecurity $info).GetOwner([System.Security.Principal.SecurityIdentifier])
    if ($owner -eq $administrators) {
        # Windows makes Administrators the owner of what an elevated administrator creates.
        $security.SetOwner($sid)
    }
    elseif ($owner -ne $sid) {
        throw "refusing to change the ACL of $Path, which is owned by $owner"
    }
    $extensions = Get-AclExtensions
    if ($extensions) { $extensions::SetAccessControl($info, $security) }
    else { $info.SetAccessControl($security) }
    Assert-OwnerOnly $Path
}

function Initialize-PrivateDirectory([string]$Path) {
    if (-not [System.IO.Directory]::Exists($Path)) {
        # The DACL is part of the creation call, so the directory is never open to others.
        $sid = Get-CurrentSid
        $security = New-OwnerOnlySecurity $true $sid
        $security.SetOwner($sid)
        $info = [System.IO.DirectoryInfo]::new($Path)
        $extensions = Get-AclExtensions
        if ($extensions) { $extensions::Create($info, $security) }
        else { $info.Create($security) }
    }
    Protect-Path $Path
}

# --- Files, hashes and records -------------------------------------------------------------------

function ConvertTo-Hex([byte[]]$Bytes) {
    return [System.BitConverter]::ToString($Bytes).Replace('-', '').ToLowerInvariant()
}

function Get-FileSha256([string]$Path) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stream = [System.IO.File]::OpenRead($Path)
    try { return ConvertTo-Hex $sha.ComputeHash($stream) }
    finally { $stream.Dispose(); $sha.Dispose() }
}

# Flushes to disk, then swaps into place. The directory is already owner-only.
function Write-JsonAtomic([string]$Path, $Record) {
    $bytes = [System.Text.UTF8Encoding]::new($false).GetBytes((ConvertTo-Json -InputObject $Record) + "`n")
    $temporary = "$Path.tmp"
    $stream = [System.IO.File]::Create($temporary)
    try { $stream.Write($bytes, 0, $bytes.Length); $stream.Flush($true) }
    finally { $stream.Dispose() }
    Protect-Path $temporary
    if ([System.IO.File]::Exists($Path)) {
        [System.IO.File]::Replace($temporary, $Path, [System.Management.Automation.Language.NullString]::Value)
    }
    else { [System.IO.File]::Move($temporary, $Path) }
    Protect-Path $Path
}

function Read-Record([string]$Path, [string]$Format) {
    $record = ConvertFrom-Json -InputObject ([System.IO.File]::ReadAllText($Path))
    # PowerShell 7 turns ISO timestamps into DateTime; 5.1 keeps the string.
    if ($record.created_at_utc -is [datetime]) {
        $record.created_at_utc = Format-Utc $record.created_at_utc
    }
    $integers = @($record.backup_seq, $record.home_epoch | Where-Object { $_ -is [int] -or $_ -is [long] })
    if ($record.format -cne $Format -or $integers.Count -ne 2 -or
        $record.backup_seq -lt 1 -or $record.home_epoch -lt 0 -or
        $record.home_id -cnotmatch '\A[\x21-\x7e]{1,128}\z' -or
        $record.backup_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or
        $record.created_at_utc -cnotmatch '\A\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{3}Z\z') {
        throw "invalid record: $Path"
    }
    return $record
}

function Format-Utc([datetime]$Time) {
    return $Time.ToUniversalTime().ToString("yyyy-MM-dd'T'HH:mm:ss.fff'Z'",
        [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-ManifestMac($Record, [string]$Passphrase) {
    $utf8 = [System.Text.UTF8Encoding]::new($false)
    # Same PBKDF2 cost as the backup itself, so the MAC is no easier to guess against.
    $kdf = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
        $Passphrase, $utf8.GetBytes("$ManifestFormat/$($Record.home_id)"), 100000,
        [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try { $key = $kdf.GetBytes(32) } finally { $kdf.Dispose() }
    $message = @($Record.format, $Record.backup_seq, $Record.home_id, $Record.home_epoch,
        $Record.backup_sha256, $Record.created_at_utc, $Record.backup_file) -join "`n"
    $hmac = [System.Security.Cryptography.HMACSHA256]::new($key)
    try { return ConvertTo-Hex $hmac.ComputeHash($utf8.GetBytes($message)) } finally { $hmac.Dispose() }
}

function Invoke-WovraJson([string[]]$Arguments) {
    $output = & $WovraExe @Arguments
    if ($LASTEXITCODE -ne 0) { throw "wovra $($Arguments[0..1] -join ' ') failed with exit code $LASTEXITCODE" }
    return ConvertFrom-Json -InputObject ($output -join "`n")
}

# Decrypts the backup and returns the identity stored inside it.
function Test-Backup([string]$Path) {
    $summary = Invoke-WovraJson @('backup', 'verify', '--backup', $Path, '--passphrase-env', $PassphraseVar)
    # The CLI exits 0 even when objects are missing or tampered with.
    if ($summary.ok -isnot [bool] -or -not $summary.ok) { throw "backup verification failed: $Path" }
    if (-not $summary.old_home_id -or $null -eq $summary.old_home_epoch) {
        throw "backup has no Home identity: $Path"
    }
    return $summary
}

# --- Watermark floor -----------------------------------------------------------------------------

# Returns the floor given on the command line, or nothing. A floor given as sequence and hash does
# not know its Home, so those fields are null.
function Get-TrustedFloor {
    $hasPair = $TrustedFloorSeq -ne 0 -or $TrustedFloorSha256
    if ($TrustedFloorCheckpointPath) {
        if ($hasPair) { throw 'use either -TrustedFloorCheckpointPath or -TrustedFloorSeq with -TrustedFloorSha256' }
        return Read-Record $TrustedFloorCheckpointPath $WatermarkFormat
    }
    if (-not $hasPair) { return $null }
    if ($TrustedFloorSeq -lt 1 -or $TrustedFloorSha256 -notmatch '\A[0-9a-fA-F]{64}\z') {
        throw '-TrustedFloorSeq (1 or more) and -TrustedFloorSha256 (64 hex digits) must be given together'
    }
    return [pscustomobject]@{
        backup_seq = $TrustedFloorSeq; backup_sha256 = $TrustedFloorSha256.ToLowerInvariant()
        home_id = $null; home_epoch = $null; created_at_utc = $null
    }
}

# The local watermark, or the trusted floor if the watermark is lost. Never both: a floor must not
# be able to override a watermark that is still there.
function Get-Floor {
    $trusted = Get-TrustedFloor
    if ([System.IO.File]::Exists($WatermarkPath)) {
        if ($trusted -or $InitializeWatermark) {
            throw "$WatermarkPath exists; -InitializeWatermark and -TrustedFloor* are only for a missing watermark"
        }
        return Read-Record $WatermarkPath $WatermarkFormat
    }
    return $trusted
}

function Find-NewestManifest([string]$Directory) {
    $newest = $null
    $newestPath = $null
    foreach ($file in [System.IO.Directory]::GetFiles($Directory, "*$ManifestSuffix")) {
        $candidate = Read-Record $file $ManifestFormat
        if (-not $newest -or $candidate.backup_seq -gt $newest.backup_seq -or
            ($candidate.backup_seq -eq $newest.backup_seq -and
            [string]::CompareOrdinal($candidate.created_at_utc, $newest.created_at_utc) -gt 0)) {
            $newest = $candidate
            $newestPath = $file
        }
    }
    return $newestPath
}

# Returns the manifest if it is authentic and not older than the floor.
function Read-ManifestAboveFloor([string]$Path, $Floor, [string]$Passphrase) {
    $manifest = Read-Record $Path $ManifestFormat
    if ($manifest.mac -cne (Get-ManifestMac $manifest $Passphrase)) {
        throw "manifest is not authentic, or the passphrase is wrong: $Path"
    }
    if ($null -ne $Floor.home_id -and $manifest.home_id -cne $Floor.home_id) {
        throw "manifest belongs to Home $($manifest.home_id), expected $($Floor.home_id)"
    }
    if ($manifest.backup_seq -lt $Floor.backup_seq) {
        Stop-Rollback "manifest backup_seq $($manifest.backup_seq) is below watermark $($Floor.backup_seq)"
    }
    if ($null -ne $Floor.home_epoch -and $manifest.home_epoch -lt $Floor.home_epoch) {
        Stop-Rollback "manifest home_epoch $($manifest.home_epoch) is below watermark $($Floor.home_epoch)"
    }
    if ($manifest.backup_seq -eq $Floor.backup_seq -and
        ($manifest.backup_sha256 -cne $Floor.backup_sha256 -or
        ($null -ne $Floor.home_epoch -and $manifest.home_epoch -ne $Floor.home_epoch) -or
        ($null -ne $Floor.created_at_utc -and $manifest.created_at_utc -cne $Floor.created_at_utc))) {
        Stop-Rollback "manifest backup_seq $($manifest.backup_seq) describes a different backup than the watermark"
    }
    return $manifest
}

# Checks that the ciphertext next to a manifest is the one it describes. Returns its path.
function Confirm-ManifestBackup([string]$Path, $Manifest) {
    if ($Manifest.backup_file -cnotmatch '\Ahome-[0-9TZ]+-\d+\.wovrabk\z') { throw 'invalid backup_file in manifest' }
    $backup = [System.IO.Path]::Combine([System.IO.Path]::GetDirectoryName($Path), $Manifest.backup_file)
    if ((Get-FileSha256 $backup) -cne $Manifest.backup_sha256) { throw "backup does not match its manifest: $backup" }
    $identity = Test-Backup $backup
    if ($identity.old_home_id -cne $Manifest.home_id -or $identity.old_home_epoch -ne $Manifest.home_epoch) {
        throw "backup content does not match its manifest: $backup"
    }
    return $backup
}

# The record the next backup must follow, or nothing for a fresh Home.
function Get-BackupBaseline([string]$Passphrase) {
    $floor = Get-Floor
    if ([System.IO.File]::Exists($WatermarkPath)) { return $floor }
    if (-not $InitializeWatermark) {
        throw "no watermark at $WatermarkPath; see FIRST RUN and LOST WATERMARK in this script's help"
    }
    $hasBackups = [System.IO.Directory]::GetFiles($BackupDir, '*.wovrabk*').Length -gt 0
    if (-not $floor) {
        if ($hasBackups) {
            throw "$BackupDir already holds backups; recovering the watermark needs a trusted floor (-TrustedFloor*)"
        }
        return $null
    }
    if (-not $hasBackups) { return $floor }
    $path = Find-NewestManifest $BackupDir
    if (-not $path) { throw "$BackupDir holds backups but no manifest; use an empty BackupDir" }
    $manifest = Read-ManifestAboveFloor $path $floor $Passphrase
    [void](Confirm-ManifestBackup $path $manifest)
    return $manifest
}

# --- Modes ---------------------------------------------------------------------------------------

function Invoke-Backup([string]$Passphrase) {
    # Opening a missing Home would create an empty one.
    if (-not [System.IO.File]::Exists([System.IO.Path]::Combine($HomeDir, 'home.db'))) {
        throw "no Wovra Home in $HomeDir"
    }
    $watermark = Get-BackupBaseline $Passphrase

    $now = [datetime]::UtcNow
    $sequence = [long]1
    if ($watermark) { $sequence = [long]$watermark.backup_seq + 1 }
    $name = 'home-{0}-{1:d8}.wovrabk' -f $now.ToString('yyyyMMddTHHmmssZ',
        [System.Globalization.CultureInfo]::InvariantCulture), $sequence
    $final = [System.IO.Path]::Combine($BackupDir, $name)
    $partial = "$final.partial"
    try {
        $created = Invoke-WovraJson @('backup', 'create', '--home-dir', $HomeDir, '--out', $partial,
            '--passphrase-env', $PassphraseVar)
        Protect-Path $partial
        $identity = Test-Backup $partial
        $sha256 = Get-FileSha256 $partial
        if ($created.sha256 -cne $sha256) { throw 'backup changed on disk after it was created' }
        if ($watermark) {
            if ($null -ne $watermark.home_id -and $identity.old_home_id -cne $watermark.home_id) {
                throw ("HomeDir is Home $($identity.old_home_id) but the watermark belongs to " +
                    "$($watermark.home_id); use a separate BackupDir and WatermarkDir for each Home")
            }
            if ($null -ne $watermark.home_epoch -and $identity.old_home_epoch -lt $watermark.home_epoch) {
                Stop-Rollback ("local Home is at epoch $($identity.old_home_epoch), " +
                    "below watermark epoch $($watermark.home_epoch)")
            }
        }
        [System.IO.File]::Move($partial, $final)
    }
    finally {
        if ([System.IO.File]::Exists($partial)) { [System.IO.File]::Delete($partial) }
    }

    $manifest = [ordered]@{
        format         = $ManifestFormat
        backup_seq     = $sequence
        home_id        = $identity.old_home_id
        home_epoch     = $identity.old_home_epoch
        backup_sha256  = $sha256
        created_at_utc = Format-Utc $now
        backup_file    = $name
    }
    $manifest['mac'] = Get-ManifestMac $manifest $Passphrase
    Write-JsonAtomic "$final$ManifestSuffix" $manifest
    # Last on purpose: a crash before this line leaves the watermark behind the newest backup,
    # never ahead of it, so it cannot cause a false rollback alarm.
    Write-JsonAtomic $WatermarkPath ([ordered]@{
            format         = $WatermarkFormat
            backup_seq     = $sequence
            home_id        = $manifest.home_id
            home_epoch     = $manifest.home_epoch
            backup_sha256  = $sha256
            created_at_utc = $manifest.created_at_utc
        })
    return [ordered]@{ ok = $true; mode = 'Backup'; backup = $final; backup_seq = $sequence; backup_sha256 = $sha256 }
}

function Invoke-VerifyWatermark([string]$Passphrase) {
    $floor = Get-Floor
    if (-not $floor) { throw "no watermark at $WatermarkPath; see LOST WATERMARK in this script's help" }
    $path = $ManifestPath
    if (-not $path) {
        $path = Find-NewestManifest $BackupDir
        if (-not $path) { Stop-Rollback "no manifest in $BackupDir, expected backup_seq $($floor.backup_seq)" }
    }
    $manifest = Read-ManifestAboveFloor $path $floor $Passphrase
    $backup = Confirm-ManifestBackup $path $manifest
    return [ordered]@{
        ok = $true; mode = 'VerifyWatermark'; backup = $backup
        backup_seq = $manifest.backup_seq; watermark_seq = $floor.backup_seq
    }
}

# --- Main ----------------------------------------------------------------------------------------

$lock = $null
$saved = @{}
foreach ($name in $PassphraseVar, 'TEMP', 'TMP') { $saved[$name] = [System.Environment]::GetEnvironmentVariable($name) }
$temporaryDir = $null
try {
    if (-not $WatermarkDir -and $env:LOCALAPPDATA) {
        $WatermarkDir = [System.IO.Path]::Combine($env:LOCALAPPDATA, 'Wovra', 'backup-watermark')
    }
    $WatermarkDir = Resolve-SafePath $WatermarkDir 'WatermarkDir'
    $WatermarkPath = [System.IO.Path]::Combine($WatermarkDir, 'watermark.json')
    if ($TrustedFloorCheckpointPath) {
        $TrustedFloorCheckpointPath = Resolve-SafePath $TrustedFloorCheckpointPath 'TrustedFloorCheckpointPath'
    }
    if ($Mode -eq 'Backup') {
        $HomeDir = Resolve-SafePath $HomeDir 'HomeDir'
        $BackupDir = Resolve-SafePath $BackupDir 'BackupDir'
        Assert-Disjoint $WatermarkDir 'WatermarkDir' $BackupDir 'BackupDir'
        Assert-Disjoint $WatermarkDir 'WatermarkDir' $HomeDir 'HomeDir'
        Assert-Disjoint $BackupDir 'BackupDir' $HomeDir 'HomeDir'
        Initialize-PrivateDirectory $BackupDir
        Initialize-PrivateDirectory $WatermarkDir
    }
    else {
        if ($ManifestPath) {
            $ManifestPath = Resolve-SafePath $ManifestPath 'ManifestPath'
            $source = [System.IO.Path]::GetDirectoryName($ManifestPath)
        }
        else {
            $BackupDir = Resolve-SafePath $BackupDir 'BackupDir'
            $source = $BackupDir
        }
        Assert-Disjoint $WatermarkDir 'WatermarkDir' $source 'the backup directory'
        if ($InitializeWatermark) { throw '-InitializeWatermark is only for -Mode Backup' }
        # A replacement PC has no watermark directory yet. Otherwise an audit reports a directory
        # others could have edited instead of repairing it.
        if (-not [System.IO.Directory]::Exists($WatermarkDir) -and
            ($TrustedFloorCheckpointPath -or $TrustedFloorSeq)) {
            Initialize-PrivateDirectory $WatermarkDir
        }
        Assert-OwnerOnly $WatermarkDir
    }
    if ($TrustedFloorCheckpointPath) {
        # A checkpoint stored with the backups could be rolled back together with them.
        $source = $(if ($Mode -eq 'Backup') { $BackupDir } else { $source })
        Assert-Disjoint $TrustedFloorCheckpointPath 'TrustedFloorCheckpointPath' $source 'the backup directory'
    }
    if ([System.IO.File]::Exists($WatermarkPath)) { Assert-OwnerOnly $WatermarkPath }

    # One run at a time. Windows releases the handle even if the process is killed.
    $lock = [System.IO.File]::Open([System.IO.Path]::Combine($WatermarkDir, 'backup.lock'),
        [System.IO.FileMode]::OpenOrCreate, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)

    if ($PassphraseFile) {
        $PassphraseFile = Resolve-SafePath $PassphraseFile 'PassphraseFile'
        Assert-OwnerOnly $PassphraseFile
        $passphrase = [System.IO.File]::ReadAllText($PassphraseFile).TrimEnd("`r", "`n")
        [System.Environment]::SetEnvironmentVariable($PassphraseVar, $passphrase)
    }
    else { $passphrase = $saved[$PassphraseVar] }
    if ([string]::IsNullOrEmpty($passphrase)) { throw "set -PassphraseFile or $PassphraseVar" }

    # wovra unpacks a plaintext database snapshot in its temp directory: keep it private, and
    # remove what a killed run may have left behind.
    $temporaryDir = [System.IO.Path]::Combine($WatermarkDir, 'tmp')
    Assert-NoReparsePoint $temporaryDir
    if ([System.IO.Directory]::Exists($temporaryDir)) { [System.IO.Directory]::Delete($temporaryDir, $true) }
    Initialize-PrivateDirectory $temporaryDir
    foreach ($name in 'TEMP', 'TMP') { [System.Environment]::SetEnvironmentVariable($name, $temporaryDir) }

    if ($Mode -eq 'Backup') { $result = Invoke-Backup $passphrase }
    else { $result = Invoke-VerifyWatermark $passphrase }
    ConvertTo-Json -InputObject $result
    $script:ExitCode = 0
}
catch {
    [System.Console]::Error.WriteLine("wovra-backup: $($_.Exception.Message)")
}
finally {
    foreach ($name in $saved.Keys) { [System.Environment]::SetEnvironmentVariable($name, $saved[$name]) }
    if ($lock) {
        # Only the lock holder may clean up.
        try {
            if ($temporaryDir -and [System.IO.Directory]::Exists($temporaryDir)) {
                [System.IO.Directory]::Delete($temporaryDir, $true)
            }
        }
        catch {
            [System.Console]::Error.WriteLine("wovra-backup: could not remove ${temporaryDir}: $($_.Exception.Message)")
            $script:ExitCode = [Math]::Max($script:ExitCode, 1)
        }
        $lock.Dispose()
    }
}
exit $script:ExitCode
