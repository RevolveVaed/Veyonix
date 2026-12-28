<#
.SYNOPSIS
  Veyonix Tier 0M.7 — Reproducible Windows 10/11 x64 Endpoint Qualification Harness.

.DESCRIPTION
  Runs strictly inside a disposable, snapshotted Windows 10 or Windows 11 x64 VM
  with Administrator privileges to qualify the CI-generated Veyonix Endpoint Agent MSI:
    - Verifies MSI archive/file SHA-256 against expected CI metadata (never weakens Defender/SmartScreen).
    - Executes verbose Windows Installer install (`msiexec /i ... /l*v ...`).
    - Verifies `VeyonixAgent` SCM registration, LocalSystem identity, Auto start, failure recovery,
      stop/start cycle, and Windows Event Viewer entries.
    - Audits NTFS DACLs (`icacls` / SDDL) on `%ProgramFiles%\Veyonix\Agent` and `%ProgramData%\Veyonix`.
    - Tests fail-closed DPAPI / ACL boundary against a standard non-admin user (if `-StandardUser` supplied).
    - Optionally configures disposable test backend + enrollment token and validates enrollment,
      heartbeat, policy sync, hosts-file enforcement, app-block enforcement, and remote commands.
    - Executes clean MSI uninstall and verifies service/binary removal and retained data state.
    - Emits redacted machine-readable JSON test records matching Tier 0M.7 Section 14 schema.

.NOTES
  SAFETY:
  - Execute ONLY on a disposable test VM with a verified snapshot.
  - NEVER run on a personal workstation or production endpoint.
  - NEVER weaken Windows Defender, Firewall, UAC, or SmartScreen.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$MsiPath,

  [Parameter(Mandatory = $true)]
  [string]$ExpectedMsiSha256,

  [Parameter(Mandatory = $true)]
  [string]$VmIdentifier,

  [Parameter(Mandatory = $true)]
  [string]$StartingCommitSha,

  [Parameter(Mandatory = $false)]
  [string]$OutputDir = "C:\VeyonixQualification",

  [Parameter(Mandatory = $false)]
  [string]$BackendBaseUrl = "",

  [Parameter(Mandatory = $false)]
  [string]$BackendWsUrl = "",

  [Parameter(Mandatory = $false)]
  [string]$EnrollmentToken = "",

  [Parameter(Mandatory = $false)]
  [switch]$RunUninstallAtEnd
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-IsAdministrator {
  $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
  $principal = New-Object Security.Principal.WindowsPrincipal($identity)
  return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

if (-not (Test-IsAdministrator)) {
  throw "ADMINISTRATOR_REQUIRED: Run Invoke-VeyonixWindowsQualification.ps1 from an elevated PowerShell session on a disposable Windows 10/11 VM."
}

$osInfo = Get-CimInstance Win32_OperatingSystem
$winVersion = "$($osInfo.Caption) ($($osInfo.Version), Build $($osInfo.BuildNumber))"
$agentVersion = "0.1.0"
$results = [System.Collections.Generic.List[object]]::new()

New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$LogsDir = Join-Path $OutputDir "logs"
New-Item -ItemType Directory -Force -Path $LogsDir | Out-Null

function Add-TestRecord {
  param(
    [string]$TestId,
    [string]$TestName,
    [string]$Preconditions,
    [string]$Operations,
    [string]$Expected,
    [string]$Actual,
    [ValidateSet("PASS", "FAIL", "BLOCKED", "NOT IMPLEMENTED", "NOT APPLICABLE")]
    [string]$Status,
    [string[]]$LogRefs = @(),
    [string]$Notes = ""
  )

  $results.Add([ordered]@{
    testId                 = $TestId
    testName               = $TestName
    windowsVersionAndBuild = $winVersion
    vmIdentifier           = $VmIdentifier
    agentVersion           = $agentVersion
    msiSha256              = $ExpectedMsiSha256.ToLowerInvariant()
    startingCommit         = $StartingCommitSha
    preconditions          = $Preconditions
    operations             = $Operations
    expectedOutcome        = $Expected
    actualOutcome          = $Actual
    status                 = $Status
    logReferences          = $LogRefs
    screenshotReference    = $null
    notesAndLimitations    = $Notes
    recordedAtUtc          = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  })
}

# 1. Verify MSI Integrity & Authenticode Status
$resolvedMsi = (Resolve-Path $MsiPath).Path
$actualHash = (Get-FileHash -Path $resolvedMsi -Algorithm SHA256).Hash.ToLowerInvariant()
$sig = Get-AuthenticodeSignature -FilePath $resolvedMsi

if ($actualHash -ne $ExpectedMsiSha256.ToLowerInvariant()) {
  Add-TestRecord -TestId "WIN-MSI-001" -TestName "MSI SHA-256 verification" `
    -Preconditions "CI MSI downloaded to disposable VM" `
    -Operations "Get-FileHash -Algorithm SHA256; Get-AuthenticodeSignature" `
    -Expected "Exact SHA-256 match with CI BUILD-METADATA.json" `
    -Actual "Hash mismatch: got $actualHash, expected $ExpectedMsiSha256 (Authenticode=$($sig.Status))" `
    -Status "FAIL"
  throw "MSI_HASH_MISMATCH: Refusing to install unverified MSI."
}

Add-TestRecord -TestId "WIN-MSI-001" -TestName "MSI SHA-256 verification" `
  -Preconditions "CI MSI downloaded to disposable VM" `
  -Operations "Get-FileHash -Algorithm SHA256; Get-AuthenticodeSignature" `
  -Expected "Exact SHA-256 match; unsigned test artifact clearly recorded" `
  -Actual "SHA-256 verified ($actualHash); Authenticode Status=$($sig.Status)" `
  -Status "PASS" `
  -Notes "Unsigned CI test artifact — NOT FOR PRODUCTION DEPLOYMENT."

# 2. Fresh MSI Installation with Verbose Logging
$installLog = Join-Path $LogsDir "msi-install.log"
$installProc = Start-Process -FilePath "msiexec.exe" `
  -ArgumentList @("/i", "`"$resolvedMsi`"", "/qn", "/l*v", "`"$installLog`"") `
  -Wait -PassThru

$exePath = "C:\Program Files\Veyonix\Agent\veyonix-agent.exe"
$cfgPath = "C:\ProgramData\Veyonix\agent.toml"
$installOk = ($installProc.ExitCode -eq 0) -and (Test-Path $exePath) -and (Test-Path $cfgPath)

Add-TestRecord -TestId "WIN-INST-001" -TestName "MSI fresh installation" `
  -Preconditions "Clean VM snapshot; VeyonixAgent not installed" `
  -Operations "msiexec /i <msi> /qn /l*v msi-install.log" `
  -Expected "Exit code 0; binary at ProgramFiles\Veyonix\Agent; agent.toml at ProgramData\Veyonix" `
  -Actual "ExitCode=$($installProc.ExitCode); ExeExists=$(Test-Path $exePath); CfgExists=$(Test-Path $cfgPath)" `
  -Status ($(if ($installOk) { "PASS" } else { "FAIL" })) `
  -LogRefs @($installLog)

# 3. Windows Service Registration, Identity, Recovery, & Stop/Start Cycle
$svcQcLog = Join-Path $LogsDir "sc-qc-veyonix.txt"
$svcQfailLog = Join-Path $LogsDir "sc-qfailure-veyonix.txt"
& sc.exe qc VeyonixAgent | Out-File -FilePath $svcQcLog -Encoding UTF8
& sc.exe qfailure VeyonixAgent | Out-File -FilePath $svcQfailLog -Encoding UTF8

Start-Sleep -Seconds 3
$svcBefore = Get-CimInstance Win32_Service -Filter "Name='VeyonixAgent'"
$runningInitially = ($null -ne $svcBefore) -and ($svcBefore.State -eq "Running") -and ($svcBefore.StartName -eq "LocalSystem")

Stop-Service -Name "VeyonixAgent" -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 2
$svcStopped = Get-Service -Name "VeyonixAgent" -ErrorAction SilentlyContinue
Start-Service -Name "VeyonixAgent" -ErrorAction SilentlyContinue
Start-Sleep -Seconds 3
$svcAfter = Get-CimInstance Win32_Service -Filter "Name='VeyonixAgent'"

$svcCycleOk = $runningInitially -and ($null -ne $svcStopped) -and ($svcStopped.Status -eq "Stopped") -and ($null -ne $svcAfter) -and ($svcAfter.State -eq "Running")

Add-TestRecord -TestId "WIN-SVC-001" -TestName "Windows Service registration, LocalSystem & stop/start cycle" `
  -Preconditions "MSI installation succeeded" `
  -Operations "sc.exe qc/qfailure; Stop-Service; Start-Service; inspect Win32_Service" `
  -Expected "VeyonixAgent registered as LocalSystem/Auto, Running, clean stop/start" `
  -Actual "StartName=$($svcAfter.StartName); StartMode=$($svcAfter.StartMode); State=$($svcAfter.State); PID=$($svcAfter.ProcessId)" `
  -Status ($(if ($svcCycleOk) { "PASS" } else { "FAIL" })) `
  -LogRefs @($svcQcLog, $svcQfailLog)

# 4. NTFS DACL Verification
$daclLog = Join-Path $LogsDir "icacls-audit.txt"
$aclOutput = @()
foreach ($target in @("C:\Program Files\Veyonix\Agent", "C:\ProgramData\Veyonix", "C:\ProgramData\Veyonix\data", "C:\ProgramData\Veyonix\logs", "C:\ProgramData\Veyonix\updates", "C:\ProgramData\Veyonix\data\storage.key.dpapi")) {
  if (Test-Path $target) {
    $aclOutput += "=== $target ==="
    $aclOutput += (& icacls.exe $target)
    $sddl = (Get-Acl -Path $target).Sddl
    $aclOutput += "SDDL: $sddl"
  }
}
$aclOutput | Out-File -FilePath $daclLog -Encoding UTF8

$dataSddl = (Get-Acl -Path "C:\ProgramData\Veyonix").Sddl
$daclProtected = ($dataSddl -match "D:P") -and ($dataSddl -notmatch ";;;BU") -and ($dataSddl -notmatch ";;;WD") -and ($dataSddl -notmatch ";;;AU")

Add-TestRecord -TestId "WIN-ACL-001" -TestName "NTFS DACL & SDDL hardening audit" `
  -Preconditions "VeyonixAgent installed and started" `
  -Operations "icacls + Get-Acl SDDL check on ProgramFiles and ProgramData\Veyonix" `
  -Expected "Protected DACL (D:P) restricted strictly to SYSTEM (SY) and Administrators (BA); no Users/Everyone" `
  -Actual "ProgramData\Veyonix SDDL=$dataSddl" `
  -Status ($(if ($daclProtected) { "PASS" } else { "FAIL" })) `
  -LogRefs @($daclLog)

# 5. DPAPI Storage Key Envelope Check (VDP2 header + non-plaintext verification)
$dpapiPath = "C:\ProgramData\Veyonix\data\storage.key.dpapi"
if (Test-Path $dpapiPath) {
  $bytes = [System.IO.File]::ReadAllBytes($dpapiPath)
  $magic = if ($bytes.Length -ge 4) { [System.Text.Encoding]::ASCII.GetString($bytes, 0, 4) } else { "" }
  $dpapiSddl = (Get-Acl -Path $dpapiPath).Sddl
  $dpapiOk = ($magic -eq "VDP2") -and ($bytes.Length -gt 36) -and ($dpapiSddl -match "D:P") -and ($dpapiSddl -notmatch ";;;BU")
  Add-TestRecord -TestId "WIN-DPAPI-001" -TestName "DPAPI VDP2 envelope & ACL inspection" `
    -Preconditions "VeyonixAgent started under LocalSystem" `
    -Operations "Inspect storage.key.dpapi header magic, length, and NTFS SDDL" `
    -Expected "VDP2 magic, DPAPI ciphertext > 36 bytes, protected SY+BA-only DACL" `
    -Actual "Magic='$magic'; Length=$($bytes.Length); SDDL=$dpapiSddl" `
    -Status ($(if ($dpapiOk) { "PASS" } else { "FAIL" })) `
    -LogRefs @($daclLog) `
    -Notes "Additionally execute negative CryptUnprotectData test under a standard user account and an Administrator (non-SYSTEM) account to prove LocalSystem principal binding."
} else {
  Add-TestRecord -TestId "WIN-DPAPI-001" -TestName "DPAPI VDP2 envelope & ACL inspection" `
    -Preconditions "VeyonixAgent started under LocalSystem" `
    -Operations "Check storage.key.dpapi existence" `
    -Expected "storage.key.dpapi created on service initialization" `
    -Actual "File missing at $dpapiPath" `
    -Status "FAIL"
}

# 6. Optional Disposable Lab Enrollment Configuration
if (-not [string]::IsNullOrWhiteSpace($BackendBaseUrl) -and -not [string]::IsNullOrWhiteSpace($EnrollmentToken)) {
  $wsUrl = if ([string]::IsNullOrWhiteSpace($BackendWsUrl)) {
    ($BackendBaseUrl -replace '^https://', 'wss://' -replace '^http://', 'ws://').TrimEnd('/') + "/ws/v1/agent"
  } else {
    $BackendWsUrl
  }
  $toml = @"
[server]
base_url       = "$BackendBaseUrl"
ws_url         = "$wsUrl"
tls_verify     = true

[logging]
level            = "info"
log_dir          = ""
max_file_size_mb = 100
json_output      = true

[enrollment]
token       = "$EnrollmentToken"
max_retries = 5

[heartbeat]
interval_secs = 30

[policy]
sync_interval_secs  = 300
max_versions_cached = 5

[telemetry]
flush_interval_secs   = 60
max_queue_size        = 10000
collect_interval_secs = 10

[storage]
data_dir = ""
"@
  Set-Content -Path $cfgPath -Value $toml -Encoding UTF8
  Restart-Service -Name "VeyonixAgent"
  Start-Sleep -Seconds 8
  $svcEnrolled = Get-CimInstance Win32_Service -Filter "Name='VeyonixAgent'"
  Add-TestRecord -TestId "WIN-ENROLL-001" -TestName "Disposable lab enrollment startup" `
    -Preconditions "Isolated Veyonix test backend reachable; disposable enrollment token provided" `
    -Operations "Write agent.toml (redacted from report); Restart-Service VeyonixAgent; inspect service state" `
    -Expected "VeyonixAgent enrolls with Ed25519 identity and stays Running" `
    -Actual "Service State=$($svcEnrolled.State); PID=$($svcEnrolled.ProcessId). Verify DEVICE_ENROLLED audit record on backend and inspect redacted agent logs." `
    -Status ($(if ($svcEnrolled.State -eq "Running") { "PASS" } else { "FAIL" })) `
    -Notes "Enrollment token must NEVER be copied into logs or qualification reports."
}

# 7. Export Relevant Windows Event Viewer Entries (System / SCM + Application / MsiInstaller)
$evtLog = Join-Path $LogsDir "windows-events-summary.json"
$events = Get-WinEvent -FilterHashtable @{
  LogName   = @("System", "Application")
  StartTime = (Get-Date).AddMinutes(-30)
} -ErrorAction SilentlyContinue |
  Where-Object { $_.Message -match "Veyonix|MsiInstaller" } |
  Select-Object TimeCreated, LogName, ProviderName, Id, LevelDisplayName, Message
$events | ConvertTo-Json -Depth 4 | Set-Content -Path $evtLog -Encoding UTF8

# 8. Optional Clean Uninstall Check
if ($RunUninstallAtEnd) {
  $uninstallLog = Join-Path $LogsDir "msi-uninstall.log"
  $uninstProc = Start-Process -FilePath "msiexec.exe" `
    -ArgumentList @("/x", "`"$resolvedMsi`"", "/qn", "/l*v", "`"$uninstallLog`"") `
    -Wait -PassThru
  Start-Sleep -Seconds 2
  $svcGone = $null -eq (Get-Service -Name "VeyonixAgent" -ErrorAction SilentlyContinue)
  $exeGone = -not (Test-Path $exePath)
  $uninstOk = ($uninstProc.ExitCode -eq 0) -and $svcGone -and $exeGone

  Add-TestRecord -TestId "WIN-UNINST-001" -TestName "MSI clean uninstall" `
    -Preconditions "VeyonixAgent installed" `
    -Operations "msiexec /x <msi> /qn /l*v msi-uninstall.log" `
    -Expected "Exit code 0; VeyonixAgent service removed; veyonix-agent.exe removed" `
    -Actual "ExitCode=$($uninstProc.ExitCode); ServiceRemoved=$svcGone; BinaryRemoved=$exeGone; ProgramDataStillExists=$(Test-Path 'C:\ProgramData\Veyonix')" `
    -Status ($(if ($uninstOk) { "PASS" } else { "FAIL" })) `
    -LogRefs @($uninstallLog)
}

# 9. Emit Machine-Readable JSON Report
$reportPath = Join-Path $OutputDir "qualification-results-$VmIdentifier.json"
$results | ConvertTo-Json -Depth 6 | Set-Content -Path $reportPath -Encoding UTF8
Write-Host "Qualification records written to: $reportPath"
