<#
.SYNOPSIS
  Master repeatable Windows runtime qualification harness for Veyonix Endpoint Agent
  (DEF-026 / T0M11-REV-003 / T0M11-REV-005 / T0M.19 RG-08 Hardening).

.DESCRIPTION
  Executes all 22 mandatory Windows runtime qualification checks (Q01–Q22) exclusively against
  the installed Veyonix MSI and installed `veyonix-agent.exe` binary (ZERO Rust/Cargo/source
  checkout required on clean Windows 10/11 client VMs):
    Q01: MSI clean installation (msiexec /i /qn)
    Q02: MSI upgrade (-UpgradeMsiPath) or precise downgrade/same-version guard (-DowngradeMsiPath
         or MSI log verification; generic exit 1603 without exact WiX downgrade evidence FAILS)
    Q03: MSI repair (msiexec /fa /qn)
    Q04: MSI clean uninstall (msiexec /x /qn — protected by try/finally so intermediate failures
         never strand an installed agent or running Windows service)
    Q05–Q09: NTFS DACLs (RawSecurityDescriptor SID inspection), icacls, and live installed-binary
         symlink/NTFS-junction rejection
    Q10: Windows service identity verification (NT AUTHORITY\LocalSystem)
    Q11: Windows Service Control Manager (SCM) start/stop/restart lifecycle
    Q12–Q21: Installed-binary trust provisioning, rotation, revocation, signed policy delivery,
             rollback, offline boot LKG, reconnection sync, and invalid bundle rejection
    Q22: Post-uninstall leftover binary / service cleanup inspection (protected by try/finally)

  Safety Guarantees (T0M11-REV-005 / T0M.19):
  - `-AllowPreClean` defaults to `$false`. If ANY pre-existing Veyonix installation or
    service is detected without `-AllowPreClean`, the harness STOPS SAFELY without touching
    or uninstalling the existing installation.
  - Verifies MSI `UpgradeCode` (`{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}`) and `ProductName`
    before performing any install or opt-in pre-clean.
  - Child qualification scripts execute in isolated child PowerShell processes capturing stdout,
    stderr, and authentic OS exit codes separately, enforcing strict schema validation (exact
    required check IDs, zero duplicates, zero missing records, nonzero exit-code fail-closed).
  - OS Classification Safety: `ProductType == 1` => Client OS (Windows 10 / 11);
    `ProductType != 1` => `WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION`.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$MsiPath = "",

  [Parameter(Mandatory = $false)]
  [string]$UpgradeMsiPath = "",

  [Parameter(Mandatory = $false)]
  [string]$DowngradeMsiPath = "",

  [Parameter(Mandatory = $false)]
  [switch]$AllowPreClean,

  [Parameter(Mandatory = $false)]
  [string]$OutputReportPath = ".\veyonix-windows-qualification-report.json",

  [Parameter(Mandatory = $false)]
  [string]$LogDir = ".\qualification-logs",

  [Parameter(Mandatory = $false)]
  [AllowEmptyString()]
  [string]$MissionId = "",

  [Parameter(Mandatory = $false)]
  [switch]$LibraryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Shared helper module (DEF-T0M24-002 / DEF-T0M24-003): exports Get-WindowsClientSupportAssessment,
# Get-HostOsAuditMetadata, Resolve-WindowsOsLicensingStatus, and RG-09 constants without script dot-sourcing.
Import-Module (Join-Path $PSScriptRoot "VeyonixQualificationCommon.psm1") -Force -DisableNameChecking

$ExpectedUpgradeCode = Get-VeyonixExpectedUpgradeCode
$ExpectedProductName = "Veyonix Endpoint Agent"
$ExpectedPublisher = "Veyonix Engineering"
$ExpectedDowngradeMsg = "A newer or equal version of Veyonix Endpoint Agent is already installed. Downgrades are prohibited."
$InstallDir = "$env:ProgramFiles\Veyonix\Agent"
$ProgramDataDir = "$env:ProgramData\Veyonix"
$AgentExe = Join-Path $InstallDir "veyonix-agent.exe"
$ServiceName = "VeyonixAgent"
$Script:AllowedCheckStatuses = @("PASS", "FAIL", "SKIPPED", "BLOCKED")
$Script:AllMandatoryCheckIds = Get-VeyonixMandatoryCheckIds

function Get-CurrentPowerShellExecutable() {
  try {
    $proc = Get-Process -Id $PID -ErrorAction Stop
    if ($null -ne $proc -and -not [string]::IsNullOrWhiteSpace($proc.Path) -and (Test-Path -LiteralPath $proc.Path -PathType Leaf)) {
      return $proc.Path
    }
  } catch {
    $null = $_
  }
  $pwshCmd = Get-Command "pwsh" -ErrorAction SilentlyContinue
  if ($null -ne $pwshCmd) { return $pwshCmd.Source }
  return "powershell.exe"
}

function Format-WindowsStartProcessArg([string]$Value) {
  if ([string]::IsNullOrEmpty($Value)) { return '""' }
  if ($Value -notmatch '[\s"]') { return $Value }
  $escaped = $Value -replace '(\\*)"', '$1$1\"'
  $escaped = $escaped -replace '(\\+)$', '$1$1'
  return '"' + $escaped + '"'
}

function Invoke-IsolatedChildPowerShellScript([string]$ScriptPath, [string[]]$ScriptArguments, [string]$StderrLogPath) {
  $psExe = Get-CurrentPowerShellExecutable
  $stdoutFile = [System.IO.Path]::GetTempFileName()
  $isWinHost = ($env:OS -eq "Windows_NT") -or ([bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue))
  $rawArgs = [System.Collections.Generic.List[string]]::new()
  $rawArgs.Add("-NoProfile") | Out-Null
  $rawArgs.Add("-NonInteractive") | Out-Null
  if ($isWinHost) {
    $rawArgs.Add("-ExecutionPolicy") | Out-Null
    $rawArgs.Add("Bypass") | Out-Null
  }
  $rawArgs.Add("-File") | Out-Null
  $rawArgs.Add($ScriptPath) | Out-Null
  if ($null -ne $ScriptArguments -and $ScriptArguments.Count -gt 0) {
    foreach ($a in $ScriptArguments) {
      $rawArgs.Add([string]$a) | Out-Null
    }
  }

  $argList = if ($isWinHost) {
    @(foreach ($a in $rawArgs) { Format-WindowsStartProcessArg -Value $a })
  } else {
    @($rawArgs.ToArray())
  }

  $exitCode = 1
  $stdoutText = ""
  $stderrText = ""
  $invokeError = $null
  try {
    $proc = Start-Process -FilePath $psExe -ArgumentList $argList -NoNewWindow -Wait -PassThru `
      -RedirectStandardOutput $stdoutFile -RedirectStandardError $StderrLogPath
    $exitCode = [int]$proc.ExitCode
    if (Test-Path -LiteralPath $stdoutFile) {
      $rawOut = Get-Content -LiteralPath $stdoutFile -Raw -ErrorAction SilentlyContinue
      $stdoutText = if ($null -eq $rawOut) { "" } else { [string]$rawOut }
    }
    if (Test-Path -LiteralPath $StderrLogPath) {
      $rawErr = Get-Content -LiteralPath $StderrLogPath -Raw -ErrorAction SilentlyContinue
      $stderrText = if ($null -eq $rawErr) { "" } else { [string]$rawErr }
    }
  } catch {
    $exitCode = 1
    $invokeError = $_.Exception.Message
  } finally {
    if (Test-Path -LiteralPath $stdoutFile) {
      Remove-Item -LiteralPath $stdoutFile -Force -ErrorAction SilentlyContinue
    }
  }

  return [pscustomobject][ordered]@{
    ExitCode    = $exitCode
    Stdout      = $stdoutText
    Stderr      = $stderrText
    InvokeError = $invokeError
  }
}

function Convert-ValidatedChildCheckRecords(
  [string]$SuiteLabel,
  [string[]]$ExpectedCheckIds,
  [int]$ChildExitCode,
  [string]$RawStdout,
  [string]$RawStderr,
  [string]$InvokeError = ""
) {
  $outputRecords = [System.Collections.Generic.List[object]]::new()
  $trimmedErr = if ([string]::IsNullOrWhiteSpace($RawStderr)) { "" } else { $RawStderr.Trim() }
  if ($trimmedErr.Length -gt 400) { $trimmedErr = $trimmedErr.Substring(0, 400) + "..." }

  if (-not [string]::IsNullOrWhiteSpace($InvokeError)) {
    foreach ($cid in $ExpectedCheckIds) {
      $outputRecords.Add([pscustomobject][ordered]@{
        checkId = $cid
        label   = "$SuiteLabel ($cid)"
        status  = "FAIL"
        passed  = $false
        detail  = "FAIL: Child script invocation failed (exit=$ChildExitCode): $InvokeError"
      }) | Out-Null
    }
    return @($outputRecords.ToArray())
  }

  $parsedItems = $null
  $parseError = $null
  if ([string]::IsNullOrWhiteSpace($RawStdout)) {
    $parseError = "Child script produced empty stdout (exit=$ChildExitCode)."
  } else {
    try {
      $decoded = $RawStdout | ConvertFrom-Json
      if ($null -eq $decoded) {
        $parseError = "Child script JSON decoded to null."
      } else {
        $parsedItems = @($decoded)
      }
    } catch {
      $parseError = "Failed parsing child script JSON (exit=$ChildExitCode): $($_.Exception.Message)"
    }
  }

  if ($null -ne $parseError) {
    $errSuffix = if (-not [string]::IsNullOrWhiteSpace($trimmedErr)) { " stderr=$trimmedErr" } else { "" }
    foreach ($cid in $ExpectedCheckIds) {
      $outputRecords.Add([pscustomobject][ordered]@{
        checkId = $cid
        label   = "$SuiteLabel ($cid)"
        status  = "FAIL"
        passed  = $false
        detail  = "FAIL: $parseError$errSuffix"
      }) | Out-Null
    }
    return @($outputRecords.ToArray())
  }

  $byId = @{}
  $duplicates = @{}
  $unexpected = [System.Collections.Generic.List[string]]::new()

  foreach ($item in $parsedItems) {
    if ($null -eq $item -or $item.PSObject.Properties.Match("checkId").Count -eq 0 -or [string]::IsNullOrWhiteSpace([string]$item.checkId)) {
      $unexpected.Add("<missing-checkId>") | Out-Null
      continue
    }
    $cid = [string]$item.checkId
    if ($ExpectedCheckIds -notcontains $cid) {
      $unexpected.Add($cid) | Out-Null
      continue
    }
    if ($byId.ContainsKey($cid)) {
      $duplicates[$cid] = $true
    } else {
      $byId[$cid] = $item
    }
  }

  $anyFailedRecord = $false
  foreach ($cid in $ExpectedCheckIds) {
    if ($duplicates.ContainsKey($cid)) {
      $anyFailedRecord = $true
      $outputRecords.Add([pscustomobject][ordered]@{
        checkId = $cid
        label   = "$SuiteLabel ($cid)"
        status  = "FAIL"
        passed  = $false
        detail  = "FAIL: DUPLICATE_CHECK_RECORD — child script emitted duplicate record for $cid (exit=$ChildExitCode)."
      }) | Out-Null
      continue
    }
    if (-not $byId.ContainsKey($cid)) {
      $anyFailedRecord = $true
      $outputRecords.Add([pscustomobject][ordered]@{
        checkId = $cid
        label   = "$SuiteLabel ($cid)"
        status  = "FAIL"
        passed  = $false
        detail  = "FAIL: MISSING_CHECK_RECORD — child script omitted mandatory record $cid (exit=$ChildExitCode)."
      }) | Out-Null
      continue
    }

    $rec = $byId[$cid]
    $label = if ($rec.PSObject.Properties.Match("label").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$rec.label)) { [string]$rec.label } else { "$SuiteLabel ($cid)" }
    $rawStatus = if ($rec.PSObject.Properties.Match("status").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$rec.status)) { ([string]$rec.status).ToUpperInvariant() } else { "FAIL" }
    $rawPassed = if ($rec.PSObject.Properties.Match("passed").Count -gt 0) { [bool]$rec.passed } else { $false }
    $detail = if ($rec.PSObject.Properties.Match("detail").Count -gt 0 -and $null -ne $rec.detail) { [string]$rec.detail } else { "" }

    if ($Script:AllowedCheckStatuses -notcontains $rawStatus) {
      $rawStatus = "FAIL"
      $rawPassed = $false
      $detail = "FAIL: INVALID_CHECK_STATUS — unsupported status value. $detail"
    }
    $effectivePassed = ($rawPassed -and ($rawStatus -eq "PASS"))
    if (-not $effectivePassed) {
      $anyFailedRecord = $true
      if ($rawStatus -eq "PASS") {
        $rawStatus = "FAIL"
      }
    }

    $outputRecords.Add([pscustomobject][ordered]@{
      checkId = $cid
      label   = $label
      status  = $rawStatus
      passed  = $effectivePassed
      detail  = $detail
    }) | Out-Null
  }

  # Fail-closed guard: unexpected records or nonzero child exit code when all records claimed PASS
  if ($unexpected.Count -gt 0 -or ($ChildExitCode -ne 0 -and -not $anyFailedRecord)) {
    $reasonParts = [System.Collections.Generic.List[string]]::new()
    if ($unexpected.Count -gt 0) {
      $reasonParts.Add("Unexpected checkIds: $($unexpected -join ', ')") | Out-Null
    }
    if ($ChildExitCode -ne 0 -and -not $anyFailedRecord) {
      $reasonParts.Add("Child script exited non-zero ($ChildExitCode) despite all parsed checks reporting PASS") | Out-Null
    }
    $reason = $reasonParts -join "; "
    if (-not [string]::IsNullOrWhiteSpace($trimmedErr)) {
      $reason = "$reason; stderr=$trimmedErr"
    }
    $first = $outputRecords[0]
    $outputRecords[0] = [pscustomobject][ordered]@{
      checkId = $first.checkId
      label   = $first.label
      status  = "FAIL"
      passed  = $false
      detail  = "FAIL: CHILD_INTEGRITY_VIOLATION ($reason). Original detail: $($first.detail)"
    }
  }

  return @($outputRecords.ToArray())
}

# OS support assessment and Windows SoftwareLicensingProduct resolution are provided by
# `VeyonixQualificationCommon.psm1` (`DEF-T0M24-002` / `DEF-T0M24-003`).

function Build-QualificationSummary([object[]]$AllChecks, [string]$OsClassification, [bool]$SupportedClientSku = $true) {
  $byId = @{}
  $duplicateCount = 0
  foreach ($c in @($AllChecks)) {
    if ($byId.ContainsKey($c.checkId)) {
      $duplicateCount += 1
    } else {
      $byId[$c.checkId] = $c
    }
  }
  $missingMandatory = @($Script:AllMandatoryCheckIds | Where-Object { -not $byId.ContainsKey($_) })
  $passedCount = @($AllChecks | Where-Object { $_.passed -and $_.status -eq "PASS" }).Count
  $skippedCount = @($AllChecks | Where-Object { $_.status -eq "SKIPPED" }).Count
  $blockedCount = @($AllChecks | Where-Object { $_.status -eq "BLOCKED" }).Count
  $failedCount = @($AllChecks | Where-Object { $_.status -eq "FAIL" -or ((-not $_.passed) -and ($_.status -notin @("SKIPPED", "BLOCKED"))) }).Count

  $allMandatoryExecutedAndPassed =
    ($AllChecks.Count -eq $Script:AllMandatoryCheckIds.Count) -and
    ($missingMandatory.Count -eq 0) -and
    ($duplicateCount -eq 0) -and
    ($failedCount -eq 0) -and
    ($skippedCount -eq 0) -and
    ($blockedCount -eq 0)

  $isClientCategory = ($OsClassification -in @("WINDOWS_10_CLIENT", "WINDOWS_11_CLIENT"))
  $verdict = if ($allMandatoryExecutedAndPassed -and $isClientCategory -and $SupportedClientSku) {
    "CLIENT_RUNTIME_QUALIFIED"
  } elseif ($allMandatoryExecutedAndPassed -and $isClientCategory -and (-not $SupportedClientSku)) {
    "CLIENT_OS_UNSUPPORTED_OR_UNLICENSED"
  } elseif ($allMandatoryExecutedAndPassed) {
    "HOSTED_SERVER_RUNTIME_PASSED_CLIENT_PENDING"
  } else {
    "FAILED"
  }

  return [pscustomobject][ordered]@{
    totalChecks                   = @($AllChecks).Count
    passedChecks                  = $passedCount
    failedChecks                  = $failedCount
    skippedChecks                 = $skippedCount
    blockedChecks                 = $blockedCount
    missingMandatoryCount         = $missingMandatory.Count
    duplicateCheckCount           = $duplicateCount
    allMandatoryExecutedAndPassed = $allMandatoryExecutedAndPassed
    verdict                       = $verdict
  }
}

function New-SafetyBlockQualificationReport {
  param(
    [Parameter(Mandatory = $false)]
    [AllowNull()]
    [AllowEmptyString()]
    [string]$MissionId = "",

    [Parameter(Mandatory = $false)]
    [bool]$MissionIdSpecified = $false,

    [Parameter(Mandatory = $true)]
    [object]$OsMeta,

    [Parameter(Mandatory = $true)]
    [string]$OsClassification,

    [Parameter(Mandatory = $true)]
    [bool]$ExistingService,

    [Parameter(Mandatory = $false)]
    [object]$ExistingRegistry = $null,

    [Parameter(Mandatory = $true)]
    [bool]$ExistingBinary,

    [Parameter(Mandatory = $false)]
    [string]$ExecutedAtUtc = ""
  )

  $resolvedMission = Resolve-QualificationMissionId -MissionId $MissionId -WasExplicitlySpecified $MissionIdSpecified
  $timestamp = if ([string]::IsNullOrWhiteSpace($ExecutedAtUtc)) { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $ExecutedAtUtc }

  return [ordered]@{
    schemaVersion         = "1.3.0"
    mission               = $resolvedMission
    executedAtUtc         = $timestamp
    releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
    safetyControls        = [ordered]@{
      allowPreClean       = $false
      preExistingDetected = $true
      preCleanPerformed   = $false
      existingService     = $ExistingService
      existingRegistry    = $ExistingRegistry
      existingBinary      = $ExistingBinary
    }
    osEnvironment         = [ordered]@{
      caption                          = $OsMeta.Caption
      version                          = $OsMeta.Version
      buildNumber                      = $OsMeta.BuildNumber
      ubr                              = $OsMeta.Ubr
      fullBuild                        = $OsMeta.FullBuild
      displayVersion                   = $OsMeta.DisplayVersion
      editionId                        = $OsMeta.EditionId
      productType                      = $OsMeta.ProductType
      osArchitecture                   = $OsMeta.OsArchitecture
      licensingStatus                  = $OsMeta.LicensingStatus
      esuAddonLicensed                 = $OsMeta.EsuAddonLicensed
      supportedClientSku               = $OsMeta.SupportedClientSku
      supportAssessment                = $OsMeta.SupportAssessment
      qualificationCategory            = $OsClassification
      satisfiesWindows10Or11ClientGate = $false
    }
    summary               = [ordered]@{
      totalChecks   = 0
      passedChecks  = 0
      failedChecks  = 0
      skippedChecks = 0
      blockedChecks = 0
      verdict       = "BLOCKED_EXISTING_INSTALLATION"
      detail        = "SAFETY_BLOCK: Existing Veyonix Agent installation detected. Re-run with explicit -AllowPreClean ONLY on a disposable qualification machine."
    }
  }
}

function New-QualificationReport {
  param(
    [Parameter(Mandatory = $false)]
    [AllowNull()]
    [AllowEmptyString()]
    [string]$MissionId = "",

    [Parameter(Mandatory = $false)]
    [bool]$MissionIdSpecified = $false,

    [Parameter(Mandatory = $true)]
    [bool]$AllowPreCleanFlag,

    [Parameter(Mandatory = $true)]
    [bool]$PreExistingDetected,

    [Parameter(Mandatory = $true)]
    [bool]$PreCleanPerformed,

    [Parameter(Mandatory = $true)]
    [bool]$CleanupGuaranteed,

    [Parameter(Mandatory = $false)]
    [object]$BodyError = $null,

    [Parameter(Mandatory = $false)]
    [object]$CleanupError = $null,

    [Parameter(Mandatory = $true)]
    [object]$OsMeta,

    [Parameter(Mandatory = $true)]
    [string]$OsClassification,

    [Parameter(Mandatory = $true)]
    [string]$MsiFilename,

    [Parameter(Mandatory = $true)]
    [string]$ProductVersion,

    [Parameter(Mandatory = $true)]
    [string]$UpgradeCode,

    [Parameter(Mandatory = $true)]
    [string]$MsiSha256,

    [Parameter(Mandatory = $true)]
    [object]$Summary,

    [Parameter(Mandatory = $true)]
    [object[]]$Checks,

    [Parameter(Mandatory = $false)]
    [string]$ExecutedAtUtc = ""
  )

  $resolvedMission = Resolve-QualificationMissionId -MissionId $MissionId -WasExplicitlySpecified $MissionIdSpecified
  $timestamp = if ([string]::IsNullOrWhiteSpace($ExecutedAtUtc)) { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") } else { $ExecutedAtUtc }

  return [ordered]@{
    schemaVersion         = "1.3.0"
    mission               = $resolvedMission
    executedAtUtc         = $timestamp
    releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
    safetyControls        = [ordered]@{
      allowPreClean       = $AllowPreCleanFlag
      preExistingDetected = $PreExistingDetected
      preCleanPerformed   = $PreCleanPerformed
      cleanupGuaranteed   = $CleanupGuaranteed
      bodyError           = $BodyError
      cleanupError        = $CleanupError
    }
    osEnvironment         = [ordered]@{
      caption                          = $OsMeta.Caption
      version                          = $OsMeta.Version
      buildNumber                      = $OsMeta.BuildNumber
      ubr                              = $OsMeta.Ubr
      fullBuild                        = $OsMeta.FullBuild
      displayVersion                   = $OsMeta.DisplayVersion
      editionId                        = $OsMeta.EditionId
      productType                      = $OsMeta.ProductType
      osArchitecture                   = $OsMeta.OsArchitecture
      licensingStatus                  = $OsMeta.LicensingStatus
      esuAddonLicensed                 = $OsMeta.EsuAddonLicensed
      supportedClientSku               = $OsMeta.SupportedClientSku
      supportAssessment                = $OsMeta.SupportAssessment
      qualificationCategory            = $OsClassification
      satisfiesWindows10Or11ClientGate = ([bool]$Summary.allMandatoryExecutedAndPassed -and [bool]$OsMeta.SupportedClientSku -and ($OsClassification -in @("WINDOWS_10_CLIENT", "WINDOWS_11_CLIENT")))
    }
    msiArtifact           = [ordered]@{
      filename       = $MsiFilename
      productVersion = $ProductVersion
      upgradeCode    = $UpgradeCode
      sha256         = $MsiSha256
    }
    summary               = [ordered]@{
      totalChecks           = $Summary.totalChecks
      passedChecks          = $Summary.passedChecks
      failedChecks          = $Summary.failedChecks
      skippedChecks         = $Summary.skippedChecks
      blockedChecks         = $Summary.blockedChecks
      missingMandatoryCount = $Summary.missingMandatoryCount
      duplicateCheckCount   = $Summary.duplicateCheckCount
      verdict               = $Summary.verdict
    }
    checks                = @($Checks)
  }
}

function Invoke-QualificationLifecycleWithGuaranteedCleanup(
  [scriptblock]$ExecuteInstall,
  [scriptblock]$ExecuteBody,
  [scriptblock]$ExecuteCleanupQ04AndQ22
) {
  $installedByRun = $false
  $bodyError = $null
  $cleanupExecuted = $false
  $cleanupError = $null
  try {
    $installedByRun = [bool](& $ExecuteInstall)
    if ($installedByRun) {
      & $ExecuteBody
    }
  } catch {
    $bodyError = $_.Exception.Message
  } finally {
    if ($installedByRun) {
      $cleanupExecuted = $true
      try {
        & $ExecuteCleanupQ04AndQ22
      } catch {
        $cleanupError = $_.Exception.Message
      }
    }
  }
  return [pscustomobject][ordered]@{
    InstalledByRun  = $installedByRun
    BodyError       = $bodyError
    CleanupExecuted = $cleanupExecuted
    CleanupError    = $cleanupError
  }
}

function Get-MsiProperties([string]$PathToMsi) {
  $installer = $null; $db = $null; $view = $null
  $props = @{}
  try {
    $installer = New-Object -ComObject WindowsInstaller.Installer
    $db = $installer.GetType().InvokeMember("OpenDatabase", "InvokeMethod", $null, $installer, @($PathToMsi, 0))
    $view = $db.GetType().InvokeMember("OpenView", "InvokeMethod", $null, $db, @('SELECT `Property`, `Value` FROM `Property`'))
    [void]$view.GetType().InvokeMember("Execute", "InvokeMethod", $null, $view, $null)
    while ($true) {
      $rec = $view.GetType().InvokeMember("Fetch", "InvokeMethod", $null, $view, $null)
      if ($null -eq $rec) { break }
      $k = [string]$rec.GetType().InvokeMember("StringData", "GetProperty", $null, $rec, @(1))
      $v = [string]$rec.GetType().InvokeMember("StringData", "GetProperty", $null, $rec, @(2))
      $props[$k] = $v
    }
  } finally {
    foreach ($obj in @($view, $db, $installer)) {
      if ($null -ne $obj -and [System.Runtime.InteropServices.Marshal]::IsComObject($obj)) {
        [void][System.Runtime.InteropServices.Marshal]::FinalReleaseComObject($obj)
      }
    }
  }
  return $props
}

function Get-InstalledVeyonixEntry() {
  $roots = @(
    "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
    "HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
  )
  foreach ($r in $roots) {
    $matches = @(Get-ItemProperty -Path $r -ErrorAction SilentlyContinue | Where-Object {
      ($_.PSObject.Properties.Name -contains "DisplayName") -and
      ($_.DisplayName -eq $ExpectedProductName) -and
      ($_.PSObject.Properties.Name -contains "Publisher") -and
      ($_.Publisher -eq $ExpectedPublisher)
    })
    if ($matches.Count -gt 0) {
      return [pscustomobject][ordered]@{
        productCode    = $matches[0].PSChildName
        displayName    = [string]$matches[0].DisplayName
        displayVersion = [string]$matches[0].DisplayVersion
        publisher      = [string]$matches[0].Publisher
      }
    }
  }
  return $null
}

function Invoke-MsiExec([string[]]$Arguments, [string]$LogFile) {
  $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList ($Arguments + @("/qn", "/norestart", "/l*v", $LogFile)) -Wait -PassThru
  return $proc.ExitCode
}

function Read-MsiLogText([string]$LogFile) {
  if (-not (Test-Path -LiteralPath $LogFile -PathType Leaf)) { return "" }
  # Windows Installer /l*v logs are commonly UTF-16LE; Get-Content detects BOM automatically
  return (Get-Content -LiteralPath $LogFile -Raw -ErrorAction SilentlyContinue)
}

if (-not $LibraryOnly) {
  $missionIdSpecified = $PSBoundParameters.ContainsKey("MissionId")
  $ResolvedMissionId = Resolve-QualificationMissionId -MissionId $MissionId -WasExplicitlySpecified $missionIdSpecified

  if ([string]::IsNullOrWhiteSpace($MsiPath)) {
    throw "PARAMETER_REQUIRED: -MsiPath is required when running Invoke-VeyonixWindowsQualification.ps1."
  }

  # Verify elevation (Administrator privileges required for per-machine MSI & SCM)
  $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
  if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw "ELEVATION_REQUIRED: Run Invoke-VeyonixWindowsQualification.ps1 from an elevated Administrator PowerShell session."
  }

  $ResolvedMsi = (Resolve-Path -LiteralPath $MsiPath).Path
  $MsiSha256 = (Get-FileHash -LiteralPath $ResolvedMsi -Algorithm SHA256).Hash.ToLowerInvariant()
  New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
  $ResolvedLogDir = (Resolve-Path -LiteralPath $LogDir).Path

  # Authoritative OS identification (NEVER conflate Windows Server with Windows 10/11 or accept EOL/unlicensed client SKUs)
  $os = Get-CimInstance -ClassName Win32_OperatingSystem
  $osMeta = Get-HostOsAuditMetadata -OsCim $os
  $osClassification = $osMeta.QualificationCategory

  # Validate target MSI genuinely belongs to Veyonix before touching the host
  $msiProps = Get-MsiProperties -PathToMsi $ResolvedMsi
  if ($msiProps["UpgradeCode"] -ne $ExpectedUpgradeCode -or $msiProps["ProductName"] -ne $ExpectedProductName) {
    throw "MSI_IDENTITY_MISMATCH: Refusing to operate on non-Veyonix MSI (ProductName='$($msiProps["ProductName"])', UpgradeCode='$($msiProps["UpgradeCode"])')."
  }
  $targetMsiVersion = [string]$msiProps["ProductVersion"]

  # T0M11-REV-005 Issue A: Safe pre-existing installation detection (NEVER auto-uninstall without -AllowPreClean)
  $existingSvc = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
  $existingReg = Get-InstalledVeyonixEntry
  $existingBin = Test-Path -LiteralPath $AgentExe
  $preExistingDetected = ($null -ne $existingSvc) -or ($null -ne $existingReg) -or $existingBin
  $preCleanPerformed = $false

  if ($preExistingDetected -and -not $AllowPreClean) {
    $blockReport = New-SafetyBlockQualificationReport `
      -MissionId $ResolvedMissionId `
      -MissionIdSpecified $true `
      -OsMeta $osMeta `
      -OsClassification $osClassification `
      -ExistingService ($null -ne $existingSvc) `
      -ExistingRegistry $existingReg `
      -ExistingBinary $existingBin
    $blockReport | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputReportPath -Encoding UTF8
    throw "SAFETY_BLOCK: Existing Veyonix Agent installation detected (Service=$($null -ne $existingSvc), Registry=$($null -ne $existingReg), Binary=$existingBin). Pass -AllowPreClean ONLY on disposable qualification VMs."
  }

  if ($preExistingDetected -and $AllowPreClean) {
    Write-Warning "EXPLICIT -AllowPreClean AUTHORIZED: Removing pre-existing Veyonix installation on disposable qualification host..."
    $preCleanLog = Join-Path $ResolvedLogDir "preclean-uninstall.log"
    if ($null -ne $existingReg -and -not [string]::IsNullOrWhiteSpace($existingReg.productCode)) {
      [void](Invoke-MsiExec -Arguments @("/x", $existingReg.productCode) -LogFile $preCleanLog)
    } else {
      [void](Invoke-MsiExec -Arguments @("/x", "`"$ResolvedMsi`"") -LogFile $preCleanLog)
    }
    $preCleanPerformed = $true
  }

  $checksById = @{}
  function Record-Check([string]$Id, [string]$Label, [bool]$Passed, [string]$Detail, [string]$Status = "") {
    $resolvedStatus = if (-not [string]::IsNullOrWhiteSpace($Status)) { $Status.ToUpperInvariant() } elseif ($Passed) { "PASS" } else { "FAIL" }
    if ($Script:AllowedCheckStatuses -notcontains $resolvedStatus) {
      $resolvedStatus = "FAIL"
    }
    $checksById[$Id] = [pscustomobject][ordered]@{
      checkId = $Id
      label   = $Label
      status  = $resolvedStatus
      passed  = ($Passed -and ($resolvedStatus -eq "PASS"))
      detail  = $Detail
    }
  }

  $script:InstalledAfterQ01 = $null
  $script:ActiveMsiForUninstall = $ResolvedMsi
  $script:CleanupRan = $false

  $lifecycleState = Invoke-QualificationLifecycleWithGuaranteedCleanup `
    -ExecuteInstall {
      # Q01: Clean MSI installation
      $installExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "q01-install.log")
      $script:InstalledAfterQ01 = Get-InstalledVeyonixEntry
      $q01Pass = ($installExit -eq 0) -and (Test-Path -LiteralPath $AgentExe) -and ($null -ne $script:InstalledAfterQ01)
      $q01VerStr = if ($null -ne $script:InstalledAfterQ01) { $script:InstalledAfterQ01.displayVersion } else { "none" }
      Record-Check "Q01" "MSI clean installation" $q01Pass "msiexec /i exit=$installExit; binaryExists=$(Test-Path -LiteralPath $AgentExe); installedVersion=$q01VerStr"
      # Return $true whenever installation succeeded or left a partial installation/service requiring cleanup
      return ($q01Pass -or ($null -ne $script:InstalledAfterQ01) -or (Test-Path -LiteralPath $AgentExe) -or ($null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)))
    } `
    -ExecuteBody {
      # Q02: Precise MSI upgrade or downgrade/same-version guard (T0M11-REV-005 Issue B)
      $verBeforeQ02 = if ($null -ne $script:InstalledAfterQ01) { $script:InstalledAfterQ01.displayVersion } else { $targetMsiVersion }
      try {
        if (-not [string]::IsNullOrWhiteSpace($UpgradeMsiPath)) {
          if (-not (Test-Path -LiteralPath $UpgradeMsiPath -PathType Leaf)) {
            Record-Check "Q02" "MSI upgrade installation" $false "Upgrade MSI not found at '$UpgradeMsiPath'."
          } else {
            $ResolvedUpgrade = (Resolve-Path -LiteralPath $UpgradeMsiPath).Path
            $upgProps = Get-MsiProperties -PathToMsi $ResolvedUpgrade
            $upgVer = [string]$upgProps["ProductVersion"]
            $upgExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedUpgrade`"") -LogFile (Join-Path $ResolvedLogDir "q02-upgrade.log")
            $installedAfterUpg = Get-InstalledVeyonixEntry
            $svcAfterUpg = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            $q02Pass = ($upgExit -eq 0) -and ($upgProps["UpgradeCode"] -eq $ExpectedUpgradeCode) -and
              ($null -ne $installedAfterUpg) -and ($installedAfterUpg.displayVersion -eq $upgVer) -and
              ([version]$upgVer -gt [version]$verBeforeQ02) -and ($null -ne $svcAfterUpg)
            $upgAfterStr = if ($null -ne $installedAfterUpg) { $installedAfterUpg.displayVersion } else { "none" }
            Record-Check "Q02" "MSI upgrade installation ($verBeforeQ02 -> $upgVer)" $q02Pass `
              "exit=$upgExit; before=$verBeforeQ02; after=$upgAfterStr; servicePresent=$($null -ne $svcAfterUpg)"
            if ($q02Pass) { $script:ActiveMsiForUninstall = $ResolvedUpgrade }
          }
        } elseif (-not [string]::IsNullOrWhiteSpace($DowngradeMsiPath)) {
          if (-not (Test-Path -LiteralPath $DowngradeMsiPath -PathType Leaf)) {
            Record-Check "Q02" "MSI downgrade rejection guard" $false "Downgrade MSI not found at '$DowngradeMsiPath'."
          } else {
            $ResolvedDown = (Resolve-Path -LiteralPath $DowngradeMsiPath).Path
            $downProps = Get-MsiProperties -PathToMsi $ResolvedDown
            $downLog = Join-Path $ResolvedLogDir "q02-downgrade-guard.log"
            $downExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedDown`"") -LogFile $downLog
            $logText = Read-MsiLogText -LogFile $downLog
            $hasExactDowngradeMsg = ($logText -like "*$ExpectedDowngradeMsg*") -or ($logText -match "WIX_DOWNGRADE_DETECTED")
            $installedAfterDown = Get-InstalledVeyonixEntry
            $svcAfterDown = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
            $verUnchanged = ($null -ne $installedAfterDown) -and ($installedAfterDown.displayVersion -eq $verBeforeQ02)
            $q02Pass = ($downExit -in @(1603, 1638)) -and $hasExactDowngradeMsg -and $verUnchanged -and ($null -ne $svcAfterDown)
            Record-Check "Q02" "MSI downgrade rejection guard (exact MSI log verification)" $q02Pass `
              "exit=$downExit; downgradeVer=$($downProps["ProductVersion"]); installedVerUnchanged=$verUnchanged ($verBeforeQ02); exactDowngradeLogEvidence=$hasExactDowngradeMsg; serviceHealthy=$($null -ne $svcAfterDown)"
          }
        } else {
          # Same-MSI re-invocation: verify exact MajorUpgrade error evidence on 1603/1638 (NEVER accept generic 1603)
          $sameLog = Join-Path $ResolvedLogDir "q02-sameversion-guard.log"
          $sameExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedMsi`"") -LogFile $sameLog
          $logText = Read-MsiLogText -LogFile $sameLog
          $hasDowngradeEvidence = ($logText -like "*$ExpectedDowngradeMsg*") -or ($logText -match "WIX_DOWNGRADE_DETECTED") -or ($logText -match "Another version of this product is already installed")
          $hasIdempotentSamePkg = ($sameExit -eq 0) -and ($logText -match "ProductCode|FindRelatedProducts|Skipping action")
          $installedAfterSame = Get-InstalledVeyonixEntry
          $svcAfterSame = Get-Service -Name $ServiceName -ErrorAction SilentlyContinue
          $verUnchanged = ($null -ne $installedAfterSame) -and ($installedAfterSame.displayVersion -eq $verBeforeQ02)
          $msiHasDowngradeGuard = ($msiProps["UpgradeCode"] -eq $ExpectedUpgradeCode)
          $q02Pass = $msiHasDowngradeGuard -and $verUnchanged -and ($null -ne $svcAfterSame) -and (
            (($sameExit -in @(1603, 1638)) -and $hasDowngradeEvidence) -or
            $hasIdempotentSamePkg
          )
          Record-Check "Q02" "MSI same-version guard & version stability (generic 1603 rejected)" $q02Pass `
            "exit=$sameExit; versionUnchanged=$verUnchanged ($verBeforeQ02); downgradeLogEvidence=$hasDowngradeEvidence; samePackageNoOp=$hasIdempotentSamePkg; serviceHealthy=$($null -ne $svcAfterSame)"
        }
      } catch {
        Record-Check "Q02" "MSI upgrade/downgrade guard" $false "Q02 exception: $($_.Exception.Message)"
      }

      # Q03: MSI repair
      try {
        $repairExit = Invoke-MsiExec -Arguments @("/fa", "`"$($script:ActiveMsiForUninstall)`"") -LogFile (Join-Path $ResolvedLogDir "q03-repair.log")
        Record-Check "Q03" "MSI repair (msiexec /fa)" ($repairExit -eq 0) "msiexec /fa exit=$repairExit"
      } catch {
        Record-Check "Q03" "MSI repair (msiexec /fa)" $false "Q03 exception: $($_.Exception.Message)"
      }

      # Q05–Q09: Isolated child process execution + strict record validation
      $daclScript = Join-Path $PSScriptRoot "Test-NtfsDacls.ps1"
      $daclStderrFile = Join-Path $ResolvedLogDir "q05-q09-dacl-stderr.log"
      $daclRun = Invoke-IsolatedChildPowerShellScript -ScriptPath $daclScript `
        -ScriptArguments @("-InstallDir", $InstallDir, "-ProgramDataDir", $ProgramDataDir, "-AgentBinary", $AgentExe, "-TestReparsePointRejection") `
        -StderrLogPath $daclStderrFile
      $daclRecords = Convert-ValidatedChildCheckRecords `
        -SuiteLabel "NTFS DACL & reparse-point suite" `
        -ExpectedCheckIds @("Q05", "Q06", "Q07", "Q08", "Q09") `
        -ChildExitCode $daclRun.ExitCode `
        -RawStdout $daclRun.Stdout `
        -RawStderr $daclRun.Stderr `
        -InvokeError ([string]$daclRun.InvokeError)
      foreach ($rec in $daclRecords) {
        Record-Check $rec.checkId $rec.label ([bool]$rec.passed) $rec.detail ([string]$rec.status)
      }

      # Q10: Windows Service identity verification (NT AUTHORITY\LocalSystem)
      try {
        $svcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
        $q10Pass = ($null -ne $svcCim) -and ($svcCim.StartName -match "^(LocalSystem|NT AUTHORITY\\SYSTEM)$")
        $svcStartName = if ($null -ne $svcCim) { $svcCim.StartName } else { "missing" }
        $svcStartMode = if ($null -ne $svcCim) { $svcCim.StartMode } else { "missing" }
        $svcPathName = if ($null -ne $svcCim) { $svcCim.PathName } else { "missing" }
        Record-Check "Q10" "Service identity verification (LocalSystem)" $q10Pass "StartName=$svcStartName; StartMode=$svcStartMode; PathName=$svcPathName"
      } catch {
        Record-Check "Q10" "Service identity verification (LocalSystem)" $false "Q10 exception: $($_.Exception.Message)"
      }

      # Q11: Windows Service Control Manager (SCM) lifecycle (Running -> Stop -> Start -> Stop)
      $q11Pass = $false
      $q11Detail = ""
      try {
        $svc = Get-Service -Name $ServiceName -ErrorAction Stop
        $initialStatus = $svc.Status.ToString()
        if ($svc.Status -eq "Running") {
          Stop-Service -Name $ServiceName -Force -ErrorAction Stop
          $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
        }
        Start-Service -Name $ServiceName -ErrorAction Stop
        $svc.WaitForStatus("Running", [TimeSpan]::FromSeconds(30))
        $afterStart = (Get-Service -Name $ServiceName).Status.ToString()
        Stop-Service -Name $ServiceName -Force -ErrorAction Stop
        $svc.WaitForStatus("Stopped", [TimeSpan]::FromSeconds(30))
        $q11Pass = ($afterStart -eq "Running")
        $q11Detail = "Initial=$initialStatus; AfterStart=$afterStart; CleanStop=Stopped"
      } catch {
        $q11Detail = "SCM lifecycle failure: $($_.Exception.Message)"
      }
      Record-Check "Q11" "Windows Service Control Manager lifecycle" $q11Pass $q11Detail

      # Q12–Q21: Installed-binary trust provisioning, rotation, revocation, policy delivery, rollback, offline boot & sync
      $lifecycleScript = Join-Path $PSScriptRoot "Test-TrustAndPolicyLifecycle.ps1"
      $lifeStderrFile = Join-Path $ResolvedLogDir "q12-q21-lifecycle-stderr.log"
      $lifeRun = Invoke-IsolatedChildPowerShellScript -ScriptPath $lifecycleScript `
        -ScriptArguments @("-AgentBinary", $AgentExe) `
        -StderrLogPath $lifeStderrFile
      $lifeRecords = Convert-ValidatedChildCheckRecords `
        -SuiteLabel "Trust & policy lifecycle suite" `
        -ExpectedCheckIds @("Q12", "Q13", "Q14", "Q15", "Q16", "Q17", "Q18", "Q19", "Q20", "Q21") `
        -ChildExitCode $lifeRun.ExitCode `
        -RawStdout $lifeRun.Stdout `
        -RawStderr $lifeRun.Stderr `
        -InvokeError ([string]$lifeRun.InvokeError)
      foreach ($rec in $lifeRecords) {
        Record-Check $rec.checkId $rec.label ([bool]$rec.passed) $rec.detail ([string]$rec.status)
      }
    } `
    -ExecuteCleanupQ04AndQ22 {
      $script:CleanupRan = $true
      # Q04: Clean MSI uninstall (guaranteed via try/finally)
      $uninstallLog = Join-Path $ResolvedLogDir "q04-uninstall.log"
      try {
        $uninstallExit = Invoke-MsiExec -Arguments @("/x", "`"$($script:ActiveMsiForUninstall)`"") -LogFile $uninstallLog
        Record-Check "Q04" "MSI clean uninstall (msiexec /x)" ($uninstallExit -eq 0) "msiexec /x exit=$uninstallExit; log=$uninstallLog"
      } catch {
        Record-Check "Q04" "MSI clean uninstall (msiexec /x)" $false "Q04 uninstall exception: $($_.Exception.Message); log=$uninstallLog"
      }

      # Q22: Post-uninstall leftover binary and service inspection (guaranteed via try/finally)
      try {
        $exeStillExists = Test-Path -LiteralPath $AgentExe
        $svcStillExists = $null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)
        $q22Pass = (-not $exeStillExists) -and (-not $svcStillExists)
        Record-Check "Q22" "Clean uninstall & leftover-file/service inspection" $q22Pass "binaryPresent=$exeStillExists; servicePresent=$svcStillExists; programDataPresent=$(Test-Path -LiteralPath $ProgramDataDir)"
      } catch {
        Record-Check "Q22" "Clean uninstall & leftover-file/service inspection" $false "Q22 inspection exception: $($_.Exception.Message)"
      }
    }

  # Backfill any unexecuted mandatory check IDs explicitly as SKIPPED (or BLOCKED if install failed)
  foreach ($cid in $Script:AllMandatoryCheckIds) {
    if (-not $checksById.ContainsKey($cid)) {
      $missingStatus = if (-not $lifecycleState.InstalledByRun) { "BLOCKED" } else { "SKIPPED" }
      $reason = if (-not [string]::IsNullOrWhiteSpace([string]$lifecycleState.BodyError)) {
        "Not executed due to harness error: $($lifecycleState.BodyError)"
      } elseif (-not $lifecycleState.InstalledByRun) {
        "Blocked because Q01 MSI installation did not install the agent."
      } else {
        "Mandatory check was not executed."
      }
      Record-Check $cid "Mandatory qualification check $cid" $false $reason $missingStatus
    }
  }

  $orderedChecks = [System.Collections.Generic.List[object]]::new()
  foreach ($cid in $Script:AllMandatoryCheckIds) {
    $orderedChecks.Add($checksById[$cid]) | Out-Null
  }
  $checksArray = @($orderedChecks.ToArray())
  $summary = Build-QualificationSummary -AllChecks $checksArray -OsClassification $osClassification -SupportedClientSku $osMeta.SupportedClientSku

  $report = New-QualificationReport `
    -MissionId $ResolvedMissionId `
    -MissionIdSpecified $true `
    -AllowPreCleanFlag ([bool]$AllowPreClean) `
    -PreExistingDetected $preExistingDetected `
    -PreCleanPerformed $preCleanPerformed `
    -CleanupGuaranteed ([bool]$script:CleanupRan) `
    -BodyError $lifecycleState.BodyError `
    -CleanupError $lifecycleState.CleanupError `
    -OsMeta $osMeta `
    -OsClassification $osClassification `
    -MsiFilename ([System.IO.Path]::GetFileName($ResolvedMsi)) `
    -ProductVersion $targetMsiVersion `
    -UpgradeCode $ExpectedUpgradeCode `
    -MsiSha256 $MsiSha256 `
    -Summary $summary `
    -Checks $checksArray

  $report | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputReportPath -Encoding UTF8
  Write-Host "Qualification report written to: $OutputReportPath (passed=$($summary.passedChecks) failed=$($summary.failedChecks) skipped=$($summary.skippedChecks) blocked=$($summary.blockedChecks) category=$osClassification)"

  if (-not $summary.allMandatoryExecutedAndPassed) {
    exit 1
  }
}
