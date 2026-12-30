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
  [switch]$LibraryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$ExpectedUpgradeCode = "{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}"
$ExpectedProductName = "Veyonix Endpoint Agent"
$ExpectedPublisher = "Veyonix Engineering"
$ExpectedDowngradeMsg = "A newer or equal version of Veyonix Endpoint Agent is already installed. Downgrades are prohibited."
$InstallDir = "$env:ProgramFiles\Veyonix\Agent"
$ProgramDataDir = "$env:ProgramData\Veyonix"
$AgentExe = Join-Path $InstallDir "veyonix-agent.exe"
$ServiceName = "VeyonixAgent"
$Script:AllowedCheckStatuses = @("PASS", "FAIL", "SKIPPED", "BLOCKED")
$Script:AllMandatoryCheckIds = @(
  "Q01","Q02","Q03","Q04","Q05","Q06","Q07","Q08","Q09","Q10","Q11",
  "Q12","Q13","Q14","Q15","Q16","Q17","Q18","Q19","Q20","Q21","Q22"
)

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

function Get-WindowsClientSupportAssessment(
  [int]$ProductType,
  [string]$Caption,
  [int]$BuildNumber,
  [string]$DisplayVersion = "",
  [string]$EditionId = "",
  [string]$LicensingStatus = "Unknown",
  [bool]$EsuAddonLicensed = $false,
  [bool]$AvdOrWindows365Entitled = $false
) {
  $isClientOs = ($ProductType -eq 1)
  $edNorm = if ([string]::IsNullOrWhiteSpace($EditionId)) { "" } else { $EditionId.Trim() }
  $dvNorm = if ([string]::IsNullOrWhiteSpace($DisplayVersion)) { "" } else { $DisplayVersion.Trim().ToUpperInvariant() }
  $licNorm = if ([string]::IsNullOrWhiteSpace($LicensingStatus)) { "Unknown" } else { $LicensingStatus.Trim() }

  if (-not $isClientOs) {
    return [pscustomobject][ordered]@{
      IsClientOs            = $false
      QualificationCategory = "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"
      SupportedClientSku    = $false
      EsuVerified           = $false
      SupportReason         = "Non-client OS (ProductType=$ProductType); Windows Server never satisfies RG-09."
    }
  }

  $isWin11 = ($BuildNumber -ge 22000) -or ($Caption -match "Windows 11")
  $isWin10 = (-not $isWin11) -and (($BuildNumber -ge 10240 -and $BuildNumber -lt 22000) -or ($Caption -match "Windows 10"))
  $isLicensed = ($licNorm -eq "Licensed")
  $isEntOrEdu = ($edNorm -match "^(Enterprise|Education|IoTEnterprise)")
  $isCommercialEligible = $isEntOrEdu -or ($edNorm -match "^Professional")

  if ($isWin11) {
    if (-not $isLicensed) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $false
        SupportReason         = "Windows 11 client is not actively licensed (licensingStatus='$licNorm')."
      }
    }
    if ($BuildNumber -ge 26300) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $true
        EsuVerified           = $false
        SupportReason         = "Supported Windows 11 26H2+ client (build $BuildNumber, edition '$edNorm', EOS 2028-10-10 Home/Pro or 2029-10-09 Ent/Edu)."
      }
    }
    if ($BuildNumber -ge 26200) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $true
        EsuVerified           = $false
        SupportReason         = "Supported Windows 11 25H2 client (build $BuildNumber, edition '$edNorm', EOS 2027-10-12 Home/Pro or 2028-10-10 Ent/Edu)."
      }
    }
    if ($BuildNumber -ge 26100) {
      if ($isEntOrEdu) {
        return [pscustomobject][ordered]@{
          IsClientOs            = $true
          QualificationCategory = "WINDOWS_11_CLIENT"
          SupportedClientSku    = $true
          EsuVerified           = $false
          SupportReason         = "Supported Windows 11 24H2 Enterprise/Education/LTSC client (build $BuildNumber, edition '$edNorm', EOS 2027-10-12 or LTSC 2029-10-09)."
        }
      }
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $false
        SupportReason         = "Unsupported Windows 11 24H2 (build $BuildNumber) edition '$edNorm': Home/Pro reached End of Updates on 2026-10-13; only Enterprise/Education/LTSC remain supported."
      }
    }
    return [pscustomobject][ordered]@{
      IsClientOs            = $true
      QualificationCategory = "WINDOWS_11_CLIENT"
      SupportedClientSku    = $false
      EsuVerified           = $false
      SupportReason         = "Unsupported or out-of-servicing Windows 11 build ($BuildNumber)."
    }
  }

  if ($isWin10) {
    $esuVerified = ($EsuAddonLicensed -or $AvdOrWindows365Entitled)
    if ($BuildNumber -ne 19045 -or ($dvNorm -ne "" -and $dvNorm -ne "22H2")) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $esuVerified
        SupportReason         = "Unsupported Windows 10 build/version (build=$BuildNumber, displayVersion='$dvNorm'; required 22H2 build 19045)."
      }
    }
    if (-not $isCommercialEligible) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $esuVerified
        SupportReason         = "Windows 10 edition '$edNorm' is not an eligible commercial ESU edition (Enterprise, Education, or managed Pro required)."
      }
    }
    if (-not $isLicensed) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $esuVerified
        SupportReason         = "Windows 10 22H2 client is not actively licensed (licensingStatus='$licNorm')."
      }
    }
    if (-not $esuVerified) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $false
        SupportReason         = "Windows 10 mainstream support ended 2025-10-14; active commercial ESU add-on license or verified AVD/Windows 365 ESU entitlement is required (installed KB alone is insufficient)."
      }
    }
    $esuMode = if ($EsuAddonLicensed) { "Licensed ESU Add-On" } else { "AVD/Windows 365 ESU Entitlement" }
    return [pscustomobject][ordered]@{
      IsClientOs            = $true
      QualificationCategory = "WINDOWS_10_CLIENT"
      SupportedClientSku    = $true
      EsuVerified           = $true
      SupportReason         = "Supported Windows 10 22H2 (build 19045, edition '$edNorm') with active ESU coverage ($esuMode)."
    }
  }

  return [pscustomobject][ordered]@{
    IsClientOs            = $true
    QualificationCategory = "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"
    SupportedClientSku    = $false
    EsuVerified           = $false
    SupportReason         = "Unrecognized Windows client version (caption='$Caption', build=$BuildNumber)."
  }
}

function Get-HostOsAuditMetadata([object]$OsCim) {
  $cvPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
  $displayVersion = ""
  $editionId = ""
  $ubr = $null
  try {
    $cv = Get-ItemProperty -Path $cvPath -ErrorAction Stop
    if ($cv.PSObject.Properties.Match("DisplayVersion").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$cv.DisplayVersion)) {
      $displayVersion = [string]$cv.DisplayVersion
    } elseif ($cv.PSObject.Properties.Match("ReleaseId").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$cv.ReleaseId)) {
      $displayVersion = [string]$cv.ReleaseId
    }
    if ($cv.PSObject.Properties.Match("EditionID").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$cv.EditionID)) {
      $editionId = [string]$cv.EditionID
    }
    if ($cv.PSObject.Properties.Match("UBR").Count -gt 0 -and $null -ne $cv.UBR) {
      $ubr = [int]$cv.UBR
    }
  } catch {
    $null = $_
  }

  # Read strictly non-secret activation state enum (NEVER read or emit PartialProductKey / ProductKeyID)
  $statusMap = @{
    0 = "Unlicensed"
    1 = "Licensed"
    2 = "OOBGrace"
    3 = "OOTGrace"
    4 = "NonGenuineGrace"
    5 = "Notification"
    6 = "ExtendedGrace"
  }
  $licensingStatus = "Unknown"
  $esuAddonLicensed = $false
  try {
    $slpItems = @(Get-CimInstance -ClassName SoftwareLicensingProduct -Filter "ApplicationID='55c92734-d682-4d71-98e3-d6ec3f16059f'" -ErrorAction SilentlyContinue |
      Select-Object Name, LicenseStatus)
    $osEntries = @($slpItems | Where-Object { $_.Name -match "Windows" -and $_.Name -notmatch "Extended Security Updates|ESU" -and $null -ne $_.LicenseStatus })
    $licensedOs = @($osEntries | Where-Object { [int]$_.LicenseStatus -eq 1 })
    if ($licensedOs.Count -gt 0) {
      $licensingStatus = "Licensed"
    } else {
      $nonZero = @($osEntries | Where-Object { [int]$_.LicenseStatus -ne 0 })
      if ($nonZero.Count -gt 0) {
        $code = [int]$nonZero[0].LicenseStatus
        $licensingStatus = if ($statusMap.ContainsKey($code)) { $statusMap[$code] } else { "StatusCode_$code" }
      } elseif ($osEntries.Count -gt 0) {
        $licensingStatus = "Unlicensed"
      }
    }
    $esuLicensedEntries = @($slpItems | Where-Object { $_.Name -match "Extended Security Updates|ESU" -and $null -ne $_.LicenseStatus -and [int]$_.LicenseStatus -eq 1 })
    $esuAddonLicensed = ($esuLicensedEntries.Count -gt 0)
  } catch {
    $null = $_
  }

  $buildInt = 0
  [void][int]::TryParse([string]$OsCim.BuildNumber, [ref]$buildInt)
  $fullBuild = if ($null -ne $ubr) { "$($OsCim.Version).$ubr" } else { [string]$OsCim.Version }
  $assessment = Get-WindowsClientSupportAssessment `
    -ProductType ([int]$OsCim.ProductType) `
    -Caption ([string]$OsCim.Caption) `
    -BuildNumber $buildInt `
    -DisplayVersion $displayVersion `
    -EditionId $editionId `
    -LicensingStatus $licensingStatus `
    -EsuAddonLicensed $esuAddonLicensed `
    -AvdOrWindows365Entitled $false

  return [pscustomobject][ordered]@{
    Caption               = [string]$OsCim.Caption
    Version               = [string]$OsCim.Version
    BuildNumber           = [string]$OsCim.BuildNumber
    Ubr                   = $ubr
    FullBuild             = $fullBuild
    DisplayVersion        = $displayVersion
    EditionId             = $editionId
    ProductType           = [int]$OsCim.ProductType
    OsArchitecture        = [string]$OsCim.OSArchitecture
    LicensingStatus       = $licensingStatus
    EsuAddonLicensed      = $esuAddonLicensed
    QualificationCategory = $assessment.QualificationCategory
    SupportedClientSku    = [bool]$assessment.SupportedClientSku
    SupportAssessment     = $assessment.SupportReason
  }
}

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
    $blockReport = [ordered]@{
      schemaVersion         = "1.3.0"
      mission               = "VEYONIX-T0M.21"
      executedAtUtc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
      releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
      safetyControls        = [ordered]@{
        allowPreClean       = $false
        preExistingDetected = $true
        preCleanPerformed   = $false
        existingService     = ($null -ne $existingSvc)
        existingRegistry    = $existingReg
        existingBinary      = $existingBin
      }
      osEnvironment         = [ordered]@{
        caption                          = $osMeta.Caption
        version                          = $osMeta.Version
        buildNumber                      = $osMeta.BuildNumber
        ubr                              = $osMeta.Ubr
        fullBuild                        = $osMeta.FullBuild
        displayVersion                   = $osMeta.DisplayVersion
        editionId                        = $osMeta.EditionId
        productType                      = $osMeta.ProductType
        osArchitecture                   = $osMeta.OsArchitecture
        licensingStatus                  = $osMeta.LicensingStatus
        esuAddonLicensed                 = $osMeta.EsuAddonLicensed
        supportedClientSku               = $osMeta.SupportedClientSku
        supportAssessment                = $osMeta.SupportAssessment
        qualificationCategory            = $osClassification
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

  $report = [ordered]@{
    schemaVersion         = "1.3.0"
    mission               = "VEYONIX-T0M.21"
    executedAtUtc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
    safetyControls        = [ordered]@{
      allowPreClean       = [bool]$AllowPreClean
      preExistingDetected = $preExistingDetected
      preCleanPerformed   = $preCleanPerformed
      cleanupGuaranteed   = [bool]$script:CleanupRan
      bodyError           = $lifecycleState.BodyError
      cleanupError        = $lifecycleState.CleanupError
    }
    osEnvironment         = [ordered]@{
      caption                          = $osMeta.Caption
      version                          = $osMeta.Version
      buildNumber                      = $osMeta.BuildNumber
      ubr                              = $osMeta.Ubr
      fullBuild                        = $osMeta.FullBuild
      displayVersion                   = $osMeta.DisplayVersion
      editionId                        = $osMeta.EditionId
      productType                      = $osMeta.ProductType
      osArchitecture                   = $osMeta.OsArchitecture
      licensingStatus                  = $osMeta.LicensingStatus
      esuAddonLicensed                 = $osMeta.EsuAddonLicensed
      supportedClientSku               = $osMeta.SupportedClientSku
      supportAssessment                = $osMeta.SupportAssessment
      qualificationCategory            = $osClassification
      satisfiesWindows10Or11ClientGate = ($summary.allMandatoryExecutedAndPassed -and $osMeta.SupportedClientSku -and ($osClassification -in @("WINDOWS_10_CLIENT", "WINDOWS_11_CLIENT")))
    }
    msiArtifact           = [ordered]@{
      filename       = [System.IO.Path]::GetFileName($ResolvedMsi)
      productVersion = $targetMsiVersion
      upgradeCode    = $ExpectedUpgradeCode
      sha256         = $MsiSha256
    }
    summary               = [ordered]@{
      totalChecks           = $summary.totalChecks
      passedChecks          = $summary.passedChecks
      failedChecks          = $summary.failedChecks
      skippedChecks         = $summary.skippedChecks
      blockedChecks         = $summary.blockedChecks
      missingMandatoryCount = $summary.missingMandatoryCount
      duplicateCheckCount   = $summary.duplicateCheckCount
      verdict               = $summary.verdict
    }
    checks                = $checksArray
  }

  $report | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputReportPath -Encoding UTF8
  Write-Host "Qualification report written to: $OutputReportPath (passed=$($summary.passedChecks) failed=$($summary.failedChecks) skipped=$($summary.skippedChecks) blocked=$($summary.blockedChecks) category=$osClassification)"

  if (-not $summary.allMandatoryExecutedAndPassed) {
    exit 1
  }
}
