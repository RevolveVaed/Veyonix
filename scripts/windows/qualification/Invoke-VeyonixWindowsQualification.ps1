<#
.SYNOPSIS
  Master repeatable Windows runtime qualification harness for Veyonix Endpoint Agent
  (DEF-026 / T0M11-REV-003 / T0M11-REV-005).

.DESCRIPTION
  Executes all 22 mandatory Windows runtime qualification checks (Q01–Q22) exclusively against
  the installed Veyonix MSI and installed `veyonix-agent.exe` binary (ZERO Rust/Cargo/source
  checkout required on clean Windows 10/11 client VMs):
    Q01: MSI clean installation (msiexec /i /qn)
    Q02: MSI upgrade (-UpgradeMsiPath) or precise downgrade/same-version guard (-DowngradeMsiPath
         or MSI log verification; generic exit 1603 without exact WiX downgrade evidence FAILS)
    Q03: MSI repair (msiexec /fa /qn)
    Q04: MSI clean uninstall (msiexec /x /qn)
    Q05–Q09: NTFS DACLs, icacls, and live installed-binary symlink/NTFS-junction rejection
    Q10: Windows service identity verification (NT AUTHORITY\LocalSystem)
    Q11: Windows Service Control Manager (SCM) start/stop/restart lifecycle
    Q12–Q21: Installed-binary trust provisioning, rotation, revocation, signed policy delivery,
             rollback, offline boot LKG, reconnection sync, and invalid bundle rejection
    Q22: Post-uninstall leftover binary / service cleanup inspection

  Safety Guarantees (T0M11-REV-005):
  - `-AllowPreClean` defaults to `$false`. If ANY pre-existing Veyonix installation or
    service is detected without `-AllowPreClean`, the harness STOPS SAFELY without touching
    or uninstalling the existing installation.
  - Verifies MSI `UpgradeCode` (`{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}`) and `ProductName`
    before performing any install or opt-in pre-clean.
  - OS Classification Safety: `ProductType == 1` => Client OS (Windows 10 / 11);
    `ProductType != 1` => `WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION`.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$MsiPath,

  [Parameter(Mandatory = $false)]
  [string]$UpgradeMsiPath = "",

  [Parameter(Mandatory = $false)]
  [string]$DowngradeMsiPath = "",

  [Parameter(Mandatory = $false)]
  [switch]$AllowPreClean,

  [Parameter(Mandatory = $false)]
  [string]$OutputReportPath = ".\veyonix-windows-qualification-report.json",

  [Parameter(Mandatory = $false)]
  [string]$LogDir = ".\qualification-logs"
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

# Verify elevation (Administrator privileges required for per-machine MSI & SCM)
$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
  throw "ELEVATION_REQUIRED: Run Invoke-VeyonixWindowsQualification.ps1 from an elevated Administrator PowerShell session."
}

$ResolvedMsi = (Resolve-Path -LiteralPath $MsiPath).Path
$MsiSha256 = (Get-FileHash -LiteralPath $ResolvedMsi -Algorithm SHA256).Hash.ToLowerInvariant()
New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$ResolvedLogDir = (Resolve-Path -LiteralPath $LogDir).Path

# Authoritative OS identification (NEVER conflate Windows Server with Windows 10/11)
$os = Get-CimInstance -ClassName Win32_OperatingSystem
$isClientOs = ($os.ProductType -eq 1)
$osClassification = if ($isClientOs -and $os.Caption -match "Windows 11") {
  "WINDOWS_11_CLIENT"
} elseif ($isClientOs -and $os.Caption -match "Windows 10") {
  "WINDOWS_10_CLIENT"
} else {
  "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"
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
    schemaVersion         = "1.1.0"
    mission               = "VEYONIX-T0M.11"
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
      caption                           = $os.Caption
      version                           = $os.Version
      buildNumber                       = $os.BuildNumber
      productType                       = $os.ProductType
      osArchitecture                    = $os.OSArchitecture
      qualificationCategory             = $osClassification
      satisfiesWindows10Or11ClientGate  = $false
    }
    summary               = [ordered]@{
      totalChecks  = 0
      passedChecks = 0
      failedChecks = 0
      verdict      = "BLOCKED_EXISTING_INSTALLATION"
      detail       = "SAFETY_BLOCK: Existing Veyonix Agent installation detected. Re-run with explicit -AllowPreClean ONLY on a disposable qualification machine."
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

$checks = [System.Collections.Generic.List[object]]::new()
function Record-Check([string]$Id, [string]$Label, [bool]$Passed, [string]$Detail, [string]$Status = "") {
  $resolvedStatus = if (-not [string]::IsNullOrWhiteSpace($Status)) { $Status } elseif ($Passed) { "PASS" } else { "FAIL" }
  $checks.Add([pscustomobject][ordered]@{
    checkId = $Id
    label   = $Label
    status  = $resolvedStatus
    passed  = ($Passed -and ($resolvedStatus -eq "PASS"))
    detail  = $Detail
  }) | Out-Null
}

# Q01: Clean MSI installation
$installExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "q01-install.log")
$installedAfterQ01 = Get-InstalledVeyonixEntry
$q01Pass = ($installExit -eq 0) -and (Test-Path -LiteralPath $AgentExe) -and ($null -ne $installedAfterQ01)
$q01VerStr = if ($null -ne $installedAfterQ01) { $installedAfterQ01.displayVersion } else { "none" }
Record-Check "Q01" "MSI clean installation" $q01Pass "msiexec /i exit=$installExit; binaryExists=$(Test-Path -LiteralPath $AgentExe); installedVersion=$q01VerStr"

# Q02: Precise MSI upgrade or downgrade/same-version guard (T0M11-REV-005 Issue B)
$verBeforeQ02 = if ($null -ne $installedAfterQ01) { $installedAfterQ01.displayVersion } else { $targetMsiVersion }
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
    if ($q02Pass) { $ResolvedMsi = $ResolvedUpgrade }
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

# Q03: MSI repair
$repairExit = Invoke-MsiExec -Arguments @("/fa", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "q03-repair.log")
Record-Check "Q03" "MSI repair (msiexec /fa)" ($repairExit -eq 0) "msiexec /fa exit=$repairExit"

# Q05–Q09: NTFS DACLs, icacls, and live installed-binary symlink/NTFS-junction rejection
$daclScript = Join-Path $PSScriptRoot "Test-NtfsDacls.ps1"
$daclStderrFile = Join-Path $ResolvedLogDir "q05-q09-dacl-stderr.log"
$prevEap = $ErrorActionPreference
try {
  $ErrorActionPreference = "Continue"
  $daclJson = & $daclScript -InstallDir $InstallDir -ProgramDataDir $ProgramDataDir -AgentBinary $AgentExe -TestReparsePointRejection 2> $daclStderrFile
  $daclExit = $LASTEXITCODE
} finally {
  $ErrorActionPreference = $prevEap
}
try {
  $parsedDacls = ($daclJson | Out-String) | ConvertFrom-Json
  foreach ($d in @($parsedDacls)) {
    Record-Check $d.checkId $d.label ([bool]$d.passed) $d.detail ([string]$d.status)
  }
} catch {
  Record-Check "Q05" "NTFS DACL & reparse-point suite" $false "Failed parsing Test-NtfsDacls.ps1 output (exit=$daclExit): $($_.Exception.Message)"
}

# Q10: Windows Service identity verification (NT AUTHORITY\LocalSystem)
$svcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
$q10Pass = ($null -ne $svcCim) -and ($svcCim.StartName -match "^(LocalSystem|NT AUTHORITY\\SYSTEM)$")
$svcStartName = if ($null -ne $svcCim) { $svcCim.StartName } else { "missing" }
$svcStartMode = if ($null -ne $svcCim) { $svcCim.StartMode } else { "missing" }
$svcPathName = if ($null -ne $svcCim) { $svcCim.PathName } else { "missing" }
Record-Check "Q10" "Service identity verification (LocalSystem)" $q10Pass "StartName=$svcStartName; StartMode=$svcStartMode; PathName=$svcPathName"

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
$prevEap = $ErrorActionPreference
try {
  $ErrorActionPreference = "Continue"
  $lifeJson = & $lifecycleScript -AgentBinary $AgentExe 2> $lifeStderrFile
  $lifeExit = $LASTEXITCODE
} finally {
  $ErrorActionPreference = $prevEap
}
try {
  $parsedLife = ($lifeJson | Out-String) | ConvertFrom-Json
  foreach ($item in @($parsedLife)) {
    Record-Check $item.checkId $item.label ([bool]$item.passed) $item.detail ([string]$item.status)
  }
} catch {
  Record-Check "Q12" "Trust & policy lifecycle suite" $false "Failed parsing Test-TrustAndPolicyLifecycle.ps1 output (exit=$lifeExit): $($_.Exception.Message)"
}

# Q04: Clean MSI uninstall
$uninstallExit = Invoke-MsiExec -Arguments @("/x", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "q04-uninstall.log")
Record-Check "Q04" "MSI clean uninstall (msiexec /x)" ($uninstallExit -eq 0) "msiexec /x exit=$uninstallExit"

# Q22: Post-uninstall leftover binary and service inspection
$exeStillExists = Test-Path -LiteralPath $AgentExe
$svcStillExists = $null -ne (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue)
$q22Pass = (-not $exeStillExists) -and (-not $svcStillExists)
Record-Check "Q22" "Clean uninstall & leftover-file/service inspection" $q22Pass "binaryPresent=$exeStillExists; servicePresent=$svcStillExists; programDataPresent=$(Test-Path -LiteralPath $ProgramDataDir)"

$passedCount = @($checks | Where-Object { $_.passed -and $_.status -eq "PASS" }).Count
$skippedCount = @($checks | Where-Object { $_.status -eq "SKIPPED" }).Count
$failedCount = @($checks | Where-Object { -not $_.passed -and $_.status -ne "SKIPPED" }).Count
$allMandatoryExecutedAndPassed = ($checks.Count -ge 22) -and ($failedCount -eq 0) -and ($skippedCount -eq 0)

$report = [ordered]@{
  schemaVersion         = "1.1.0"
  mission               = "VEYONIX-T0M.11"
  executedAtUtc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
  safetyControls        = [ordered]@{
    allowPreClean       = [bool]$AllowPreClean
    preExistingDetected = $preExistingDetected
    preCleanPerformed   = $preCleanPerformed
  }
  osEnvironment         = [ordered]@{
    caption                          = $os.Caption
    version                          = $os.Version
    buildNumber                      = $os.BuildNumber
    productType                      = $os.ProductType
    osArchitecture                   = $os.OSArchitecture
    qualificationCategory            = $osClassification
    satisfiesWindows10Or11ClientGate = ($allMandatoryExecutedAndPassed -and ($osClassification -in @("WINDOWS_10_CLIENT", "WINDOWS_11_CLIENT")))
  }
  msiArtifact           = [ordered]@{
    filename       = [System.IO.Path]::GetFileName($ResolvedMsi)
    productVersion = $targetMsiVersion
    upgradeCode    = $ExpectedUpgradeCode
    sha256         = $MsiSha256
  }
  summary               = [ordered]@{
    totalChecks  = $checks.Count
    passedChecks = $passedCount
    failedChecks = $failedCount
    skippedChecks = $skippedCount
    verdict      = if ($allMandatoryExecutedAndPassed -and $osClassification -in @("WINDOWS_10_CLIENT", "WINDOWS_11_CLIENT")) {
      "CLIENT_RUNTIME_QUALIFIED"
    } elseif ($allMandatoryExecutedAndPassed) {
      "HOSTED_SERVER_RUNTIME_PASSED_CLIENT_PENDING"
    } else {
      "FAILED"
    }
  }
  checks                = $checks
}

$report | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputReportPath -Encoding UTF8
Write-Host "Qualification report written to: $OutputReportPath (passed=$passedCount failed=$failedCount skipped=$skippedCount category=$osClassification)"

if (-not $allMandatoryExecutedAndPassed) {
  exit 1
}
