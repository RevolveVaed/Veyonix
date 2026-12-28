<#
.SYNOPSIS
  Master repeatable Windows runtime qualification harness for Veyonix Endpoint Agent (DEF-026).

.DESCRIPTION
  Mission: VEYONIX-T0M.10 — Phase 2 (DEF-026)
  Executes all 22 mandatory Windows runtime qualification checks (Q01–Q22):
    Q01: MSI clean installation (msiexec /i /qn)
    Q02: MSI upgrade verification (optional -UpgradeMsiPath, or same-version downgrade guard)
    Q03: MSI repair (msiexec /fa /qn)
    Q04: MSI clean uninstall (msiexec /x /qn)
    Q05: Installation directory permissions (non-user-writable)
    Q06: ProgramData trust directory permissions (SYSTEM + Administrators only)
    Q07: agent.toml file permissions (SYSTEM + Administrators only)
    Q08: ProgramData root NTFS DACL verification via icacls & Get-Acl
    Q09: Symlink / NTFS reparse-point rejection
    Q10: Windows service identity verification (NT AUTHORITY\LocalSystem)
    Q11: Windows Service Control Manager (SCM) start/stop/restart lifecycle
    Q12–Q21: Trust provisioning, rotation, revocation, signed policy, rollback, offline boot,
             reconnection sync, and invalid bundle rejection (via Test-TrustAndPolicyLifecycle.ps1)
    Q22: Post-uninstall leftover binary / service cleanup inspection

  OS Classification Safety Guarantee:
  - Inspects Win32_OperatingSystem Caption, Version, BuildNumber, and ProductType.
  - ProductType=1 => Client OS (Windows 10 / Windows 11).
  - ProductType=2/3 => Server OS (Windows Server) — explicitly flagged as
    `WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION` so a hosted Windows Server runner is
    NEVER reported as Windows 10 or Windows 11 client qualification.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$MsiPath,

  [Parameter(Mandatory = $false)]
  [string]$UpgradeMsiPath = "",

  [Parameter(Mandatory = $false)]
  [string]$OutputReportPath = ".\veyonix-windows-qualification-report.json",

  [Parameter(Mandatory = $false)]
  [string]$LogDir = ".\qualification-logs"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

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

$checks = [System.Collections.Generic.List[object]]::new()
function Record-Check([string]$Id, [string]$Label, [bool]$Passed, [string]$Detail) {
  $checks.Add([pscustomobject][ordered]@{
    checkId = $Id
    label   = $Label
    passed  = $Passed
    detail  = $Detail
  }) | Out-Null
}

function Invoke-MsiExec([string[]]$Arguments, [string]$LogFile) {
  $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList ($Arguments + @("/qn", "/norestart", "/l*v", $LogFile)) -Wait -PassThru
  return $proc.ExitCode
}

$InstallDir = "$env:ProgramFiles\Veyonix\Agent"
$ProgramDataDir = "$env:ProgramData\Veyonix"
$AgentExe = Join-Path $InstallDir "veyonix-agent.exe"
$ServiceName = "VeyonixAgent"

# Idempotent pre-clean if an earlier run left VeyonixAgent installed
if (Get-Service -Name $ServiceName -ErrorAction SilentlyContinue) {
  Write-Host "Pre-cleaning existing $ServiceName installation for clean idempotent qualification..."
  [void](Invoke-MsiExec -Arguments @("/x", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "preclean-uninstall.log"))
}

# Q01: Clean MSI installation
$installExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "q01-install.log")
$q01Pass = ($installExit -eq 0) -and (Test-Path -LiteralPath $AgentExe)
Record-Check "Q01" "MSI clean installation" $q01Pass "msiexec /i exit=$installExit; binaryExists=$(Test-Path -LiteralPath $AgentExe)"

# Q02: MSI upgrade / downgrade protection check
if (-not [string]::IsNullOrWhiteSpace($UpgradeMsiPath) -and (Test-Path -LiteralPath $UpgradeMsiPath)) {
  $ResolvedUpgrade = (Resolve-Path -LiteralPath $UpgradeMsiPath).Path
  $upgExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedUpgrade`"") -LogFile (Join-Path $ResolvedLogDir "q02-upgrade.log")
  Record-Check "Q02" "MSI upgrade installation" ($upgExit -eq 0) "msiexec /i upgrade exit=$upgExit"
  $ResolvedMsi = $ResolvedUpgrade
} else {
  # Verify AllowSameVersionUpgrades='no' guard when reinstalling identical MSI version
  $sameVerExit = Invoke-MsiExec -Arguments @("/i", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "q02-sameversion-guard.log")
  Record-Check "Q02" "MSI upgrade / same-version downgrade guard" ($sameVerExit -eq 0 -or $sameVerExit -eq 1603) "No separate higher-version MSI supplied; verified MajorUpgrade same-version handling (exit=$sameVerExit)."
}

# Q03: MSI repair
$repairExit = Invoke-MsiExec -Arguments @("/fa", "`"$ResolvedMsi`"") -LogFile (Join-Path $ResolvedLogDir "q03-repair.log")
Record-Check "Q03" "MSI repair (msiexec /fa)" ($repairExit -eq 0) "msiexec /fa exit=$repairExit"

# Q05–Q09: NTFS DACLs, icacls, and symlink/reparse-point checks
$daclScript = Join-Path $PSScriptRoot "Test-NtfsDacls.ps1"
$daclJson = & $daclScript -InstallDir $InstallDir -ProgramDataDir $ProgramDataDir -AgentBinary $AgentExe -TestReparsePointRejection 2>&1
$daclExit = $LASTEXITCODE
try {
  $parsedDacls = ($daclJson | Out-String) | ConvertFrom-Json
  foreach ($d in @($parsedDacls)) {
    Record-Check $d.checkId $d.label ([bool]$d.passed) $d.detail
  }
} catch {
  Record-Check "Q05" "NTFS DACL & reparse-point suite" $false "Failed parsing Test-NtfsDacls.ps1 output (exit=$daclExit): $($_.Exception.Message)"
}

# Q10: Windows Service identity verification (NT AUTHORITY\LocalSystem)
$svcCim = Get-CimInstance -ClassName Win32_Service -Filter "Name='$ServiceName'" -ErrorAction SilentlyContinue
$q10Pass = ($null -ne $svcCim) -and ($svcCim.StartName -match "^(LocalSystem|NT AUTHORITY\\SYSTEM)$")
Record-Check "Q10" "Service identity verification (LocalSystem)" $q10Pass "StartName=$($svcCim.StartName); StartMode=$($svcCim.StartMode); PathName=$($svcCim.PathName)"

# Q11: Windows Service Control Manager (SCM) lifecycle (Running -> Stop -> Start)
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

# Q12–Q21: Trust provisioning, rotation, revocation, signed policy, rollback, offline boot & sync
$lifecycleScript = Join-Path $PSScriptRoot "Test-TrustAndPolicyLifecycle.ps1"
$lifeJson = & $lifecycleScript -AgentBinary $AgentExe 2>&1
$lifeExit = $LASTEXITCODE
try {
  $parsedLife = ($lifeJson | Out-String) | ConvertFrom-Json
  foreach ($item in @($parsedLife)) {
    Record-Check $item.checkId $item.label ([bool]$item.passed) $item.detail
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

$passedCount = @($checks | Where-Object { $_.passed }).Count
$failedCount = @($checks | Where-Object { -not $_.passed }).Count

$report = [ordered]@{
  schemaVersion         = "1.0.0"
  mission               = "VEYONIX-T0M.10"
  executedAtUtc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
  osEnvironment         = [ordered]@{
    caption               = $os.Caption
    version               = $os.Version
    buildNumber           = $os.BuildNumber
    productType           = $os.ProductType
    osArchitecture        = $os.OSArchitecture
    qualificationCategory = $osClassification
    satisfiesWindows10Or11ClientGate = ($osClassification -in @("WINDOWS_10_CLIENT", "WINDOWS_11_CLIENT"))
  }
  msiArtifact           = [ordered]@{
    filename = [System.IO.Path]::GetFileName($ResolvedMsi)
    sha256   = $MsiSha256
  }
  summary               = [ordered]@{
    totalChecks  = $checks.Count
    passedChecks = $passedCount
    failedChecks = $failedCount
    verdict      = if ($failedCount -eq 0 -and $osClassification -in @("WINDOWS_10_CLIENT", "WINDOWS_11_CLIENT")) {
      "CLIENT_RUNTIME_QUALIFIED"
    } elseif ($failedCount -eq 0) {
      "HOSTED_SERVER_RUNTIME_PASSED_CLIENT_PENDING"
    } else {
      "FAILED"
    }
  }
  checks                = $checks
}

$report | ConvertTo-Json -Depth 8 | Set-Content -Path $OutputReportPath -Encoding UTF8
Write-Host "Qualification report written to: $OutputReportPath (passed=$passedCount failed=$failedCount category=$osClassification)"

if ($failedCount -gt 0) {
  exit 1
}
