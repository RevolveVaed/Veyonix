<#
.SYNOPSIS
  Mandatory child-process CLI regression suite for `Verify-ClientQualificationReports.ps1`
  (`DEF-T0M24-003`).

.DESCRIPTION
  Executes `Verify-ClientQualificationReports.ps1` exclusively as a real standalone
  child PowerShell process (`pwsh -NoProfile -File ...`) — NEVER dot-sourcing or
  calling internal helper functions — to prove that standalone CLI invocation genuinely
  executes verification, outputs structured JSON, and fails closed with non-zero exit codes.

  Covers all 9 mandatory CLI scenarios:
    1. Valid synthetic evidence fixture -> exit 0, RG09_QUALIFIED
    2. Missing report -> exit != 0
    3. Malformed JSON -> exit != 0, INVALID_JSON
    4. Duplicate or missing environment -> exit != 0
    5. Wrong ProductType (Windows Server ProductType=3) -> exit != 0, NON_CLIENT_OS
    6. Invalid licensing evidence -> exit != 0, UNSUPPORTED_OR_UNLICENSED_CLIENT
    7. Windows 10 missing ESU evidence -> exit != 0, UNSUPPORTED_OR_UNLICENSED_CLIENT
    8. Schema mismatch (wrong schemaVersion & missing section) -> exit != 0
    9. Incomplete Q01-Q22 results -> exit != 0, INCOMPLETE_CHECKS / CHECK_FAILURES
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$verifierScript = (Resolve-Path (Join-Path $PSScriptRoot "Verify-ClientQualificationReports.ps1")).Path
$pwshExe = (Get-Process -Id $PID).Path
if ([string]::IsNullOrWhiteSpace($pwshExe)) { $pwshExe = (Get-Command "pwsh").Source }

function Format-ChildArgument([string]$Value) {
  if ($null -eq $Value) { return '""' }
  if ($Value -match '[\s"]') {
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
  }
  return $Value
}

function Invoke-VerifierSubprocess([string[]]$CliArgs) {
  $allArgs = @("-NoProfile", "-NonInteractive", "-File", $verifierScript) + @($CliArgs)
  $psi = [System.Diagnostics.ProcessStartInfo]::new()
  $psi.FileName = $pwshExe
  $psi.Arguments = (@($allArgs | ForEach-Object { Format-ChildArgument -Value $_ }) -join " ")
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  $proc = [System.Diagnostics.Process]::Start($psi)
  try {
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $raw = $stdoutTask.GetAwaiter().GetResult().Trim()
    $errRaw = $stderrTask.GetAwaiter().GetResult().Trim()
    $code = $proc.ExitCode
  } finally {
    $proc.Dispose()
  }
  $parsed = $null
  if (-not [string]::IsNullOrWhiteSpace($raw)) {
    try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null }
  }
  return [pscustomobject]@{ ExitCode = $code; Raw = $raw; Stderr = $errRaw; Json = $parsed }
}

$allCheckIds = @(
  "Q01","Q02","Q03","Q04","Q05","Q06","Q07","Q08","Q09","Q10","Q11",
  "Q12","Q13","Q14","Q15","Q16","Q17","Q18","Q19","Q20","Q21","Q22"
)
$fullPassChecks = @(foreach ($id in $allCheckIds) {
  [ordered]@{ checkId = $id; label = "Check $id"; status = "PASS"; passed = $true; detail = "PASS" }
})
$msiHash = "c" * 64

function New-CliFixture(
  [string]$Path,
  [hashtable]$OsOverrides = @{},
  [string]$SchemaVersion = "1.3.0",
  [object[]]$Checks = $null,
  [string]$Verdict = "CLIENT_RUNTIME_QUALIFIED",
  [bool]$DropSafetySection = $false
) {
  $useChecks = if ($null -eq $Checks) { $fullPassChecks } else { $Checks }
  $osEnv = [ordered]@{
    caption                          = "Microsoft Windows 11 Enterprise Evaluation"
    version                          = "10.0.26300"
    buildNumber                      = "26300"
    ubr                              = 9457
    fullBuild                        = "10.0.26300.9457"
    displayVersion                   = "26H2"
    editionId                        = "EnterpriseEval"
    productType                      = 1
    osArchitecture                   = "64-bit"
    licensingStatus                  = "Licensed"
    esuAddonLicensed                 = $false
    supportedClientSku               = $true
    supportAssessment                = "Supported"
    qualificationCategory            = "WINDOWS_11_CLIENT"
    satisfiesWindows10Or11ClientGate = $true
  }
  foreach ($k in $OsOverrides.Keys) { $osEnv[$k] = $OsOverrides[$k] }

  $doc = [ordered]@{
    schemaVersion         = $SchemaVersion
    mission               = "VEYONIX-T0M.25"
    executedAtUtc         = "2026-12-31T06:00:00Z"
    releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
    osEnvironment         = $osEnv
    msiArtifact           = [ordered]@{
      filename       = "veyonix-agent-0.1.0-x64.msi"
      productVersion = "0.1.0"
      upgradeCode    = "{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}"
      sha256         = $msiHash
    }
    summary               = [ordered]@{
      totalChecks           = @($useChecks).Count
      passedChecks          = @($useChecks | Where-Object { $_.passed }).Count
      failedChecks          = @($useChecks | Where-Object { -not $_.passed }).Count
      skippedChecks         = 0
      blockedChecks         = 0
      missingMandatoryCount = (22 - @($useChecks).Count)
      duplicateCheckCount   = 0
      verdict               = $Verdict
    }
    checks                = $useChecks
  }
  if (-not $DropSafetySection) {
    $doc["safetyControls"] = [ordered]@{
      allowPreClean       = $false
      preExistingDetected = $false
      preCleanPerformed   = $false
      cleanupGuaranteed   = $true
      bodyError           = $null
      cleanupError        = $null
    }
  }
  $doc | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $Path -Encoding UTF8
}

$results = [System.Collections.Generic.List[object]]::new()
function Assert-Case([string]$Name, [scriptblock]$Body) {
  try {
    & $Body
    $results.Add([pscustomobject][ordered]@{ name = $Name; passed = $true; detail = "PASS" }) | Out-Null
  } catch {
    $results.Add([pscustomobject][ordered]@{ name = $Name; passed = $false; detail = $_.Exception.Message }) | Out-Null
  }
}
function Assert-True([bool]$Cond, [string]$Msg) {
  if (-not $Cond) { throw "ASSERTION_FAILED: $Msg" }
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veyonix-verifier-cli-tests-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
  $win10Valid = Join-Path $tmpDir "win10-valid.json"
  New-CliFixture -Path $win10Valid -OsOverrides @{
    caption               = "Microsoft Windows 10 Enterprise"
    version               = "10.0.19045"
    buildNumber           = "19045"
    displayVersion        = "22H2"
    editionId             = "Enterprise"
    esuAddonLicensed      = $true
    qualificationCategory = "WINDOWS_10_CLIENT"
  }
  $win11Valid = Join-Path $tmpDir "win11-valid.json"
  New-CliFixture -Path $win11Valid

  # 1. Valid synthetic evidence fixture: exit 0 + RG09_QUALIFIED
  Assert-Case "cli_01_valid_synthetic_evidence_exits_0_and_qualifies" {
    $r = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $win11Valid, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r.ExitCode -eq 0) "Expected exit 0, got $($r.ExitCode): $($r.Raw)"
    Assert-True ($null -ne $r.Json -and $r.Json.rg09Qualified -and $r.Json.verdict -eq "RG09_QUALIFIED") "Expected RG09_QUALIFIED JSON payload"
  }

  # 2. Missing report: non-zero exit
  Assert-Case "cli_02_missing_report_exits_nonzero" {
    $missing = Join-Path $tmpDir "does-not-exist.json"
    $r = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $missing, "-Win11ReportPaths", $win11Valid, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit for missing Win10 report, got $($r.ExitCode)"
    Assert-True ($null -ne $r.Json -and (-not $r.Json.rg09Qualified) -and (($r.Json.errors -join " ") -like "*Missing qualification report file*")) "Expected Missing report error in JSON"
  }

  # 3. Malformed JSON: non-zero exit
  Assert-Case "cli_03_malformed_json_exits_nonzero" {
    $badJson = Join-Path $tmpDir "malformed.json"
    Set-Content -LiteralPath $badJson -Value "{ not valid json" -Encoding UTF8
    $r = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $badJson, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit for malformed JSON"
    Assert-True ($null -ne $r.Json -and (($r.Json.errors -join " ") -like "*INVALID_JSON*")) "Expected INVALID_JSON error"
  }

  # 4. Duplicate or missing environment: non-zero exit
  Assert-Case "cli_04_duplicate_or_missing_environment_exits_nonzero" {
    # 4a. Missing Win11 environment completely
    $rMissing = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($rMissing.ExitCode -ne 0) "Expected non-zero exit when Win11ReportPaths is omitted"

    # 4b. Duplicate Win10 report passed as Win11 report
    $rDup = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $win10Valid, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($rDup.ExitCode -ne 0) "Expected non-zero exit when same report is duplicated across environments"
    Assert-True ($null -ne $rDup.Json -and (($rDup.Json.errors -join " ") -like "*DUPLICATE_ENVIRONMENT_REPORT*")) "Expected DUPLICATE_ENVIRONMENT_REPORT error"
  }

  # 5. Wrong ProductType (Windows Server ProductType=3): non-zero exit
  Assert-Case "cli_05_wrong_product_type_exits_nonzero" {
    $srv = Join-Path $tmpDir "win-server.json"
    New-CliFixture -Path $srv -OsOverrides @{ caption = "Microsoft Windows Server 2025 Datacenter"; productType = 3; editionId = "ServerDatacenter" }
    $r = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $srv, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit for ProductType=3"
    Assert-True ($null -ne $r.Json -and (($r.Json.errors -join " ") -like "*NON_CLIENT_OS*")) "Expected NON_CLIENT_OS error"
  }

  # 6. Invalid licensing evidence: non-zero exit
  Assert-Case "cli_06_invalid_licensing_exits_nonzero" {
    $unlic = Join-Path $tmpDir "win11-unlicensed.json"
    New-CliFixture -Path $unlic -OsOverrides @{ licensingStatus = "Unknown" }
    $r = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $unlic, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit for licensingStatus=Unknown"
    Assert-True ($null -ne $r.Json -and (($r.Json.errors -join " ") -like "*UNSUPPORTED_OR_UNLICENSED_CLIENT*")) "Expected UNSUPPORTED_OR_UNLICENSED_CLIENT error"
  }

  # 7. Windows 10 missing ESU evidence: non-zero exit
  Assert-Case "cli_07_win10_missing_esu_exits_nonzero" {
    $w10NoEsu = Join-Path $tmpDir "win10-noesu.json"
    New-CliFixture -Path $w10NoEsu -OsOverrides @{
      caption               = "Microsoft Windows 10 Enterprise"
      version               = "10.0.19045"
      buildNumber           = "19045"
      displayVersion        = "22H2"
      editionId             = "Enterprise"
      esuAddonLicensed      = $false
      qualificationCategory = "WINDOWS_10_CLIENT"
    }
    $r = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $w10NoEsu, "-Win11ReportPaths", $win11Valid, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit for Win10 missing ESU evidence"
    Assert-True ($null -ne $r.Json -and (($r.Json.errors -join " ") -like "*UNSUPPORTED_OR_UNLICENSED_CLIENT*")) "Expected UNSUPPORTED_OR_UNLICENSED_CLIENT error"
  }

  # 8. Schema mismatch (wrong schemaVersion & missing section): non-zero exit
  Assert-Case "cli_08_schema_mismatch_exits_nonzero" {
    $badVer = Join-Path $tmpDir "win11-schema-mismatch.json"
    New-CliFixture -Path $badVer -SchemaVersion "1.2.0"
    $r1 = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $badVer, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r1.ExitCode -ne 0) "Expected non-zero exit for schemaVersion=1.2.0"
    Assert-True ($null -ne $r1.Json -and (($r1.Json.errors -join " ") -like "*SCHEMA_VERSION_MISMATCH*")) "Expected SCHEMA_VERSION_MISMATCH error"

    $missingSec = Join-Path $tmpDir "win11-missing-section.json"
    New-CliFixture -Path $missingSec -DropSafetySection $true
    $r2 = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $missingSec, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r2.ExitCode -ne 0) "Expected non-zero exit for missing safetyControls section"
    Assert-True ($null -ne $r2.Json -and (($r2.Json.errors -join " ") -like "*SCHEMA_INCOMPLETE*")) "Expected SCHEMA_INCOMPLETE error"
  }

  # 9. Incomplete Q01-Q22 results: non-zero exit
  Assert-Case "cli_09_incomplete_q01_q22_exits_nonzero" {
    $incomplete = Join-Path $tmpDir "win11-incomplete.json"
    New-CliFixture -Path $incomplete -Checks ($fullPassChecks[0..20])
    $r = Invoke-VerifierSubprocess -CliArgs @("-Win10ReportPath", $win10Valid, "-Win11ReportPaths", $incomplete, "-ExpectedMsiSha256", $msiHash)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit for 21/22 incomplete checks"
    Assert-True ($null -ne $r.Json -and (($r.Json.errors -join " ") -like "*INCOMPLETE_CHECKS*")) "Expected INCOMPLETE_CHECKS error"
  }
} finally {
  if (Test-Path -LiteralPath $tmpDir) {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

$passed = @($results | Where-Object { $_.passed }).Count
$failed = @($results | Where-Object { -not $_.passed }).Count
[ordered]@{
  ok     = ($failed -eq 0)
  total  = $results.Count
  passed = $passed
  failed = $failed
  tests  = @($results.ToArray())
} | ConvertTo-Json -Depth 6
if ($failed -gt 0) { exit 1 }
