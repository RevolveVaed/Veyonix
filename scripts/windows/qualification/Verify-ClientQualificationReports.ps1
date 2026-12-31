<#
.SYNOPSIS
  Fail-closed cross-platform verifier for Veyonix RG-09 native Windows 10 ESU & Windows 11
  client qualification reports (`VEYONIX-T0M.21`).

.DESCRIPTION
  Independently validates that a Windows 10 22H2 ESU client qualification report and one or more
  Windows 11 client qualification reports satisfy EVERY RG-09 acceptance invariant:
    1. All report files exist, parse as valid JSON, and contain zero secret patterns.
    2. Every report ran on a genuine Windows client (`ProductType == 1` — Windows Server rejected).
    3. Independent re-evaluation of OS build/edition/licensing/ESU support rejects:
       - Unsupported or unlicensed Windows 10 builds or Windows 10 22H2 without verified ESU.
       - Out-of-support Windows 11 24H2 (`26100`) Home/Pro editions (EOS Oct 13, 2026).
       - Pre-24H2 Windows 11 builds.
    4. Exact MSI SHA-256 parity across Windows 10 and all Windows 11 reports (and `-ExpectedMsiSha256`
       when provided), with exact Veyonix `UpgradeCode` (`{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}`).
    5. All 22 mandatory checks (`Q01`–`Q22`) are present, executed, and `PASS` (`0` failed,
       `0` skipped, `0` blocked, `0` missing, `0` duplicates).
    6. `allowPreClean == false`, `cleanupGuaranteed == true`, `bodyError == null`,
       `cleanupError == null`, and `releaseClassification == "NOT FOR PRODUCTION DEPLOYMENT"`.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$Win10ReportPath = "",

  [Parameter(Mandatory = $false)]
  [string[]]$Win11ReportPaths = @(),

  [Parameter(Mandatory = $false)]
  [string]$ExpectedMsiSha256 = "",

  [Parameter(Mandatory = $false)]
  [ValidateSet("LicensedEsuAddon", "AvdOrWindows365Entitled")]
  [string]$Win10EsuEvidenceMode = "LicensedEsuAddon",

  [Parameter(Mandatory = $false)]
  [switch]$LibraryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# DEF-T0M24-003: Import shared helpers via an isolated script module instead of
# dot-sourcing `Invoke-VeyonixWindowsQualification.ps1 -LibraryOnly`, which
# previously overwrote the caller's `$LibraryOnly` parameter and caused standalone
# CLI invocations to silently exit 0 without running verification.
Import-Module (Join-Path $PSScriptRoot "VeyonixQualificationCommon.psm1") -Force -DisableNameChecking

$Script:Rg09ExpectedSchemaVersion = "1.3.0"
$Script:Rg09ExpectedUpgradeCode = Get-VeyonixExpectedUpgradeCode
$Script:Rg09MandatoryCheckIds = Get-VeyonixMandatoryCheckIds
$Script:Rg09SecretPatterns = @(
  ("BEGIN " + "PRIVATE KEY"),
  "privateKey",
  "ghp_[A-Za-z0-9]{20,}",
  "gho_[A-Za-z0-9]{20,}",
  "github_pat_[A-Za-z0-9_]{20,}",
  "AKIA[0-9A-Z]{16}"
)

function Test-ReportContainsSecret([string]$RawText) {
  foreach ($pat in $Script:Rg09SecretPatterns) {
    if ($RawText -match $pat) {
      return $pat
    }
  }
  return $null
}

function Test-SingleClientQualificationReport(
  [string]$ReportPath,
  [string]$ExpectedPlatform,
  [bool]$AllowAvdCloudEsu = $false
) {
  $errors = [System.Collections.Generic.List[string]]::new()
  $meta = [ordered]@{
    reportPath            = $ReportPath
    expectedPlatform      = $ExpectedPlatform
    reportSha256          = $null
    caption               = $null
    displayVersion        = $null
    buildNumber           = $null
    editionId             = $null
    productType           = $null
    licensingStatus       = $null
    esuAddonLicensed      = $false
    msiSha256             = $null
    upgradeCode           = $null
    passedChecks          = 0
    failedChecks          = 0
    skippedChecks         = 0
    blockedChecks         = 0
    cleanupGuaranteed     = $false
    allowPreClean         = $null
    verdict               = $null
  }

  if ([string]::IsNullOrWhiteSpace($ReportPath) -or -not (Test-Path -LiteralPath $ReportPath -PathType Leaf)) {
    $errors.Add("Missing qualification report file: '$ReportPath'.") | Out-Null
    return [pscustomobject][ordered]@{ Passed = $false; Errors = @($errors.ToArray()); Metadata = [pscustomobject]$meta }
  }

  $rawText = Get-Content -LiteralPath $ReportPath -Raw
  $meta.reportSha256 = (Get-FileHash -LiteralPath $ReportPath -Algorithm SHA256).Hash.ToLowerInvariant()

  $secretHit = Test-ReportContainsSecret -RawText $rawText
  if ($null -ne $secretHit) {
    $errors.Add("SECRET_EXPOSURE: Report '$ReportPath' matched prohibited secret pattern '$secretHit'.") | Out-Null
  }

  $obj = $null
  try {
    $obj = $rawText | ConvertFrom-Json
  } catch {
    $errors.Add("INVALID_JSON: Failed parsing '$ReportPath': $($_.Exception.Message)") | Out-Null
    return [pscustomobject][ordered]@{ Passed = $false; Errors = @($errors.ToArray()); Metadata = [pscustomobject]$meta }
  }

  if ($null -eq $obj -or $obj.PSObject.Properties.Match("osEnvironment").Count -eq 0 -or $obj.PSObject.Properties.Match("summary").Count -eq 0 -or $obj.PSObject.Properties.Match("checks").Count -eq 0 -or $obj.PSObject.Properties.Match("safetyControls").Count -eq 0 -or $obj.PSObject.Properties.Match("msiArtifact").Count -eq 0) {
    $errors.Add("SCHEMA_INCOMPLETE: Report '$ReportPath' is missing required top-level sections.") | Out-Null
    return [pscustomobject][ordered]@{ Passed = $false; Errors = @($errors.ToArray()); Metadata = [pscustomobject]$meta }
  }

  $schemaVer = if ($obj.PSObject.Properties.Match("schemaVersion").Count -gt 0) { [string]$obj.schemaVersion } else { "" }
  if ($schemaVer -ne $Script:Rg09ExpectedSchemaVersion) {
    $errors.Add("SCHEMA_VERSION_MISMATCH: Expected schemaVersion='$($Script:Rg09ExpectedSchemaVersion)', got '$schemaVer'.") | Out-Null
  }

  $os = $obj.osEnvironment
  $safety = $obj.safetyControls
  $msi = $obj.msiArtifact
  $sum = $obj.summary

  $meta.caption = [string]$os.caption
  $meta.displayVersion = if ($os.PSObject.Properties.Match("displayVersion").Count -gt 0) { [string]$os.displayVersion } else { "" }
  $meta.buildNumber = [string]$os.buildNumber
  $meta.editionId = if ($os.PSObject.Properties.Match("editionId").Count -gt 0) { [string]$os.editionId } else { "" }
  $meta.productType = [int]$os.productType
  $meta.licensingStatus = if ($os.PSObject.Properties.Match("licensingStatus").Count -gt 0) { [string]$os.licensingStatus } else { "Unknown" }
  $meta.esuAddonLicensed = if ($os.PSObject.Properties.Match("esuAddonLicensed").Count -gt 0) { [bool]$os.esuAddonLicensed } else { $false }
  $meta.msiSha256 = if ($null -ne $msi.sha256) { ([string]$msi.sha256).ToLowerInvariant() } else { "" }
  $meta.upgradeCode = [string]$msi.upgradeCode
  $meta.passedChecks = [int]$sum.passedChecks
  $meta.failedChecks = [int]$sum.failedChecks
  $meta.skippedChecks = [int]$sum.skippedChecks
  $meta.blockedChecks = [int]$sum.blockedChecks
  $meta.cleanupGuaranteed = [bool]$safety.cleanupGuaranteed
  $meta.allowPreClean = [bool]$safety.allowPreClean
  $meta.verdict = [string]$sum.verdict

  if ([string]$obj.releaseClassification -ne "NOT FOR PRODUCTION DEPLOYMENT") {
    $errors.Add("RELEASE_CLASSIFICATION: Expected 'NOT FOR PRODUCTION DEPLOYMENT', got '$($obj.releaseClassification)'.") | Out-Null
  }
  if ($meta.allowPreClean) {
    $errors.Add("PRECLEAN_PROHIBITED: RG-09 clean-VM runs must have allowPreClean=false.") | Out-Null
  }
  if (-not $meta.cleanupGuaranteed -or $null -ne $safety.bodyError -or $null -ne $safety.cleanupError) {
    $errors.Add("CLEANUP_UNVERIFIED: Expected cleanupGuaranteed=true with null bodyError/cleanupError.") | Out-Null
  }
  if ($meta.upgradeCode -ne $Script:Rg09ExpectedUpgradeCode) {
    $errors.Add("UPGRADE_CODE_MISMATCH: Expected '$($Script:Rg09ExpectedUpgradeCode)', got '$($meta.upgradeCode)'.") | Out-Null
  }
  if ($meta.msiSha256 -notmatch "^[0-9a-f]{64}$") {
    $errors.Add("INVALID_MSI_SHA256: Missing or malformed msiArtifact.sha256.") | Out-Null
  }

  # Independent OS & lifecycle re-verification (never trust self-declared supportedClientSku blindly)
  $buildInt = 0
  [void][int]::TryParse($meta.buildNumber, [ref]$buildInt)
  $avdFlag = ($ExpectedPlatform -eq "WINDOWS_10_CLIENT") -and $AllowAvdCloudEsu
  $assessment = Get-WindowsClientSupportAssessment `
    -ProductType $meta.productType `
    -Caption $meta.caption `
    -BuildNumber $buildInt `
    -DisplayVersion $meta.displayVersion `
    -EditionId $meta.editionId `
    -LicensingStatus $meta.licensingStatus `
    -EsuAddonLicensed $meta.esuAddonLicensed `
    -AvdOrWindows365Entitled $avdFlag

  if ($meta.productType -ne 1) {
    $errors.Add("NON_CLIENT_OS: ProductType=$($meta.productType) (expected 1); Windows Server never satisfies RG-09.") | Out-Null
  }
  if ($assessment.QualificationCategory -ne $ExpectedPlatform) {
    $errors.Add("PLATFORM_MISMATCH: Expected '$ExpectedPlatform', assessed '$($assessment.QualificationCategory)'.") | Out-Null
  }
  if (-not $assessment.SupportedClientSku) {
    $errors.Add("UNSUPPORTED_OR_UNLICENSED_CLIENT: $($assessment.SupportReason)") | Out-Null
  }
  if ($ExpectedPlatform -eq "WINDOWS_10_CLIENT" -and $meta.displayVersion -ne "22H2") {
    $errors.Add("WIN10_VERSION_REQUIRED: Expected displayVersion='22H2', got '$($meta.displayVersion)'.") | Out-Null
  }

  # Independent Q01-Q22 check validation
  $checksArr = @($obj.checks)
  $seen = @{}
  $dupIds = [System.Collections.Generic.List[string]]::new()
  $failedIds = [System.Collections.Generic.List[string]]::new()
  foreach ($c in $checksArr) {
    $cid = [string]$c.checkId
    if ($seen.ContainsKey($cid)) {
      $dupIds.Add($cid) | Out-Null
    } else {
      $seen[$cid] = $c
    }
    if (-not [bool]$c.passed -or ([string]$c.status).ToUpperInvariant() -ne "PASS") {
      $failedIds.Add("$cid($($c.status))") | Out-Null
    }
  }
  $missingIds = @($Script:Rg09MandatoryCheckIds | Where-Object { -not $seen.ContainsKey($_) })
  if ($checksArr.Count -ne 22 -or $missingIds.Count -gt 0 -or $dupIds.Count -gt 0) {
    $errors.Add("INCOMPLETE_CHECKS: count=$($checksArr.Count), missing=[$($missingIds -join ',')], duplicates=[$($dupIds -join ',')].") | Out-Null
  }
  if ($failedIds.Count -gt 0 -or $meta.failedChecks -ne 0 -or $meta.skippedChecks -ne 0 -or $meta.blockedChecks -ne 0 -or $meta.passedChecks -ne 22) {
    $errors.Add("CHECK_FAILURES: passed=$($meta.passedChecks), failed=$($meta.failedChecks), skipped=$($meta.skippedChecks), blocked=$($meta.blockedChecks), nonPass=[$($failedIds -join ',')].") | Out-Null
  }
  if ($meta.verdict -ne "CLIENT_RUNTIME_QUALIFIED" -and (-not ($avdFlag -and $meta.verdict -eq "CLIENT_OS_UNSUPPORTED_OR_UNLICENSED"))) {
    $errors.Add("INVALID_REPORT_VERDICT: Expected 'CLIENT_RUNTIME_QUALIFIED', got '$($meta.verdict)'.") | Out-Null
  }

  return [pscustomobject][ordered]@{
    Passed   = ($errors.Count -eq 0)
    Errors   = @($errors.ToArray())
    Metadata = [pscustomobject]$meta
  }
}

function Invoke-Rg09CrossPlatformVerification(
  [string]$Win10Path,
  [string[]]$Win11Paths,
  [string]$ExpectedSha256 = "",
  [string]$EsuMode = "LicensedEsuAddon"
) {
  $allErrors = [System.Collections.Generic.List[string]]::new()
  $matrix = [System.Collections.Generic.List[object]]::new()
  $allowAvdEsu = ($EsuMode -eq "AvdOrWindows365Entitled")

  $w10Res = Test-SingleClientQualificationReport -ReportPath $Win10Path -ExpectedPlatform "WINDOWS_10_CLIENT" -AllowAvdCloudEsu $allowAvdEsu
  $matrix.Add($w10Res.Metadata) | Out-Null
  foreach ($e in $w10Res.Errors) { $allErrors.Add("[Win10] $e") | Out-Null }

  $w11List = @($Win11Paths | Where-Object { -not [string]::IsNullOrWhiteSpace($_) })
  if ($w11List.Count -eq 0) {
    $allErrors.Add("[Win11] At least one supported Windows 11 client report is required.") | Out-Null
  }

  $msiHashes = [System.Collections.Generic.HashSet[string]]::new()
  if (-not [string]::IsNullOrWhiteSpace($w10Res.Metadata.msiSha256)) {
    [void]$msiHashes.Add($w10Res.Metadata.msiSha256)
  }

  $seenReportKeys = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  if (-not [string]::IsNullOrWhiteSpace($Win10Path) -and (Test-Path -LiteralPath $Win10Path -PathType Leaf)) {
    [void]$seenReportKeys.Add((Resolve-Path -LiteralPath $Win10Path).Path)
  }

  foreach ($p in $w11List) {
    if (Test-Path -LiteralPath $p -PathType Leaf) {
      $resolvedW11 = (Resolve-Path -LiteralPath $p).Path
      if (-not $seenReportKeys.Add($resolvedW11)) {
        $allErrors.Add("[Win11:$p] DUPLICATE_ENVIRONMENT_REPORT: Report path '$resolvedW11' was supplied more than once.") | Out-Null
      }
    }
    $w11Res = Test-SingleClientQualificationReport -ReportPath $p -ExpectedPlatform "WINDOWS_11_CLIENT" -AllowAvdCloudEsu $false
    $matrix.Add($w11Res.Metadata) | Out-Null
    foreach ($e in $w11Res.Errors) { $allErrors.Add("[Win11:$p] $e") | Out-Null }
    if (-not [string]::IsNullOrWhiteSpace($w11Res.Metadata.msiSha256)) {
      [void]$msiHashes.Add($w11Res.Metadata.msiSha256)
    }
  }

  if ($msiHashes.Count -gt 1) {
    $allErrors.Add("CROSS_PLATFORM_MSI_MISMATCH: Different MSI SHA-256 digests were tested across Windows 10 and Windows 11 ($(@($msiHashes) -join ', ')).") | Out-Null
  }
  if (-not [string]::IsNullOrWhiteSpace($ExpectedSha256)) {
    $expNorm = $ExpectedSha256.Trim().ToLowerInvariant()
    if ($msiHashes.Count -ne 1 -or (-not $msiHashes.Contains($expNorm))) {
      $allErrors.Add("EXPECTED_MSI_SHA256_MISMATCH: Expected '$expNorm', observed [$(@($msiHashes) -join ', ')].") | Out-Null
    }
  }

  $passed = ($allErrors.Count -eq 0)
  return [pscustomobject][ordered]@{
    schemaVersion   = "1.0.0"
    mission         = "VEYONIX-T0M.21"
    rg09Qualified   = $passed
    verdict         = if ($passed) { "RG09_QUALIFIED" } else { "RG09_REJECTED" }
    esuEvidenceMode = $EsuMode
    msiSha256Set    = @($msiHashes)
    errorCount      = $allErrors.Count
    errors          = @($allErrors.ToArray())
    platformMatrix  = @($matrix.ToArray())
  }
}

if (-not $LibraryOnly) {
  try {
    $result = Invoke-Rg09CrossPlatformVerification `
      -Win10Path $Win10ReportPath `
      -Win11Paths $Win11ReportPaths `
      -ExpectedSha256 $ExpectedMsiSha256 `
      -EsuMode $Win10EsuEvidenceMode
    $result | ConvertTo-Json -Depth 8
    if (-not $result.rg09Qualified) {
      exit 1
    }
    exit 0
  } catch {
    [ordered]@{
      schemaVersion = "1.0.0"
      mission       = "VEYONIX-T0M.21"
      rg09Qualified = $false
      verdict       = "RG09_VERIFIER_ERROR_FAIL_CLOSED"
      errorCount    = 1
      errors        = @("UNHANDLED_EXCEPTION: $($_.Exception.Message)")
    } | ConvertTo-Json -Depth 4
    exit 1
  }
}
