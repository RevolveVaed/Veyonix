<#
.SYNOPSIS
  Verifies Windows Authenticode signatures, certificate chains, RFC 3161 timestamps,
  SHA-256 release-manifest digests, and installed binary correspondence for Veyonix releases.

.DESCRIPTION
  Mission: VEYONIX-T0M.10 — Phase 4 (DEF-028)
  Strictly separates:
  - UNSIGNED_DEV_ARTIFACT
  - SELF_SIGNED_TEST_ARTIFACT (explicitly NOT production-signed)
  - PRODUCTION_AUTHENTICODE_SIGNED (CA-trusted chain, Valid status, RFC 3161 timestamp,
    non-self-signed certificate, digest matching release manifest)

  Fails closed (non-zero exit) on missing/invalid signatures, expired or untrusted chains,
  missing trusted timestamps, self-signed certificates in production mode, or digest mismatches.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$MsiPath,

  [Parameter(Mandatory = $false)]
  [string]$ExecutablePath = "",

  [Parameter(Mandatory = $false)]
  [string]$ManifestPath = "",

  [Parameter(Mandatory = $false)]
  [string]$InstalledBinaryPath = "",

  [Parameter(Mandatory = $false)]
  [string]$ExpectedThumbprint = "",

  [Parameter(Mandatory = $false)]
  [switch]$AllowTestCertificate,

  [Parameter(Mandatory = $false)]
  [string]$OutputReportPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

function Test-AuthenticodeTarget([string]$Path, [bool]$AllowTestCert, [string]$ExpectedThumb) {
  if (-not (Test-Path -LiteralPath $Path)) {
    throw "ARTIFACT_NOT_FOUND: $Path"
  }
  $resolved = (Resolve-Path -LiteralPath $Path).Path
  $sha256 = (Get-FileHash -LiteralPath $resolved -Algorithm SHA256).Hash.ToLowerInvariant()
  $sig = Get-AuthenticodeSignature -FilePath $resolved

  $classification = "UNSIGNED_DEV_ARTIFACT"
  $passed = $false
  $errors = [System.Collections.Generic.List[string]]::new()

  if ($null -eq $sig.SignerCertificate) {
    $classification = "UNSIGNED_DEV_ARTIFACT"
    $errors.Add("Artifact is unsigned (Status=$($sig.Status)).")
  } else {
    $cert = $sig.SignerCertificate
    $thumb = $cert.Thumbprint.ToLowerInvariant()
    $isSelfSigned = ($cert.Subject -eq $cert.Issuer)
    $hasTimestamp = ($null -ne $sig.TimeStamperCertificate)

    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $chainValid = $chain.Build($cert)

    if (-not [string]::IsNullOrWhiteSpace($ExpectedThumb) -and $thumb -ne $ExpectedThumb.Trim().ToLowerInvariant()) {
      $errors.Add("Thumbprint mismatch: got '$thumb', expected '$ExpectedThumb'.")
    }

    if ($isSelfSigned) {
      $classification = "SELF_SIGNED_TEST_ARTIFACT"
      if (-not $AllowTestCert) {
        $errors.Add("Self-signed certificate rejected in production verification mode.")
      }
    } elseif ($sig.Status -eq "Valid" -and $chainValid -and $hasTimestamp) {
      $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
      if ($signtool) {
        & $signtool.Source verify /pa /v $resolved | Out-Null
        if ($LASTEXITCODE -ne 0) {
          $errors.Add("signtool verify /pa returned exit code $LASTEXITCODE.")
        }
      }
      if ($errors.Count -eq 0) {
        $classification = "PRODUCTION_AUTHENTICODE_SIGNED"
      }
    } else {
      $classification = "INVALID_OR_UNTRUSTED_SIGNATURE"
      if ($sig.Status -ne "Valid") { $errors.Add("Authenticode status is '$($sig.Status)'.") }
      if (-not $chainValid) { $errors.Add("Certificate chain failed validation.") }
      if (-not $hasTimestamp) { $errors.Add("Missing RFC 3161 trusted timestamp.") }
    }

    $passed = ($errors.Count -eq 0) -and (
      ($classification -eq "PRODUCTION_AUTHENTICODE_SIGNED") -or
      ($AllowTestCert -and $classification -eq "SELF_SIGNED_TEST_ARTIFACT")
    )
  }

  return [pscustomobject][ordered]@{
    path                   = $resolved
    sha256                 = $sha256
    status                 = $sig.Status.ToString()
    classification         = $classification
    productionSigned       = ($classification -eq "PRODUCTION_AUTHENTICODE_SIGNED")
    signerSubject          = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
    signerIssuer           = if ($sig.SignerCertificate) { $sig.SignerCertificate.Issuer } else { $null }
    signerThumbprint       = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint.ToLowerInvariant() } else { $null }
    timestampPresent       = ($null -ne $sig.TimeStamperCertificate)
    timestampSignerSubject = if ($sig.TimeStamperCertificate) { $sig.TimeStamperCertificate.Subject } else { $null }
    passed                 = $passed
    errors                 = $errors
  }
}

$results = [System.Collections.Generic.List[object]]::new()
$msiCheck = Test-AuthenticodeTarget -Path $MsiPath -AllowTestCert:$AllowTestCertificate -ExpectedThumb $ExpectedThumbprint
$results.Add($msiCheck) | Out-Null

$exeCheck = $null
if (-not [string]::IsNullOrWhiteSpace($ExecutablePath)) {
  $exeCheck = Test-AuthenticodeTarget -Path $ExecutablePath -AllowTestCert:$AllowTestCertificate -ExpectedThumb $ExpectedThumbprint
  $results.Add($exeCheck) | Out-Null
}

$manifestCheck = [ordered]@{ checked = $false; passed = $true; detail = "No manifest provided." }
if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
  $manifestRaw = Get-Content -LiteralPath $ManifestPath -Raw | ConvertFrom-Json
  $payloadObj = if ($manifestRaw.PSObject.Properties.Name -contains "payload" -and $manifestRaw.payload -is [string]) {
    $manifestRaw.payload | ConvertFrom-Json
  } else {
    $manifestRaw
  }
  $manifestSha = $payloadObj.artifactSha256.ToLowerInvariant()
  $match = ($manifestSha -eq $msiCheck.sha256)
  $manifestCheck = [ordered]@{
    checked        = $true
    passed         = $match
    manifestSha256 = $manifestSha
    msiSha256      = $msiCheck.sha256
    detail         = if ($match) { "MSI SHA-256 matches release manifest." } else { "MISMATCH between MSI SHA-256 and release manifest." }
  }
}

$installedCheck = [ordered]@{ checked = $false; passed = $true; detail = "No installed binary path supplied." }
if (-not [string]::IsNullOrWhiteSpace($InstalledBinaryPath) -and $null -ne $exeCheck) {
  $instSha = (Get-FileHash -LiteralPath $InstalledBinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
  $match = ($instSha -eq $exeCheck.sha256)
  $installedCheck = [ordered]@{
    checked            = $true
    passed             = $match
    installedSha256    = $instSha
    releaseBinarySha256 = $exeCheck.sha256
    detail             = if ($match) { "Installed binary matches signed release binary." } else { "MISMATCH between installed binary and release artifact." }
  }
}

$allPassed = (@($results | Where-Object { -not $_.passed }).Count -eq 0) -and $manifestCheck.passed -and $installedCheck.passed
$report = [ordered]@{
  schemaVersion         = "1.0.0"
  mission               = "VEYONIX-T0M.10"
  verifiedAtUtc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  allowTestCertificate  = [bool]$AllowTestCertificate
  productionReady       = ($allPassed -and $msiCheck.productionSigned)
  overallPassed         = $allPassed
  artifacts             = $results
  manifestDigestCheck   = $manifestCheck
  installedBinaryCheck  = $installedCheck
}

$json = $report | ConvertTo-Json -Depth 8
if (-not [string]::IsNullOrWhiteSpace($OutputReportPath)) {
  $json | Set-Content -Path $OutputReportPath -Encoding UTF8
}
Write-Output $json

if (-not $allPassed) {
  exit 1
}
