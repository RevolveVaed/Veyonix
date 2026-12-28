<#
.SYNOPSIS
  Fail-closed verifier for Windows Authenticode signatures, certificate chains, RFC 3161
  timestamps, Ed25519 release-manifest signatures (`veyonix-release-signer verify`),
  SHA-256 artifact digests, and installed binary correspondence for Veyonix releases.

.DESCRIPTION
  Mission: VEYONIX-T0M.10 (DEF-028) & VEYONIX-T0M.11 (T0M11-REV-004)
  Strictly separates:
  - UNSIGNED_DEV_ARTIFACT
  - SELF_SIGNED_TEST_ARTIFACT (explicitly NOT production-signed)
  - PRODUCTION_AUTHENTICODE_SIGNED (CA-trusted chain, Valid status, RFC 3161 timestamp,
    non-self-signed certificate, `signtool verify /pa /v` passed, and cryptographically
    verified Ed25519 release manifest when -ManifestPath is supplied)

  Fail-closed invariants (T0M11-REV-004):
  1. Production Authenticode verification REQUIRES `signtool.exe` (`signtool verify /pa /v`);
     if `signtool.exe` is missing, inaccessible, or returns non-zero, production verification FAILS.
  2. Supplying `-InstalledBinaryPath` without `-ExecutablePath` (or any missing file) FAILS closed;
     unchecked comparisons are NEVER reported as `passed = $true`.
  3. Supplying `-ManifestPath` REQUIRES `-TrustedReleaseKeysPath` and invokes the real
     `veyonix-release-signer verify` CLI to cryptographically verify the Ed25519 signature,
     signing domain (`VEYONIX-UPDATE-MANIFEST-V1`), key identity, non-revocation, and artifact SHA-256.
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
  [string]$TrustedReleaseKeysPath = "",

  [Parameter(Mandatory = $false)]
  [string]$ReleaseSignerPath = "",

  [Parameter(Mandatory = $false)]
  [string]$SignToolPath = "",

  [Parameter(Mandatory = $false)]
  [string]$CurrentVersion = "0.0.0",

  [Parameter(Mandatory = $false)]
  [string]$ExpectedChannel = "stable",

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

function Invoke-NativeCommand([string]$ExePath, [string[]]$CliArgs) {
  $prevEap = $ErrorActionPreference
  $stderrFile = [System.IO.Path]::GetTempFileName()
  try {
    $ErrorActionPreference = "Continue"
    $stdoutLines = & $ExePath @CliArgs 2> $stderrFile
    $code = $LASTEXITCODE
    $stderrText = if (Test-Path -LiteralPath $stderrFile) { Get-Content -LiteralPath $stderrFile -Raw -ErrorAction SilentlyContinue } else { "" }
    return [pscustomobject][ordered]@{
      ExitCode = $code
      Stdout   = ($stdoutLines | Out-String)
      Stderr   = if ($null -eq $stderrText) { "" } else { [string]$stderrText }
    }
  } finally {
    $ErrorActionPreference = $prevEap
    if (Test-Path -LiteralPath $stderrFile) {
      Remove-Item -LiteralPath $stderrFile -Force -ErrorAction SilentlyContinue
    }
  }
}

function Resolve-SignTool([string]$ExplicitPath) {
  if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
    if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) {
      return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }
    return $null
  }
  $cmd = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if ($null -ne $cmd) {
    return $cmd.Source
  }
  $kitCandidates = @(Get-ChildItem -Path "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\signtool.exe" -ErrorAction SilentlyContinue | Sort-Object FullName -Descending)
  if ($kitCandidates.Count -gt 0) {
    return $kitCandidates[0].FullName
  }
  return $null
}

function Resolve-ReleaseSigner([string]$ExplicitPath) {
  if (-not [string]::IsNullOrWhiteSpace($ExplicitPath)) {
    if (Test-Path -LiteralPath $ExplicitPath -PathType Leaf) {
      return (Resolve-Path -LiteralPath $ExplicitPath).Path
    }
    return $null
  }
  foreach ($candidateName in @("veyonix-release-signer.exe", "veyonix-release-signer")) {
    $cmd = Get-Command $candidateName -ErrorAction SilentlyContinue
    if ($null -ne $cmd) {
      return $cmd.Source
    }
  }
  return $null
}

function Test-AuthenticodeTarget([string]$Path, [bool]$AllowTestCert, [string]$ExpectedThumb, [string]$ResolvedSignTool) {
  if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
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
    $errors.Add("Artifact is unsigned (Status=$($sig.Status)).") | Out-Null
  } else {
    $cert = $sig.SignerCertificate
    $thumb = $cert.Thumbprint.ToLowerInvariant()
    $isSelfSigned = ($cert.Subject -eq $cert.Issuer)
    $hasTimestamp = ($null -ne $sig.TimeStamperCertificate)

    $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
    $chain.ChainPolicy.RevocationMode = [System.Security.Cryptography.X509Certificates.X509RevocationMode]::Online
    $chainValid = $chain.Build($cert)

    if (-not [string]::IsNullOrWhiteSpace($ExpectedThumb) -and $thumb -ne $ExpectedThumb.Trim().ToLowerInvariant()) {
      $errors.Add("Thumbprint mismatch: got '$thumb', expected '$ExpectedThumb'.") | Out-Null
    }

    if ($isSelfSigned) {
      $classification = "SELF_SIGNED_TEST_ARTIFACT"
      if (-not $AllowTestCert) {
        $errors.Add("Self-signed certificate rejected in production verification mode.") | Out-Null
      }
    } elseif ($sig.Status -eq "Valid" -and $chainValid -and $hasTimestamp) {
      # T0M11-REV-004 Issue A: Production mode MUST execute `signtool verify /pa /v` fail-closed
      if ([string]::IsNullOrWhiteSpace($ResolvedSignTool)) {
        $classification = "VERIFICATION_FAILED_SIGNTOOL_MISSING"
        $errors.Add("SIGNTOOL_MISSING: Windows SDK signtool.exe is required for production Authenticode verification; refusing downgrade to Get-AuthenticodeSignature alone.") | Out-Null
      } else {
        $stRes = Invoke-NativeCommand -ExePath $ResolvedSignTool -CliArgs @("verify", "/pa", "/v", $resolved)
        if ($stRes.ExitCode -ne 0) {
          $classification = "INVALID_OR_UNTRUSTED_SIGNATURE"
          $errors.Add("signtool verify /pa returned exit code $($stRes.ExitCode): $(($stRes.Stdout + $stRes.Stderr).Trim())") | Out-Null
        } elseif ($errors.Count -eq 0) {
          $classification = "PRODUCTION_AUTHENTICODE_SIGNED"
        } else {
          $classification = "INVALID_OR_UNTRUSTED_SIGNATURE"
        }
      }
    } else {
      $classification = "INVALID_OR_UNTRUSTED_SIGNATURE"
      if ($sig.Status -ne "Valid") { $errors.Add("Authenticode status is '$($sig.Status)'.") | Out-Null }
      if (-not $chainValid) { $errors.Add("Certificate chain failed validation.") | Out-Null }
      if (-not $hasTimestamp) { $errors.Add("Missing RFC 3161 trusted timestamp.") | Out-Null }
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
    signtoolVerified       = ($classification -eq "PRODUCTION_AUTHENTICODE_SIGNED")
    signerSubject          = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }
    signerIssuer           = if ($sig.SignerCertificate) { $sig.SignerCertificate.Issuer } else { $null }
    signerThumbprint       = if ($sig.SignerCertificate) { $sig.SignerCertificate.Thumbprint.ToLowerInvariant() } else { $null }
    timestampPresent       = ($null -ne $sig.TimeStamperCertificate)
    timestampSignerSubject = if ($sig.TimeStamperCertificate) { $sig.TimeStamperCertificate.Subject } else { $null }
    passed                 = $passed
    errors                 = $errors
  }
}

$resolvedSignTool = Resolve-SignTool -ExplicitPath $SignToolPath
$results = [System.Collections.Generic.List[object]]::new()
$msiCheck = Test-AuthenticodeTarget -Path $MsiPath -AllowTestCert:$AllowTestCertificate -ExpectedThumb $ExpectedThumbprint -ResolvedSignTool $resolvedSignTool
$results.Add($msiCheck) | Out-Null

$exeCheck = $null
if (-not [string]::IsNullOrWhiteSpace($ExecutablePath)) {
  $exeCheck = Test-AuthenticodeTarget -Path $ExecutablePath -AllowTestCert:$AllowTestCertificate -ExpectedThumb $ExpectedThumbprint -ResolvedSignTool $resolvedSignTool
  $results.Add($exeCheck) | Out-Null
}

# T0M11-REV-004 Issue C: Cryptographic Ed25519 manifest signature verification via veyonix-release-signer
$manifestCheck = [ordered]@{
  requested          = $false
  checked            = $false
  signatureVerified  = $false
  passed             = $null
  status             = "NOT_REQUESTED"
  keyId              = $null
  manifestSha256     = $null
  msiSha256          = $msiCheck.sha256
  detail             = "No release manifest provided."
}
if (-not [string]::IsNullOrWhiteSpace($ManifestPath)) {
  $manifestCheck.requested = $true
  $manifestCheck.status = "FAIL"
  $manifestCheck.passed = $false

  if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    $manifestCheck.detail = "FAIL: Manifest file not found at '$ManifestPath'."
  } elseif ([string]::IsNullOrWhiteSpace($TrustedReleaseKeysPath) -or -not (Test-Path -LiteralPath $TrustedReleaseKeysPath -PathType Leaf)) {
    $manifestCheck.detail = "FAIL: -TrustedReleaseKeysPath is mandatory to cryptographically verify Ed25519 manifest signatures; refusing unsigned JSON checksum comparison."
  } else {
    $resolvedSigner = Resolve-ReleaseSigner -ExplicitPath $ReleaseSignerPath
    if ([string]::IsNullOrWhiteSpace($resolvedSigner)) {
      $manifestCheck.detail = "FAIL: veyonix-release-signer binary not found; cannot verify Ed25519 manifest signature."
    } else {
      try {
        $resolvedManifest = (Resolve-Path -LiteralPath $ManifestPath).Path
        $resolvedKeys = (Resolve-Path -LiteralPath $TrustedReleaseKeysPath).Path
        $envRaw = Get-Content -LiteralPath $resolvedManifest -Raw | ConvertFrom-Json
        $propNames = @($envRaw.PSObject.Properties.Name)
        if (($propNames -notcontains "signature") -or ($propNames -notcontains "signingDomain") -or
            ($envRaw.signingDomain -ne "VEYONIX-UPDATE-MANIFEST-V1") -or [string]::IsNullOrWhiteSpace([string]$envRaw.signature)) {
          $manifestCheck.detail = "FAIL: Manifest is missing a valid VEYONIX-UPDATE-MANIFEST-V1 Ed25519 signature envelope."
        } else {
          $verifyArgs = @(
            "verify",
            "--envelope", $resolvedManifest,
            "--trusted-keys", $resolvedKeys,
            "--current-version", $CurrentVersion,
            "--expected-os", "windows",
            "--expected-arch", "x86_64",
            "--expected-channel", $ExpectedChannel,
            "--artifact", $msiCheck.path
          )
          if ($AllowTestCertificate) {
            $verifyArgs += "--allow-unsigned-test-thumbprint"
          }
          $signerRes = Invoke-NativeCommand -ExePath $resolvedSigner -CliArgs $verifyArgs
          $signerExit = $signerRes.ExitCode
          $manifestCheck.checked = $true
          if ($signerExit -ne 0) {
            $manifestCheck.detail = "FAIL: veyonix-release-signer verify rejected manifest (exit=${signerExit}): $(($signerRes.Stdout + $signerRes.Stderr).Trim())"
          } else {
            $signerSummary = $signerRes.Stdout | ConvertFrom-Json
            $manifestSha = ([string]$signerSummary.artifactSha256).ToLowerInvariant()
            $shaMatch = ($signerSummary.status -eq "VERIFIED") -and ($manifestSha -eq $msiCheck.sha256)
            $manifestCheck.keyId = [string]$signerSummary.keyId
            $manifestCheck.manifestSha256 = $manifestSha
            $manifestCheck.signatureVerified = $shaMatch
            $manifestCheck.passed = $shaMatch
            $manifestCheck.status = if ($shaMatch) { "PASS" } else { "FAIL" }
            $manifestCheck.detail = if ($shaMatch) {
              "PASS: Ed25519 release-manifest signature (keyId=$($signerSummary.keyId), domain=VEYONIX-UPDATE-MANIFEST-V1) and MSI SHA-256 verified via veyonix-release-signer."
            } else {
              "FAIL: Verified manifest artifactSha256 ($manifestSha) does not match MSI SHA-256 ($($msiCheck.sha256))."
            }
          }
        }
      } catch {
        $manifestCheck.detail = "FAIL: Exception during cryptographic manifest verification: $($_.Exception.Message)"
      }
    }
  }
}

# T0M11-REV-004 Issue B: Fail closed whenever -InstalledBinaryPath is supplied without -ExecutablePath or files mismatch
$installedCheck = [ordered]@{
  requested           = $false
  checked             = $false
  passed              = $null
  status              = "NOT_REQUESTED"
  installedSha256     = $null
  releaseBinarySha256 = $null
  detail              = "Installed binary comparison not requested."
}
if (-not [string]::IsNullOrWhiteSpace($InstalledBinaryPath)) {
  $installedCheck.requested = $true
  $installedCheck.status = "FAIL"
  $installedCheck.passed = $false

  if ([string]::IsNullOrWhiteSpace($ExecutablePath) -or $null -eq $exeCheck) {
    $installedCheck.detail = "FAIL: -InstalledBinaryPath requires -ExecutablePath so both binaries can be independently hashed and verified."
  } elseif (-not (Test-Path -LiteralPath $InstalledBinaryPath -PathType Leaf)) {
    $installedCheck.detail = "FAIL: Installed binary path does not exist: '$InstalledBinaryPath'."
  } else {
    $instSha = (Get-FileHash -LiteralPath $InstalledBinaryPath -Algorithm SHA256).Hash.ToLowerInvariant()
    $match = ($instSha -eq $exeCheck.sha256)
    $installedCheck.checked = $true
    $installedCheck.installedSha256 = $instSha
    $installedCheck.releaseBinarySha256 = $exeCheck.sha256
    $installedCheck.passed = $match
    $installedCheck.status = if ($match) { "PASS" } else { "FAIL" }
    $installedCheck.detail = if ($match) {
      "PASS: Installed binary SHA-256 matches verified release executable."
    } else {
      "FAIL: Installed binary SHA-256 ($instSha) does not match release executable ($($exeCheck.sha256))."
    }
  }
}

$manifestGateOk = (-not $manifestCheck.requested) -or ($manifestCheck.passed -eq $true)
$installedGateOk = (-not $installedCheck.requested) -or ($installedCheck.passed -eq $true)
$allPassed = (@($results | Where-Object { -not $_.passed }).Count -eq 0) -and $manifestGateOk -and $installedGateOk

$productionReady = $allPassed -and $msiCheck.productionSigned -and (-not $AllowTestCertificate) -and
  (($null -eq $exeCheck) -or $exeCheck.productionSigned) -and
  ((-not $manifestCheck.requested) -or $manifestCheck.signatureVerified)

$report = [ordered]@{
  schemaVersion         = "1.1.0"
  mission               = "VEYONIX-T0M.11"
  verifiedAtUtc         = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  allowTestCertificate  = [bool]$AllowTestCertificate
  signtoolPath          = $resolvedSignTool
  productionReady       = $productionReady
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
