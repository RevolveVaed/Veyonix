<#
.SYNOPSIS
  Reproducible Windows x64 MSVC build, WiX v4 MSI packaging, fail-closed Authenticode
  SHA-256 dual-timestamp signing, and unsigned manifest payload generation for Veyonix Agent.

.DESCRIPTION
  Enforces strict separation between non-release unsigned CI builds (-BuildUnsigned)
  and production Authenticode signing (-RequireSigning):
  - Exactly ONE of -BuildUnsigned or -RequireSigning MUST be specified.
  - NEVER embeds signing certificates, passwords, or Ed25519 private keys in source control.
  - Ed25519 update-manifest signing is intentionally decoupled and executed offline via
    `veyonix-release-signer sign` against the generated `unsigned-manifest-<Version>.json`.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$Version = "0.1.0",

  [Parameter(Mandatory = $false)]
  [string]$Channel = "stable",

  [Parameter(Mandatory = $false)]
  [string]$MinSupportedVersion = "",

  [Parameter(Mandatory = $false)]
  [string]$ArtifactBaseUrl = "https://releases.veyonix.example/windows/x86_64",

  [Parameter(Mandatory = $false)]
  [string]$TimestampServer = "https://timestamp.digicert.com",

  [Parameter(Mandatory = $false)]
  [switch]$BuildUnsigned,

  [Parameter(Mandatory = $false)]
  [switch]$SignWithTestCert,

  [Parameter(Mandatory = $false)]
  [switch]$RequireSigning,

  [Parameter(Mandatory = $false)]
  [string]$OutputDir = "dist-windows"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Fail closed unless exactly ONE signing mode is unambiguously selected (DEF-028)
$selectedModes = @(@($BuildUnsigned.IsPresent, $SignWithTestCert.IsPresent, $RequireSigning.IsPresent) | Where-Object { $_ })
if ($selectedModes.Count -ne 1) {
  throw "INVALID_ARGS: Specify exactly ONE of -BuildUnsigned (unsigned dev/CI artifact), -SignWithTestCert (non-production self-signed test artifact), or -RequireSigning (production CA-chained Authenticode signing)."
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
$AgentRoot = Join-Path $RepoRoot "apps\agent"
$OutPath = Join-Path $AgentRoot $OutputDir
New-Item -ItemType Directory -Force -Path $OutPath | Out-Null

$HasPfx = -not [string]::IsNullOrWhiteSpace($env:SIGNING_PFX_PATH)
$HasThumbprint = -not [string]::IsNullOrWhiteSpace($env:SIGNING_CERT_THUMBPRINT)
$HasSigningCreds = $HasPfx -or $HasThumbprint

if (($RequireSigning -or $SignWithTestCert) -and -not $HasSigningCreds) {
  throw "BLOCKED: Authenticode signing requested, but neither SIGNING_PFX_PATH nor SIGNING_CERT_THUMBPRINT is configured in environment."
}

$ExePath = Join-Path $AgentRoot "target\x86_64-pc-windows-msvc\release\veyonix-agent.exe"
$ConfigPath = Join-Path $AgentRoot "config\agent.default.toml"
$WxsPath = Join-Path $PSScriptRoot "veyonix-agent.wxs"
$MsiName = "veyonix-agent-$Version-x64.msi"
$MsiPath = Join-Path $OutPath $MsiName

if (-not (Test-Path $ConfigPath)) { throw "Default agent config not found at $ConfigPath" }
if (-not (Test-Path $WxsPath)) { throw "WiX source not found at $WxsPath" }

Write-Host "=== 1. Building veyonix-agent.exe (x86_64-pc-windows-msvc --release --locked) ==="
Push-Location $AgentRoot
try {
  cargo build --release --locked --target x86_64-pc-windows-msvc --bin veyonix-agent
  if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
} finally {
  Pop-Location
}

if (-not (Test-Path $ExePath)) { throw "Built binary not found at $ExePath" }

function Invoke-AuthenticodeSign([string]$TargetFile, [bool]$AllowSelfSignedTestCert) {
  $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if (-not $signtool) {
    throw "signtool.exe (Windows SDK) not found in PATH."
  }
  $argsList = @("sign", "/fd", "SHA256")
  if (-not $AllowSelfSignedTestCert) {
    $argsList += @("/tr", $TimestampServer, "/td", "SHA256")
  }
  if ($HasPfx) {
    if ([string]::IsNullOrWhiteSpace($env:SIGNING_PFX_PASSWORD)) {
      throw "SIGNING_PFX_PASSWORD is required when SIGNING_PFX_PATH is used."
    }
    $argsList += @("/f", $env:SIGNING_PFX_PATH, "/p", $env:SIGNING_PFX_PASSWORD)
  } else {
    $argsList += @("/sha1", $env:SIGNING_CERT_THUMBPRINT, "/sm")
  }
  $argsList += $TargetFile
  & $signtool.Source @argsList
  if ($LASTEXITCODE -ne 0) { throw "signtool failed for $TargetFile" }

  $sig = Get-AuthenticodeSignature -FilePath $TargetFile
  if (-not $AllowSelfSignedTestCert) {
    if ($sig.Status -ne "Valid") {
      throw "Production Authenticode verification failed for $TargetFile (Status=$($sig.Status))"
    }
    if ($sig.SignerCertificate.Subject -eq $sig.SignerCertificate.Issuer) {
      throw "PRODUCTION_SIGNING_REJECTED: Self-signed certificate cannot be used with -RequireSigning (use -SignWithTestCert for non-production tests only)."
    }
    if ($null -eq $sig.TimeStamperCertificate) {
      throw "PRODUCTION_SIGNING_REJECTED: Missing RFC 3161 trusted timestamp on $TargetFile."
    }
    & $signtool.Source verify /pa /v $TargetFile | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "signtool verify /pa failed for $TargetFile" }
  } elseif ($null -eq $sig.SignerCertificate) {
    throw "Test certificate signature missing SignerCertificate on $TargetFile"
  }
  return $sig.SignerCertificate.Thumbprint.ToLowerInvariant()
}

$PublisherThumbprint = "unsigned-test-artifact-not-for-production"
$SigningStatus = "UNSIGNED_DEV_ARTIFACT"

if ($RequireSigning) {
  Write-Host "=== 2. Production Authenticode-signing veyonix-agent.exe ==="
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $ExePath -AllowSelfSignedTestCert $false
} elseif ($SignWithTestCert) {
  Write-Warning "TEST CERTIFICATE MODE (-SignWithTestCert): Producing SELF_SIGNED_TEST_ARTIFACT (NOT FOR PRODUCTION DEPLOYMENT)."
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $ExePath -AllowSelfSignedTestCert $true
} else {
  Write-Warning "UNSIGNED BUILD MODE (-BuildUnsigned): Producing UNSIGNED_DEV_ARTIFACT (NOT FOR PRODUCTION DEPLOYMENT)."
}

Write-Host "=== 3. Building WiX v4 x64 MSI: $MsiPath ==="
wix build `
  -arch x64 `
  -ext WixToolset.Util.wixext `
  -d "AgentVersion=$Version" `
  -d "AgentBinaryPath=$ExePath" `
  -d "AgentConfigPath=$ConfigPath" `
  -o $MsiPath `
  $WxsPath
if ($LASTEXITCODE -ne 0) { throw "wix build failed with exit code $LASTEXITCODE" }
if (-not (Test-Path $MsiPath)) { throw "Expected MSI output missing at $MsiPath" }

$MsiInfo = Get-Item $MsiPath
if ($MsiInfo.Length -le 0) { throw "Generated MSI is empty: $MsiPath" }

# DEF-T0M24-001: Fail-closed PE runtime import validation on the packaged MSI executable
# BEFORE Authenticode signing or manifest creation. Ensures zero dynamic Visual C++
# Redistributable dependencies (e.g. VCRUNTIME140.dll) can ever ship in a release MSI.
$PeGateScript = Join-Path $RepoRoot "scripts\windows\release\Test-PeRuntimeImports.ps1"
if (-not (Test-Path -LiteralPath $PeGateScript -PathType Leaf)) {
  throw "PE_IMPORT_GATE_MISSING: Required validator not found at $PeGateScript"
}
$PeAuditPath = Join-Path $OutPath "pe-import-audit-$Version.json"
Write-Host "=== 3b. Validating packaged MSI PE runtime import table (DEF-T0M24-001) ==="
$PsHostExe = (Get-Process -Id $PID).Path
if ([string]::IsNullOrWhiteSpace($PsHostExe)) { $PsHostExe = "pwsh" }
& $PsHostExe -NoProfile -NonInteractive -File $PeGateScript -MsiPath $MsiPath -OutputReportPath $PeAuditPath
if ($LASTEXITCODE -ne 0) {
  throw "PE_IMPORT_GATE_FAILED: Packaged MSI '$MsiPath' contains forbidden non-inbox runtime DLL imports (see $PeAuditPath)."
}

if ($RequireSigning) {
  Write-Host "=== 4. Production Authenticode-signing $MsiName ==="
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $MsiPath -AllowSelfSignedTestCert $false
  $SigningStatus = "PRODUCTION_AUTHENTICODE_SIGNED_MANIFEST_PENDING_OFFLINE_ED25519"
} elseif ($SignWithTestCert) {
  Write-Host "=== 4. Test-certificate Authenticode-signing $MsiName (NON-PRODUCTION) ==="
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $MsiPath -AllowSelfSignedTestCert $true
  $SigningStatus = "SELF_SIGNED_TEST_ARTIFACT"
}

$MsiHash = (Get-FileHash -Path $MsiPath -Algorithm SHA256).Hash.ToLowerInvariant()
$NowUtc = (Get-Date).ToUniversalTime()
$ReleasedAt = $NowUtc.ToString("yyyy-MM-ddTHH:mm:ssZ")
$ExpiresAt = $NowUtc.AddDays(90).ToString("yyyy-MM-ddTHH:mm:ssZ")

# Exact UpdateManifestPayload JSON input consumed by `veyonix-release-signer sign`
$UnsignedManifest = [ordered]@{
  product             = "veyonix-agent"
  version             = $Version
  buildId             = "win-x64-$($NowUtc.ToString('yyyyMMddHHmmss'))"
  channel             = $Channel
  os                  = "windows"
  arch                = "x86_64"
  artifactUrl         = "$ArtifactBaseUrl/$MsiName"
  artifactSha256      = $MsiHash
  publisherThumbprint = $PublisherThumbprint
  releasedAt          = $ReleasedAt
  expiresAt           = $ExpiresAt
}
if (-not [string]::IsNullOrWhiteSpace($MinSupportedVersion)) {
  $UnsignedManifest["minSupportedVersion"] = $MinSupportedVersion
}

$UnsignedManifestPath = Join-Path $OutPath "unsigned-manifest-$Version.json"
$UnsignedManifest | ConvertTo-Json -Depth 4 | Set-Content -Path $UnsignedManifestPath -Encoding UTF8

$BuildSummary = [ordered]@{
  msiPath              = $MsiPath
  msiFilename          = $MsiName
  msiBytes             = $MsiInfo.Length
  artifactSha256       = $MsiHash
  version              = $Version
  channel              = $Channel
  authenticodeSigned   = [bool]$RequireSigning
  signingStatus        = $SigningStatus
  publisherThumbprint  = $PublisherThumbprint
  peImportAuditPath    = $PeAuditPath
  unsignedManifestPath = $UnsignedManifestPath
  nextOfflineStep      = "veyonix-release-signer sign --manifest $UnsignedManifestPath --artifact $MsiPath --key-file <OFFLINE_KEY_FILE> --key-id <RELEASE_KEY_ID> --output release-manifest-$Version.signed.json"
}
$BuildSummaryPath = Join-Path $OutPath "build-summary-$Version.json"
$BuildSummary | ConvertTo-Json -Depth 4 | Set-Content -Path $BuildSummaryPath -Encoding UTF8

Write-Host "Built MSI: $MsiPath ($($MsiInfo.Length) bytes, SHA-256: $MsiHash, SigningStatus=$SigningStatus)"
Write-Host "Unsigned manifest input written: $UnsignedManifestPath"
Write-Host "Build summary written: $BuildSummaryPath"
