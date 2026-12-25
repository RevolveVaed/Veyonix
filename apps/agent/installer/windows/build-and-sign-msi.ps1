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
  [switch]$RequireSigning,

  [Parameter(Mandatory = $false)]
  [string]$OutputDir = "dist-windows"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Fail closed unless signing mode is explicitly and unambiguously selected
if ($BuildUnsigned -and $RequireSigning) {
  throw "INVALID_ARGS: -BuildUnsigned and -RequireSigning are mutually exclusive."
}
if (-not $BuildUnsigned -and -not $RequireSigning) {
  throw "INVALID_ARGS: Specify either -BuildUnsigned (non-release CI test build ONLY) or -RequireSigning (production Authenticode signing)."
}

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
$AgentRoot = Join-Path $RepoRoot "apps\agent"
$OutPath = Join-Path $AgentRoot $OutputDir
New-Item -ItemType Directory -Force -Path $OutPath | Out-Null

$HasPfx = -not [string]::IsNullOrWhiteSpace($env:SIGNING_PFX_PATH)
$HasThumbprint = -not [string]::IsNullOrWhiteSpace($env:SIGNING_CERT_THUMBPRINT)
$HasSigningCreds = $HasPfx -or $HasThumbprint

if ($RequireSigning -and -not $HasSigningCreds) {
  throw "BLOCKED: -RequireSigning specified, but neither SIGNING_PFX_PATH nor SIGNING_CERT_THUMBPRINT is configured in environment."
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

function Invoke-AuthenticodeSign([string]$TargetFile) {
  $signtool = Get-Command signtool.exe -ErrorAction SilentlyContinue
  if (-not $signtool) {
    throw "signtool.exe (Windows SDK) not found in PATH."
  }
  $argsList = @("sign", "/fd", "SHA256", "/tr", $TimestampServer, "/td", "SHA256")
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
  if ($sig.Status -ne "Valid") {
    throw "Authenticode signature verification failed for $TargetFile (Status=$($sig.Status))"
  }
  return $sig.SignerCertificate.Thumbprint.ToLowerInvariant()
}

$PublisherThumbprint = "unsigned-test-artifact-not-for-production"
$SigningStatus = "UNSIGNED_TEST_ARTIFACT"

if ($RequireSigning) {
  Write-Host "=== 2. Authenticode-signing veyonix-agent.exe ==="
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $ExePath
} else {
  Write-Warning "UNSIGNED BUILD MODE (-BuildUnsigned): Producing UNSIGNED_TEST_ARTIFACT (NOT FOR PRODUCTION DEPLOYMENT)."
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

if ($RequireSigning) {
  Write-Host "=== 4. Authenticode-signing $MsiName ==="
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $MsiPath
  $SigningStatus = "AUTHENTICODE_SIGNED_MANIFEST_PENDING_OFFLINE_ED25519"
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
  unsignedManifestPath = $UnsignedManifestPath
  nextOfflineStep      = "veyonix-release-signer sign --manifest $UnsignedManifestPath --artifact $MsiPath --key-file <OFFLINE_KEY_FILE> --key-id <RELEASE_KEY_ID> --output release-manifest-$Version.signed.json"
}
$BuildSummaryPath = Join-Path $OutPath "build-summary-$Version.json"
$BuildSummary | ConvertTo-Json -Depth 4 | Set-Content -Path $BuildSummaryPath -Encoding UTF8

Write-Host "Built MSI: $MsiPath ($($MsiInfo.Length) bytes, SHA-256: $MsiHash, SigningStatus=$SigningStatus)"
Write-Host "Unsigned manifest input written: $UnsignedManifestPath"
Write-Host "Build summary written: $BuildSummaryPath"
