<#
.SYNOPSIS
  Reproducible Windows x64 MSVC build, WiX v4 MSI packaging, optional Authenticode
  SHA-256 dual-timestamp signing, and release manifest generation for Veyonix Agent.

.DESCRIPTION
  NEVER embeds signing certificates or passwords in source control.
  When -RequireSigning is set, fails closed unless SIGNING_PFX_PATH (or SIGNING_CERT_THUMBPRINT)
  and SIGNING_PFX_PASSWORD (if PFX) are injected via secure CI/HSM environment variables.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$Version = "0.1.0",

  [Parameter(Mandatory = $false)]
  [string]$Channel = "stable",

  [Parameter(Mandatory = $false)]
  [string]$ArtifactBaseUrl = "https://releases.veyonix.example/windows/x86_64",

  [Parameter(Mandatory = $false)]
  [string]$TimestampServer = "https://timestamp.digicert.com",

  [Parameter(Mandatory = $false)]
  [switch]$RequireSigning,

  [Parameter(Mandatory = $false)]
  [string]$OutputDir = "dist-windows"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$RepoRoot = Resolve-Path (Join-Path $PSScriptRoot "..\..\..\..")
$AgentRoot = Join-Path $RepoRoot "apps\agent"
$OutPath = Join-Path $AgentRoot $OutputDir
New-Item -ItemType Directory -Force -Path $OutPath | Out-Null

Write-Host "=== 1. Building veyonix-agent.exe (x86_64-pc-windows-msvc --release --locked) ==="
Push-Location $AgentRoot
try {
  cargo build --release --locked --target x86_64-pc-windows-msvc --bin veyonix-agent
  if ($LASTEXITCODE -ne 0) { throw "cargo build failed with exit code $LASTEXITCODE" }
} finally {
  Pop-Location
}

$ExePath = Join-Path $AgentRoot "target\x86_64-pc-windows-msvc\release\veyonix-agent.exe"
$ConfigPath = Join-Path $AgentRoot "config\agent.default.toml"
$WxsPath = Join-Path $PSScriptRoot "veyonix-agent.wxs"
$MsiName = "veyonix-agent-$Version-x64.msi"
$MsiPath = Join-Path $OutPath $MsiName

if (-not (Test-Path $ExePath)) { throw "Built binary not found at $ExePath" }
if (-not (Test-Path $ConfigPath)) { throw "Default agent config not found at $ConfigPath" }

$HasPfx = -not [string]::IsNullOrWhiteSpace($env:SIGNING_PFX_PATH)
$HasThumbprint = -not [string]::IsNullOrWhiteSpace($env:SIGNING_CERT_THUMBPRINT)
$ShouldSign = $HasPfx -or $HasThumbprint

if ($RequireSigning -and -not $ShouldSign) {
  throw "BLOCKED: -RequireSigning specified, but neither SIGNING_PFX_PATH nor SIGNING_CERT_THUMBPRINT is configured in environment."
}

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

$PublisherThumbprint = "unsigned-local-build-do-not-deploy-to-production"
if ($ShouldSign) {
  Write-Host "=== 2. Authenticode-signing veyonix-agent.exe ==="
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $ExePath
} else {
  Write-Warning "Signing credentials absent — producing UNSIGNED reproducible build (NOT production-ready)."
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

if ($ShouldSign) {
  Write-Host "=== 4. Authenticode-signing $MsiName ==="
  $PublisherThumbprint = Invoke-AuthenticodeSign -TargetFile $MsiPath
}

$MsiHash = (Get-FileHash -Path $MsiPath -Algorithm SHA256).Hash.ToLowerInvariant()
$ManifestObj = [ordered]@{
  product              = "veyonix-agent"
  version              = $Version
  buildId              = "win-x64-$(Get-Date -Format 'yyyyMMddHHmmss')"
  channel              = $Channel
  os                   = "windows"
  arch                 = "x86_64"
  artifactUrl          = "$ArtifactBaseUrl/$MsiName"
  artifactSha256       = $MsiHash
  minSupportedVersion  = "0.1.0"
  publisherThumbprint  = $PublisherThumbprint
  releasedAt           = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
  signingKeyId         = if ($env:VEYONIX_MANIFEST_SIGNING_KEY_ID) { $env:VEYONIX_MANIFEST_SIGNING_KEY_ID } else { "unassigned-key" }
  ed25519Signature     = "PENDING_OFFLINE_HSM_OR_CI_ED25519_SIGNING"
  authenticodeSigned   = $ShouldSign
}

$ManifestPath = Join-Path $OutPath "release-manifest-$Version.json"
$ManifestObj | ConvertTo-Json -Depth 4 | Set-Content -Path $ManifestPath -Encoding UTF8
Write-Host "Built MSI: $MsiPath (SHA-256: $MsiHash, AuthenticodeSigned=$ShouldSign)"
Write-Host "Manifest written: $ManifestPath"
