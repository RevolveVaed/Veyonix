<#
.SYNOPSIS
  Exercises Veyonix installed Windows agent binary (`veyonix-agent.exe`) across trust
  provisioning, rotation, revocation, signed policy delivery, explicit rollback, offline
  boot LKG restoration, reconnection sync, and invalid trust-bundle rejection in an isolated
  temporary runtime workspace — with ZERO Rust toolchain, Cargo, or Git repository required.

.DESCRIPTION
  Mission: VEYONIX-T0M.10 (DEF-026) & VEYONIX-T0M.11 (T0M11-REV-003)
  Covers qualification checks Q12 through Q21 exclusively against the installed production binary:
  - Q12: Agent startup/diagnostics with valid provisioned trust material
  - Q13: Agent startup/diagnostics with missing trust material (fail-closed) + RFC 8032 key rejection
  - Q14: First-boot trust provisioning (valid ephemeral non-RFC8032 Ed25519 key) + silent-overwrite block
  - Q15: Trust-bundle rotation (v1 -> v2) via installed binary
  - Q16: Key revocation processing (bundle v3 revokes policy-v1 -> rejects policy signed by revoked key)
  - Q17: Signed policy delivery (VEYONIX-POLICY-ENVELOPE-V1) via installed binary
  - Q18: Explicit administrative rollback accepted & unauthorized downgrade rejected
  - Q19: Offline startup using persisted DPAPI+AES-GCM last-known-good trust & policy state
  - Q20: Multi-rotation reconnection synchronization (v4 + policy-v3)
  - Q21: Invalid trust-bundle rejection (tampered signature, wrong org, version rollback) preserving LKG

  Security Guarantees:
  - Ephemeral non-RFC8032 Ed25519 keys are generated in memory by `qualify-ephemeral-fixture`
    and dropped immediately; ZERO private keys are persisted to disk or emitted in JSON reports.
  - Production default `allow_test_keys = false` remains strictly enforced.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$AgentBinary = "$env:ProgramFiles\Veyonix\Agent\veyonix-agent.exe"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$workDir = Join-Path $env:TEMP ("veyonix-qual-lifecycle-" + [guid]::NewGuid().ToString("N"))
$results = [System.Collections.Generic.List[object]]::new()

function Add-Check([string]$Id, [string]$Label, [bool]$Passed, [string]$Detail) {
  $results.Add([pscustomobject][ordered]@{
    checkId = $Id
    label   = $Label
    status  = if ($Passed) { "PASS" } else { "FAIL" }
    passed  = $Passed
    detail  = $Detail
  }) | Out-Null
}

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

function Set-SyBaOnlyAcl([string]$Path) {
  $aclRes = Invoke-NativeCommand -ExePath "icacls.exe" -CliArgs @($Path, "/inheritance:r", "/grant:r", "*S-1-5-18:(F)", "*S-1-5-32-544:(F)")
  if ($aclRes.ExitCode -ne 0) { throw "Failed to set restricted SYSTEM+Administrators ACL on $Path (exit=$($aclRes.ExitCode)): $($aclRes.Stderr)" }
}

$orgA = "11111111-1111-4111-8111-111111111111"
$devA = "22222222-2222-4222-8222-222222222222"
$pemLeakPattern = "BEGIN " + "PRIVATE KEY"

try {
  if ([string]::IsNullOrWhiteSpace($AgentBinary) -or -not (Test-Path -LiteralPath $AgentBinary -PathType Leaf)) {
    foreach ($id in @("Q12","Q13","Q14","Q15","Q16","Q17","Q18","Q19","Q20","Q21")) {
      Add-Check $id "Installed binary lifecycle check $id" $false "FAIL: Installed veyonix-agent.exe not found at '$AgentBinary'."
    }
  } else {
    $dataDir = Join-Path $workDir "data"
    $fixtureDir = Join-Path $workDir "fixtures"
    $logDir = Join-Path $workDir "logs"
    New-Item -ItemType Directory -Force -Path $dataDir, $fixtureDir, $logDir | Out-Null

    # Generate genuinely valid ephemeral non-RFC8032 Ed25519 fixtures via installed binary (ZERO private keys persisted)
    $genRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @(
      "qualify-ephemeral-fixture",
      "--output-dir", $fixtureDir,
      "--organization-id", $orgA,
      "--device-id", $devA,
      "--confirm-isolated-qualification"
    )
    $genExit = $genRes.ExitCode
    $genCombined = $genRes.Stdout + $genRes.Stderr
    if ($genExit -ne 0) {
      throw "qualify-ephemeral-fixture failed (exit=$genExit): $genCombined"
    }
    if ($genCombined -match $pemLeakPattern -or $genCombined -match "privateKey") {
      throw "SECURITY_VIOLATION: Ephemeral fixture generator output leaked private key markers."
    }

    # Verify generated public key material & fingerprints before provisioning
    $metaPath = Join-Path $fixtureDir "fixture-metadata.json"
    $metaObj = Get-Content -LiteralPath $metaPath -Raw | ConvertFrom-Json
    $rootPub = $metaObj.publicKeys."qual-root-v1".publicKeyHex
    $rootFp = $metaObj.publicKeys."qual-root-v1".fingerprint
    if ($rootPub -notmatch "^[0-9a-f]{64}$" -or $rootFp -notmatch "^[0-9a-f]{64}$") {
      throw "Invalid ephemeral Ed25519 root public key or fingerprint in fixture-metadata.json"
    }

    # Lock all fixture files to SYSTEM + Administrators so enforce_config_permissions = true passes
    Get-ChildItem -LiteralPath $fixtureDir -File | ForEach-Object {
      Set-SyBaOnlyAcl -Path $_.FullName
    }

    $cfgPath = Join-Path $workDir "agent.toml"
    @"
[storage]
data_dir = "$($dataDir -replace '\\', '\\')"

[logging]
log_dir = "$($logDir -replace '\\', '\\')"

[policy]
enforce_config_permissions = true
allow_test_keys = false
"@ | Set-Content -Path $cfgPath -Encoding UTF8
    Set-SyBaOnlyAcl -Path $cfgPath

    # Q13: Missing trust material (fail-closed diagnostics) + production RFC 8032 key rejection
    $diagMissingRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("diagnostics", "--config", $cfgPath)
    $diagMissingExit = $diagMissingRes.ExitCode
    $diagMissingOut = $diagMissingRes.Stdout
    $diagMissingObj = if ($diagMissingExit -eq 0) { $diagMissingOut | ConvertFrom-Json } else { $null }
    $rfcRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @(
      "provision-trust", "--config", $cfgPath,
      "--file", (Join-Path $fixtureDir "provisioning-rfc8032-blocked.json"),
      "--organization-id", $orgA
    )
    $rfcExit = $rfcRes.ExitCode
    $q13Pass = ($diagMissingExit -eq 0) -and ($null -ne $diagMissingObj) -and
      (-not [bool]$diagMissingObj.trustProvisioned) -and (-not [bool]$diagMissingObj.allowTestKeys) -and
      ($diagMissingOut -notmatch $pemLeakPattern) -and ($rfcExit -ne 0)
    $q13Prov = if ($null -ne $diagMissingObj) { $diagMissingObj.trustProvisioned } else { "parse-error" }
    $q13Test = if ($null -ne $diagMissingObj) { $diagMissingObj.allowTestKeys } else { "parse-error" }
    Add-Check "Q13" "Agent diagnostics with missing trust material & RFC 8032 rejection" $q13Pass `
      "DiagExit=$diagMissingExit; trustProvisioned=$q13Prov; allowTestKeys=$q13Test; rfc8032BlockedExit=$rfcExit (must be non-zero)."

    # Q14: First-boot trust provisioning with valid ephemeral Ed25519 key & silent-overwrite block
    $prov1Res = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @(
      "provision-trust", "--config", $cfgPath,
      "--file", (Join-Path $fixtureDir "provisioning-v1.json"),
      "--organization-id", $orgA
    )
    $prov1Exit = $prov1Res.ExitCode
    $rogueRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @(
      "provision-trust", "--config", $cfgPath,
      "--file", (Join-Path $fixtureDir "provisioning-rogue.json"),
      "--organization-id", $orgA
    )
    $rogueExit = $rogueRes.ExitCode
    $q14Pass = ($prov1Exit -eq 0) -and ($rogueExit -ne 0)
    Add-Check "Q14" "First-boot trust provisioning (valid Ed25519) & silent-overwrite block" $q14Pass `
      "InitialProvisionExit=$prov1Exit (rootFp=$($rootFp.Substring(0,16))...); SilentOverwriteExit=$rogueExit (must be non-zero)."

    # Q12: Startup/diagnostics with valid provisioned trust material
    $diagValidRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("diagnostics", "--config", $cfgPath)
    $diagValidExit = $diagValidRes.ExitCode
    $diagValidOut = $diagValidRes.Stdout
    $diagValidObj = if ($diagValidExit -eq 0) { $diagValidOut | ConvertFrom-Json } else { $null }
    $q12Pass = ($diagValidExit -eq 0) -and ($null -ne $diagValidObj) -and
      ([bool]$diagValidObj.trustProvisioned) -and ($diagValidObj.trustAnchorCount -eq 1) -and
      ($diagValidOut -notmatch $pemLeakPattern)
    $q12Prov = if ($null -ne $diagValidObj) { $diagValidObj.trustProvisioned } else { "parse-error" }
    $q12Cnt = if ($null -ne $diagValidObj) { $diagValidObj.trustAnchorCount } else { "parse-error" }
    Add-Check "Q12" "Agent diagnostics with valid provisioned DPAPI+AES-GCM trust material" $q12Pass `
      "ExitCode=$diagValidExit; trustProvisioned=$q12Prov; anchorCount=$q12Cnt."

    # Q15: Trust-bundle rotation (v1 -> v2) executed through installed binary
    $b1Res = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-v1.json"), "--organization-id", $orgA, "--mode", "live", "--apply")
    $b1Exit = $b1Res.ExitCode
    $b2Res = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-v2-rotate.json"), "--organization-id", $orgA, "--mode", "live", "--apply")
    $b2Exit = $b2Res.ExitCode
    $b2Obj = if ($b2Exit -eq 0) { $b2Res.Stdout | ConvertFrom-Json } else { $null }
    $q15Pass = ($b1Exit -eq 0) -and ($b2Exit -eq 0) -and ($null -ne $b2Obj) -and ($b2Obj.bundleVersion -eq 2)
    $q15Ver = if ($null -ne $b2Obj) { $b2Obj.bundleVersion } else { "parse-error" }
    Add-Check "Q15" "Trust-bundle rotation (v1->v2) via installed binary" $q15Pass `
      "BundleV1Exit=$b1Exit; BundleV2Exit=$b2Exit; activeBundleVersion=$q15Ver."

    # Baseline seq 1 policy signed by qual-policy-v1 before revocation
    $p1Res = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-policy", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "policy-seq1-v1.json"), "--organization-id", $orgA, "--device-id", $devA, "--mode", "live", "--apply")
    $p1Exit = $p1Res.ExitCode

    # Q16: Key revocation processing (bundle v3 revokes qual-policy-v1 -> rejects envelope signed by revoked key)
    $b3Res = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-v3-revoke.json"), "--organization-id", $orgA, "--mode", "live", "--apply")
    $b3Exit = $b3Res.ExitCode
    $p2RevRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-policy", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "policy-seq2-v2-revoked-key.json"), "--organization-id", $orgA, "--device-id", $devA, "--mode", "live", "--apply")
    $p2RevExit = $p2RevRes.ExitCode
    $q16Pass = ($b3Exit -eq 0) -and ($p2RevExit -ne 0)
    Add-Check "Q16" "Key revocation processing via installed binary" $q16Pass `
      "RevocationBundleV3Exit=$b3Exit; RevokedKeyPolicyExit=$p2RevExit (must be non-zero)."

    # Q17: Signed policy delivery using rotated key (qual-policy-v2)
    $p2RotRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-policy", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "policy-seq2-v2-rotated-key.json"), "--organization-id", $orgA, "--device-id", $devA, "--mode", "live", "--apply")
    $p2RotExit = $p2RotRes.ExitCode
    $p2RotObj = if ($p2RotExit -eq 0) { $p2RotRes.Stdout | ConvertFrom-Json } else { $null }
    $q17Pass = ($p1Exit -eq 0) -and ($p2RotExit -eq 0) -and ($null -ne $p2RotObj) -and ($p2RotObj.sequence -eq 2)
    $q17Seq = if ($null -ne $p2RotObj) { $p2RotObj.sequence } else { "parse-error" }
    $q17Kid = if ($null -ne $p2RotObj) { $p2RotObj.keyId } else { "parse-error" }
    Add-Check "Q17" "Signed policy delivery (VEYONIX-POLICY-ENVELOPE-V1) via installed binary" $q17Pass `
      "PolicySeq1Exit=$p1Exit; PolicySeq2RotatedExit=$p2RotExit; sequence=$q17Seq; keyId=$q17Kid."

    # Q18: Unauthorized downgrade rejected; explicit signed administrative rollback accepted
    $p3BadRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-policy", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "policy-seq3-unauthorized-downgrade.json"), "--organization-id", $orgA, "--device-id", $devA, "--mode", "live", "--apply")
    $p3BadExit = $p3BadRes.ExitCode
    $p3GoodRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-policy", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "policy-seq3-authorized-rollback.json"), "--organization-id", $orgA, "--device-id", $devA, "--mode", "live", "--apply")
    $p3GoodExit = $p3GoodRes.ExitCode
    $p3GoodObj = if ($p3GoodExit -eq 0) { $p3GoodRes.Stdout | ConvertFrom-Json } else { $null }
    $q18Pass = ($p3BadExit -ne 0) -and ($p3GoodExit -eq 0) -and ($null -ne $p3GoodObj) -and ([bool]$p3GoodObj.isAuthorizedRollback) -and ($p3GoodObj.sequence -eq 3)
    $q18Seq = if ($null -ne $p3GoodObj) { $p3GoodObj.sequence } else { "parse-error" }
    Add-Check "Q18" "Explicit administrative rollback authorization via installed binary" $q18Pass `
      "UnauthorizedDowngradeExit=$p3BadExit (must be non-zero); AuthorizedRollbackExit=$p3GoodExit; sequence=$q18Seq."

    # Q19: Offline startup restoration using persisted DPAPI+AES-GCM LKG trust & policy state
    $offBundleRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-v3-revoke.json"), "--organization-id", $orgA, "--mode", "offline")
    $offBundleExit = $offBundleRes.ExitCode
    $offPolicyRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-policy", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "policy-seq3-authorized-rollback.json"), "--organization-id", $orgA, "--device-id", $devA, "--mode", "offline")
    $offPolicyExit = $offPolicyRes.ExitCode
    $diagOffRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("diagnostics", "--config", $cfgPath)
    $diagOffExit = $diagOffRes.ExitCode
    $diagOffObj = if ($diagOffExit -eq 0) { $diagOffRes.Stdout | ConvertFrom-Json } else { $null }
    $q19Pass = ($offBundleExit -eq 0) -and ($offPolicyExit -eq 0) -and ($diagOffExit -eq 0) -and
      ($null -ne $diagOffObj) -and ($diagOffObj.activeBundleVersion -eq 3) -and ($diagOffObj.cachedPolicySequence -eq 3)
    $q19Bv = if ($null -ne $diagOffObj) { $diagOffObj.activeBundleVersion } else { "parse-error" }
    $q19Seq = if ($null -ne $diagOffObj) { $diagOffObj.cachedPolicySequence } else { "parse-error" }
    Add-Check "Q19" "Offline boot restoration using persisted LKG trust & policy state" $q19Pass `
      "OfflineBundleExit=$offBundleExit; OfflinePolicyExit=$offPolicyExit; persistedBundleVersion=$q19Bv; cachedPolicySeq=$q19Seq."

    # Q20: Reconnection & multi-rotation synchronization (v4 + policy seq 4 signed by qual-policy-v3)
    $b4Res = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-v4-reconnect.json"), "--organization-id", $orgA, "--mode", "live", "--apply")
    $b4Exit = $b4Res.ExitCode
    $p4Res = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-policy", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "policy-seq4-v3-reconnected.json"), "--organization-id", $orgA, "--device-id", $devA, "--mode", "live", "--apply")
    $p4Exit = $p4Res.ExitCode
    $q20Pass = ($b4Exit -eq 0) -and ($p4Exit -eq 0)
    Add-Check "Q20" "Reconnection & multi-rotation trust synchronization via installed binary" $q20Pass `
      "ReconnectBundleV4Exit=$b4Exit; PolicySeq4Exit=$p4Exit."

    # Q21: Invalid trust-bundle rejection (tampered sig, wrong org, version rollback) preserving LKG v4
    $tamperRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-invalid-tampered.json"), "--organization-id", $orgA, "--mode", "live", "--apply")
    $tamperExit = $tamperRes.ExitCode
    $wrongOrgRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-invalid-wrong-org.json"), "--organization-id", $orgA, "--mode", "live", "--apply")
    $wrongOrgExit = $wrongOrgRes.ExitCode
    $rollbackRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("verify-trust-bundle", "--config", $cfgPath, "--file", (Join-Path $fixtureDir "bundle-v2-rotate.json"), "--organization-id", $orgA, "--mode", "live", "--apply")
    $rollbackExit = $rollbackRes.ExitCode
    $diagFinalRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("diagnostics", "--config", $cfgPath)
    $diagFinalExit = $diagFinalRes.ExitCode
    $diagFinalObj = if ($diagFinalExit -eq 0) { $diagFinalRes.Stdout | ConvertFrom-Json } else { $null }
    $q21Pass = ($tamperExit -ne 0) -and ($wrongOrgExit -ne 0) -and ($rollbackExit -ne 0) -and
      ($diagFinalExit -eq 0) -and ($null -ne $diagFinalObj) -and
      ($diagFinalObj.activeBundleVersion -eq 4) -and ($diagFinalObj.cachedPolicySequence -eq 4)
    $q21Bv = if ($null -ne $diagFinalObj) { $diagFinalObj.activeBundleVersion } else { "parse-error" }
    Add-Check "Q21" "Invalid trust-bundle rejection preserving LKG state via installed binary" $q21Pass `
      "TamperedExit=$tamperExit; WrongOrgExit=$wrongOrgExit; RollbackExit=$rollbackExit; PreservedLkgBundleVersion=$q21Bv."
  }
} finally {
  if (Test-Path -LiteralPath $workDir) {
    Remove-Item -LiteralPath $workDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

$results | ConvertTo-Json -Depth 6
if (@($results | Where-Object { -not $_.passed }).Count -gt 0) {
  exit 1
}
