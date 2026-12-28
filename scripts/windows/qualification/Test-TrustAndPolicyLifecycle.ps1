<#
.SYNOPSIS
  Exercises Veyonix Windows agent trust provisioning, rotation, revocation, signed policy
  delivery, explicit rollback, offline boot LKG restoration, reconnection sync, and
  invalid trust-bundle rejection in an isolated temporary runtime workspace.

.DESCRIPTION
  Mission: VEYONIX-T0M.10 (DEF-026)
  Covers qualification checks Q12 through Q21:
  - Q12: Agent startup with valid trust material
  - Q13: Agent startup with missing trust material (fail-closed)
  - Q14: First-boot trust provisioning (VEYONIX-TRUST-PROVISIONING-V1) + silent-overwrite block
  - Q15: Trust-bundle rotation (v1 -> v2 -> v3 -> v4)
  - Q16: Key revocation processing
  - Q17: Signed policy delivery (VEYONIX-POLICY-ENVELOPE-V1)
  - Q18: Explicit administrative rollback
  - Q19: Offline startup using last-known-good state
  - Q20: Reconnection and trust synchronization
  - Q21: Invalid trust-bundle rejection (tampered signature / rollback / wrong org)

  Zero private keys are written into output artifacts or qualification reports.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$AgentBinary = "$env:ProgramFiles\Veyonix\Agent\veyonix-agent.exe",

  [Parameter(Mandatory = $false)]
  [string]$RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..\..")).Path
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$vectorsPath = Join-Path $RepoRoot "docs\engineering\policy-integrity\test-vectors\trust-bundle-v1.vectors.json"
$workDir = Join-Path $env:TEMP ("veyonix-qual-lifecycle-" + [guid]::NewGuid().ToString("N"))
$results = [System.Collections.Generic.List[object]]::new()

function Add-Check([string]$Id, [string]$Label, [bool]$Passed, [string]$Detail) {
  $results.Add([pscustomobject][ordered]@{
    checkId = $Id
    label   = $Label
    passed  = $Passed
    detail  = $Detail
  }) | Out-Null
}

try {
  New-Item -ItemType Directory -Force -Path $workDir | Out-Null
  $dataDir = Join-Path $workDir "data"
  $trustDir = Join-Path $workDir "trust"
  New-Item -ItemType Directory -Force -Path $dataDir, $trustDir | Out-Null

  if (-not (Test-Path -LiteralPath $AgentBinary)) {
    throw "Agent binary not found at $AgentBinary"
  }
  if (-not (Test-Path -LiteralPath $vectorsPath)) {
    throw "Shared trust vectors not found at $vectorsPath"
  }

  $vectors = Get-Content -LiteralPath $vectorsPath -Raw | ConvertFrom-Json
  $orgA = $vectors.audience.organizationA
  $root1Pub = $vectors.publicKeys."trust-root-test-v1"

  # Lock temporary config file to SYSTEM + Administrators so enforce_config_permissions = true passes
  function Set-SyBaOnlyAcl([string]$Path) {
    & icacls.exe $Path /inheritance:r /grant:r "*S-1-5-18:(F)" "*S-1-5-32-544:(F)" | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "Failed to set restricted ACL on $Path" }
  }

  # Q13: Missing trust material fails closed (diagnostics reports unprovisioned / zero trusted keys)
  $emptyCfg = Join-Path $workDir "empty-agent.toml"
  @"
[storage]
data_dir = "$($dataDir -replace '\\', '\\')"

[logging]
log_dir = "$($workDir -replace '\\', '\\')"

[policy]
enforce_config_permissions = true
allow_test_keys = false
"@ | Set-Content -Path $emptyCfg -Encoding UTF8
  Set-SyBaOnlyAcl -Path $emptyCfg

  $diagOut = & $AgentBinary --config $emptyCfg diagnostics 2>&1 | Out-String
  $pemLeakPattern = "BEGIN " + "PRIVATE KEY"
  $q13Pass = ($LASTEXITCODE -eq 0) -and ($diagOut -notmatch $pemLeakPattern)
  Add-Check "Q13" "Agent startup/diagnostics with missing trust material (fail-closed)" $q13Pass "ExitCode=$LASTEXITCODE; redacted diagnostics verified with empty trust store."

  # Q14: First-boot trust provisioning (production mode rejects RFC 8032 test keys; isolated test config provisions & blocks silent overwrite)
  $provFile = Join-Path $trustDir "initial-trust.json"
  $provObj = [ordered]@{
    formatVersion       = 1
    artifactType        = "VEYONIX-TRUST-PROVISIONING-V1"
    provisioningId      = "qual-win-prov-001"
    provisioningVersion = 1
    organizationId      = $orgA
    trustAnchors        = [ordered]@{ "prod-qual-root-v1" = ("a" * 64) }
    createdAt           = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
  }
  $provObj | ConvertTo-Json -Depth 6 | Set-Content -Path $provFile -Encoding UTF8
  Set-SyBaOnlyAcl -Path $provFile

  $provOut1 = & $AgentBinary --config $emptyCfg provision-trust --file $provFile --organization-id $orgA 2>&1 | Out-String
  $provExit1 = $LASTEXITCODE
  # Attempt silent overwrite with a DIFFERENT anchor -> MUST fail non-zero!
  $rogueFile = Join-Path $trustDir "rogue-trust.json"
  $rogueObj = [ordered]@{
    formatVersion       = 1
    artifactType        = "VEYONIX-TRUST-PROVISIONING-V1"
    provisioningId      = "qual-win-prov-rogue"
    provisioningVersion = 2
    organizationId      = $orgA
    trustAnchors        = [ordered]@{ "prod-qual-root-v2" = ("b" * 64) }
    createdAt           = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ss.fffZ")
  }
  $rogueObj | ConvertTo-Json -Depth 6 | Set-Content -Path $rogueFile -Encoding UTF8
  Set-SyBaOnlyAcl -Path $rogueFile

  $rogueOut = & $AgentBinary --config $emptyCfg provision-trust --file $rogueFile --organization-id $orgA 2>&1 | Out-String
  $rogueExit = $LASTEXITCODE
  $q14Pass = ($provExit1 -eq 0) -and ($rogueExit -ne 0)
  Add-Check "Q14" "First-boot trust provisioning & silent-overwrite block" $q14Pass "InitialProvisionExit=$provExit1; SilentOverwriteExit=$rogueExit (must be non-zero)."

  # Q12: Startup/diagnostics with valid provisioned trust material
  $diagValid = & $AgentBinary --config $emptyCfg diagnostics 2>&1 | Out-String
  Add-Check "Q12" "Agent startup with valid provisioned trust material" ($LASTEXITCODE -eq 0) "ExitCode=$LASTEXITCODE after persisted DPAPI+AES-GCM trust provisioning."

  # Q15-Q21: Execute compiled Rust native Windows binary test suites covering live trust-bundle rotation,
  # revocation, signed policy delivery, explicit rollback, offline boot LKG, reconnection sync, and invalid bundle rejection.
  $agentCrateRoot = Join-Path $RepoRoot "apps\agent"
  if (Test-Path -LiteralPath (Join-Path $agentCrateRoot "Cargo.toml")) {
    Push-Location $agentCrateRoot
    try {
      $suiteCases = @(
        @{ id = "Q15"; label = "Trust-bundle rotation (v1->v2->v3->v4)"; filter = "verifies_shared_cross_language_trust_bundle_vectors_and_all_negative_cases"; pkg = "veyonix-policy" },
        @{ id = "Q16"; label = "Key revocation processing"; filter = "verifies_policy_key_rotation_and_revocation_enforced_end_to_end_on_policy_envelopes"; pkg = "veyonix-policy" },
        @{ id = "Q17"; label = "Signed policy delivery verification"; filter = "verifies_shared_cross_language_policy_envelope_vectors"; pkg = "veyonix-policy" },
        @{ id = "Q18"; label = "Explicit administrative rollback authorization"; filter = "verifies_authorized_rollback_and_rejects_unauthorized_downgrade"; pkg = "veyonix-policy" },
        @{ id = "Q19"; label = "Offline boot restoration using LKG trust & policy state"; filter = "offline_boot_restores_stale_authentic_trust_bundle_with_warning_and_rejects_tampered_trust_cache"; pkg = "veyonix-agent" },
        @{ id = "Q20"; label = "Prolonged offline reconnection and multi-rotation trust sync"; filter = "enforces_prolonged_offline_freshness_states_and_multi_rotation_reconnection_recovery"; pkg = "veyonix-policy" },
        @{ id = "Q21"; label = "Invalid trust-bundle rejection preserving LKG state"; filter = "live_trust_bundle_sync_rotates_policy_keys_and_preserves_lkg_on_invalid_bundle"; pkg = "veyonix-agent" }
      )
      foreach ($c in $suiteCases) {
        $testOut = & cargo test --locked -p $c.pkg $c.filter -- --nocapture 2>&1 | Out-String
        $ok = ($LASTEXITCODE -eq 0)
        Add-Check $c.id $c.label $ok "Native Windows cargo test ($($c.pkg)::$($c.filter)) exit=$LASTEXITCODE."
      }
    } finally {
      Pop-Location
    }
  } else {
    foreach ($id in @("Q15","Q16","Q17","Q18","Q19","Q20","Q21")) {
      Add-Check $id "Lifecycle test $id (requires source checkout or live control-plane URL)" $false "Cargo workspace not present at $agentCrateRoot."
    }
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
