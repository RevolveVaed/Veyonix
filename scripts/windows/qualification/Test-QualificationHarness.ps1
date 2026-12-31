<#
.SYNOPSIS
  Regression test suite for Veyonix Windows qualification harness (T0M.19 — RG-08).
  Exercises ACL identity resolution, fail-closed semantics, independent Q05–Q09 execution,
  strict child-JSON validation, and try/finally Q04/Q22 cleanup guarantees.

.DESCRIPTION
  Runs cleanly under Windows PowerShell 5.1 (powershell.exe), PowerShell 7 on Windows (pwsh.exe),
  and PowerShell 7 on Linux (mock/helper tests only; real Windows NTFS & RawSecurityDescriptor
  runtime tests execute when hosted on Windows).
#>
[CmdletBinding()]
param()

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$scriptDir = $PSScriptRoot
$daclScript = Join-Path $scriptDir "Test-NtfsDacls.ps1"
$masterScript = Join-Path $scriptDir "Invoke-VeyonixWindowsQualification.ps1"
$rg09VerifierScript = Join-Path $scriptDir "Verify-ClientQualificationReports.ps1"

. $daclScript -LibraryOnly
. $masterScript -LibraryOnly
. $rg09VerifierScript -LibraryOnly

$isWinHost = ($env:OS -eq "Windows_NT") -or ([bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue))
$results = [System.Collections.Generic.List[object]]::new()

function Assert-Case([string]$Name, [scriptblock]$Assertion) {
  try {
    & $Assertion
    $results.Add([pscustomobject][ordered]@{
      name   = $Name
      passed = $true
      detail = "PASS"
    }) | Out-Null
  } catch {
    $results.Add([pscustomobject][ordered]@{
      name   = $Name
      passed = $false
      detail = $_.Exception.Message
    }) | Out-Null
  }
}

function Assert-True([bool]$Condition, [string]$Message) {
  if (-not $Condition) { throw $Message }
}

function New-MockIdentity([string]$Label, [string]$TranslateSid = "", [bool]$ThrowOnTranslate = $false) {
  $obj = New-Object PSObject
  $obj | Add-Member -MemberType NoteProperty -Name Value -Value $Label
  $obj | Add-Member -MemberType ScriptMethod -Name ToString -Value { return $this.Value } -Force
  if ($ThrowOnTranslate) {
    $obj | Add-Member -MemberType ScriptMethod -Name Translate -Value {
      param($targetType)
      $null = $targetType
      throw 'Some or all identity references could not be translated.'
    }
  } elseif (-not [string]::IsNullOrWhiteSpace($TranslateSid)) {
    $sidCopy = $TranslateSid
    $obj | Add-Member -MemberType ScriptMethod -Name Translate -Value {
      param($targetType)
      $null = $targetType
      $res = New-Object PSObject
      $res | Add-Member -MemberType NoteProperty -Name Value -Value $sidCopy
      return $res
    }.GetNewClosure()
  }
  return $obj
}

# ── 1. Identity Resolution Tests ─────────────────────────────────────────────
Assert-Case "identity_direct_sid_string_resolves_without_translation" {
  $res = Resolve-AclIdentitySid -IdentityReference "S-1-15-2-1"
  Assert-True $res.Resolved "Expected direct SID string to resolve"
  Assert-True ($res.Sid -eq "S-1-15-2-1") "Unexpected SID: $($res.Sid)"
  Assert-True ($res.Method -eq "SidString") "Unexpected method: $($res.Method)"
}

Assert-Case "identity_resolvable_ntaccount_translates_cleanly" {
  $mock = New-MockIdentity -Label "BUILTIN\Administrators" -TranslateSid "S-1-5-32-544"
  $res = Resolve-AclIdentitySid -IdentityReference $mock
  Assert-True $res.Resolved "Expected resolvable NTAccount to resolve"
  Assert-True ($res.Sid -eq "S-1-5-32-544") "Unexpected SID: $($res.Sid)"
  Assert-True ($res.Method -eq "TranslatedIdentityReference") "Unexpected method: $($res.Method)"
}

Assert-Case "identity_translation_exception_is_captured_fail_closed" {
  $mock = New-MockIdentity -Label "APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES" -ThrowOnTranslate $true
  $res = Resolve-AclIdentitySid -IdentityReference $mock
  Assert-True (-not $res.Resolved) "Expected failed translation to remain unresolved"
  Assert-True ($null -eq $res.Sid) "Expected null SID on translation failure"
  Assert-True ($res.Method -eq "TranslationFailed") "Unexpected method: $($res.Method)"
  Assert-True ($res.Error -like "*could not be translated*") "Expected captured exception text"
}

Assert-Case "identity_unresolvable_null_and_plain_name_fail_closed" {
  $nullRes = Resolve-AclIdentitySid -IdentityReference $null
  Assert-True (-not $nullRes.Resolved) "Null identity must fail closed"
  $plainMock = New-MockIdentity -Label "ORPHAN\DeletedAccount"
  $plainRes = Resolve-AclIdentitySid -IdentityReference $plainMock
  Assert-True (-not $plainRes.Resolved) "Unmappable account without Translate must remain unresolved"
}

# ── 2. Access Mask & ACL Security Semantics Tests ────────────────────────────
Assert-Case "access_mask_distinguishes_read_execute_from_write_and_generic_bits" {
  Assert-True (-not (Test-AccessMaskGrantsWrite -AccessMask 0x001200A9L)) "ReadAndExecute must not count as write"
  Assert-True (-not (Test-AccessMaskGrantsWrite -AccessMask ([int64]0xA0000000L))) "GENERIC_READ|GENERIC_EXECUTE must not count as write"
  Assert-True (Test-AccessMaskGrantsWrite -AccessMask 0x00000002L) "FILE_WRITE_DATA must count as write"
  Assert-True (Test-AccessMaskGrantsWrite -AccessMask 0x00000004L) "FILE_APPEND_DATA must count as write"
  Assert-True (Test-AccessMaskGrantsWrite -AccessMask 0x00040000L) "WRITE_DAC must count as write"
  Assert-True (Test-AccessMaskGrantsWrite -AccessMask 0x00080000L) "WRITE_OWNER must count as write"
  Assert-True (Test-AccessMaskGrantsWrite -AccessMask 0x10000000L) "GENERIC_ALL must count as write"
  Assert-True (Test-AccessMaskGrantsWrite -AccessMask 0x40000000L) "GENERIC_WRITE must count as write"
  Assert-True (Test-AccessMaskGrantsWrite -AccessMask $null) "Null mask must fail closed as write"
}

Assert-Case "q05_allows_privileged_write_and_unprivileged_read_execute_only" {
  $rules = @(
    [pscustomobject]@{ IdentityReference = "S-1-5-18"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $true },
    [pscustomobject]@{ IdentityReference = "S-1-5-32-544"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $true },
    [pscustomobject]@{ IdentityReference = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $true },
    [pscustomobject]@{ IdentityReference = "S-1-5-32-545"; AccessControlType = "Allow"; FileSystemRights = 0x001200A9L; IsInherited = $true },
    [pscustomobject]@{ IdentityReference = "S-1-15-2-1"; AccessControlType = "Allow"; FileSystemRights = 0x001200A9L; IsInherited = $true },
    [pscustomobject]@{ IdentityReference = "S-1-15-2-2"; AccessControlType = "Allow"; FileSystemRights = 0xA0000000L; IsInherited = $true },
    [pscustomobject]@{ IdentityReference = "S-1-1-0"; AccessControlType = "Deny"; FileSystemRights = 0x001F01FFL; IsInherited = $false }
  )
  $snap = Convert-AccessRulesToDaclSnapshot -Rules $rules -AreAccessRulesProtected $false
  $eval = Evaluate-InstallDirDaclSnapshot -Snapshot $snap
  Assert-True $eval.Passed "Expected compliant ProgramFiles-style ACL to pass Q05: $($eval.Detail)"
}

Assert-Case "q05_fails_closed_on_forbidden_write_inherited_unresolved_and_unsupported_aces" {
  # Forbidden inherited write for BUILTIN\Users
  $badUser = Convert-AccessRulesToDaclSnapshot -Rules @(
    [pscustomobject]@{ IdentityReference = "S-1-5-32-545"; AccessControlType = "Allow"; FileSystemRights = 0x001301BFL; IsInherited = $true }
  ) -AreAccessRulesProtected $false
  Assert-True (-not (Evaluate-InstallDirDaclSnapshot -Snapshot $badUser).Passed) "Inherited Users Modify ACE must fail Q05"

  # Unresolved Allow ACE granting write MUST fail closed
  $unresMock = New-MockIdentity -Label "UNKNOWN\UnmappedAccount" -ThrowOnTranslate $true
  $badUnres = Convert-AccessRulesToDaclSnapshot -Rules @(
    [pscustomobject]@{ IdentityReference = $unresMock; AccessControlType = "Allow"; FileSystemRights = 0x001301BFL; IsInherited = $false }
  ) -AreAccessRulesProtected $false
  $evalUnres = Evaluate-InstallDirDaclSnapshot -Snapshot $badUnres
  Assert-True (-not $evalUnres.Passed) "Unresolved Allow ACE with write rights must fail closed in Q05"
  Assert-True (@($evalUnres.UnresolvedIdentities).Count -eq 1) "Expected unresolved identity recorded"

  # Unsupported non-Deny ACE type MUST fail closed
  $badAce = Convert-AccessRulesToDaclSnapshot -Rules @(
    [pscustomobject]@{ IdentityReference = "S-1-5-18"; AccessControlType = "Allow"; FileSystemRights = 0x001200A9L; IsInherited = $false; Supported = $false; AceType = "AccessAllowedCallback" }
  ) -AreAccessRulesProtected $false
  Assert-True (-not (Evaluate-InstallDirDaclSnapshot -Snapshot $badAce).Passed) "Unsupported non-Deny ACE must fail closed in Q05"
}

Assert-Case "q06_q08_strict_sy_ba_enforces_protection_allowlist_and_fail_closed" {
  $good = Convert-AccessRulesToDaclSnapshot -Rules @(
    [pscustomobject]@{ IdentityReference = "S-1-5-18"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $false },
    [pscustomobject]@{ IdentityReference = "S-1-5-32-544"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $false },
    [pscustomobject]@{ IdentityReference = "S-1-5-32-545"; AccessControlType = "Deny"; FileSystemRights = 0x001F01FFL; IsInherited = $false }
  ) -AreAccessRulesProtected $true
  Assert-True (Evaluate-StrictSyBaDaclSnapshot -Snapshot $good).Passed "Protected SY+BA DACL with Deny ACE must pass Q06-Q08"

  $unprot = Convert-AccessRulesToDaclSnapshot -Rules @(
    [pscustomobject]@{ IdentityReference = "S-1-5-18"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $false }
  ) -AreAccessRulesProtected $false
  Assert-True (-not (Evaluate-StrictSyBaDaclSnapshot -Snapshot $unprot).Passed) "Unprotected DACL must fail Q06-Q08"

  $extraPrincipal = Convert-AccessRulesToDaclSnapshot -Rules @(
    [pscustomobject]@{ IdentityReference = "S-1-5-18"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $false },
    [pscustomobject]@{ IdentityReference = "S-1-5-32-545"; AccessControlType = "Allow"; FileSystemRights = 0x001200A9L; IsInherited = $false }
  ) -AreAccessRulesProtected $true
  Assert-True (-not (Evaluate-StrictSyBaDaclSnapshot -Snapshot $extraPrincipal).Passed) "Users Read ACE must fail Q06-Q08"

  $unresMock = New-MockIdentity -Label "ORPHAN\Ghost" -ThrowOnTranslate $true
  $unresStrict = Convert-AccessRulesToDaclSnapshot -Rules @(
    [pscustomobject]@{ IdentityReference = "S-1-5-18"; AccessControlType = "Allow"; FileSystemRights = 0x001F01FFL; IsInherited = $false },
    [pscustomobject]@{ IdentityReference = $unresMock; AccessControlType = "Allow"; FileSystemRights = 0x001200A9L; IsInherited = $false }
  ) -AreAccessRulesProtected $true
  $evalStrictUnres = Evaluate-StrictSyBaDaclSnapshot -Snapshot $unresStrict
  Assert-True (-not $evalStrictUnres.Passed) "Unresolved Allow ACE must fail closed in Q06-Q08"
  Assert-True (@($evalStrictUnres.UnresolvedIdentities).Count -eq 1) "Unresolved identity must be reported"

  $nullDacl = [pscustomobject]@{ IsProtected = $true; HasNullDacl = $true; SourceMethod = "Test"; Entries = @() }
  Assert-True (-not (Evaluate-StrictSyBaDaclSnapshot -Snapshot $nullDacl).Passed) "NULL DACL must fail closed"
}

# ── 3. Child Output Validation & Isolation Tests ─────────────────────────────
Assert-Case "child_validator_rejects_missing_duplicate_malformed_and_nonzero_exit" {
  $expected = @("Q05", "Q06", "Q07", "Q08", "Q09")

  # Missing Q07 and duplicate Q06
  $badJson = @(
    @{ checkId = "Q05"; label = "Q05"; status = "PASS"; passed = $true; detail = "ok" },
    @{ checkId = "Q06"; label = "Q06"; status = "PASS"; passed = $true; detail = "ok" },
    @{ checkId = "Q06"; label = "Q06 dup"; status = "PASS"; passed = $true; detail = "dup" },
    @{ checkId = "Q08"; label = "Q08"; status = "PASS"; passed = $true; detail = "ok" },
    @{ checkId = "Q09"; label = "Q09"; status = "PASS"; passed = $true; detail = "ok" }
  ) | ConvertTo-Json -Depth 4
  $recs = Convert-ValidatedChildCheckRecords -SuiteLabel "DACL" -ExpectedCheckIds $expected -ChildExitCode 0 -RawStdout $badJson -RawStderr ""
  Assert-True (@($recs).Count -eq 5) "Must emit exactly 5 records"
  $q06 = @($recs | Where-Object { $_.checkId -eq "Q06" })[0]
  $q07 = @($recs | Where-Object { $_.checkId -eq "Q07" })[0]
  Assert-True (-not $q06.passed -and $q06.detail -like "*DUPLICATE_CHECK_RECORD*") "Duplicate Q06 must FAIL"
  Assert-True (-not $q07.passed -and $q07.detail -like "*MISSING_CHECK_RECORD*") "Missing Q07 must FAIL"

  # Nonzero exit when all records report PASS MUST fail closed
  $allPassJson = @(
    @{ checkId = "Q05"; label = "Q05"; status = "PASS"; passed = $true; detail = "ok" },
    @{ checkId = "Q06"; label = "Q06"; status = "PASS"; passed = $true; detail = "ok" },
    @{ checkId = "Q07"; label = "Q07"; status = "PASS"; passed = $true; detail = "ok" },
    @{ checkId = "Q08"; label = "Q08"; status = "PASS"; passed = $true; detail = "ok" },
    @{ checkId = "Q09"; label = "Q09"; status = "PASS"; passed = $true; detail = "ok" }
  ) | ConvertTo-Json -Depth 4
  $nzRecs = Convert-ValidatedChildCheckRecords -SuiteLabel "DACL" -ExpectedCheckIds $expected -ChildExitCode 1 -RawStdout $allPassJson -RawStderr "child crashed late"
  Assert-True (@($nzRecs | Where-Object { -not $_.passed }).Count -gt 0) "Nonzero exit must never be ignored"

  # Malformed JSON MUST fail every expected ID
  $malRecs = Convert-ValidatedChildCheckRecords -SuiteLabel "DACL" -ExpectedCheckIds $expected -ChildExitCode 1 -RawStdout "NOT JSON {" -RawStderr "err"
  Assert-True (@($malRecs | Where-Object { -not $_.passed }).Count -eq 5) "Malformed JSON must fail all 5 checks"
}

Assert-Case "isolated_child_execution_preserves_independent_q05_q09_json_and_space_paths" {
  $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("veyonix t0m19 spaces " + [guid]::NewGuid().ToString("N"))
  $stderrLog = Join-Path $tmpRoot "stderr.log"
  try {
    New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null
    $missingInstall = Join-Path $tmpRoot "missing install dir"
    $missingData = Join-Path $tmpRoot "missing program data"
    $missingBin = Join-Path $tmpRoot "missing agent.exe"
    $run = Invoke-IsolatedChildPowerShellScript -ScriptPath $daclScript `
      -ScriptArguments @("-InstallDir", $missingInstall, "-ProgramDataDir", $missingData, "-AgentBinary", $missingBin, "-TestReparsePointRejection") `
      -StderrLogPath $stderrLog
    Assert-True ($run.ExitCode -ne 0) "Missing targets must return nonzero exit code"
    $parsed = Convert-ValidatedChildCheckRecords -SuiteLabel "DACL" -ExpectedCheckIds @("Q05","Q06","Q07","Q08","Q09") `
      -ChildExitCode $run.ExitCode -RawStdout $run.Stdout -RawStderr $run.Stderr -InvokeError ([string]$run.InvokeError)
    Assert-True (@($parsed).Count -eq 5) "All 5 independent records Q05-Q09 must be emitted even when Q05 fails"
    foreach ($cid in @("Q05","Q06","Q07","Q08","Q09")) {
      $hit = @($parsed | Where-Object { $_.checkId -eq $cid })
      Assert-True ($hit.Count -eq 1) "Expected exactly 1 record for $cid"
      Assert-True (-not $hit[0].passed) "Expected $cid to fail on missing path"
    }
  } finally {
    if (Test-Path -LiteralPath $tmpRoot) {
      Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

# ── 4. Guaranteed Q04/Q22 Cleanup & Summary Integrity Tests ──────────────────
Assert-Case "try_finally_executes_q04_q22_cleanup_after_intermediate_failure_and_skips_when_not_installed" {
  $cleanupMarker = $false
  $resFail = Invoke-QualificationLifecycleWithGuaranteedCleanup `
    -ExecuteInstall { return $true } `
    -ExecuteBody { throw "Simulated Q05 crash" } `
    -ExecuteCleanupQ04AndQ22 { $script:cleanupMarker = $true }
  Assert-True $resFail.InstalledByRun "Expected InstalledByRun=true"
  Assert-True $resFail.CleanupExecuted "Expected cleanup to execute after intermediate body throw"
  Assert-True ($resFail.BodyError -like "*Simulated Q05 crash*") "Expected body error captured"

  $resNoInstall = Invoke-QualificationLifecycleWithGuaranteedCleanup `
    -ExecuteInstall { return $false } `
    -ExecuteBody { throw "Should never run" } `
    -ExecuteCleanupQ04AndQ22 { throw "Cleanup must not touch unrelated pre-existing install" }
  Assert-True (-not $resNoInstall.CleanupExecuted) "Cleanup must NOT run when Q01 did not install"
  Assert-True ($null -eq $resNoInstall.CleanupError) "No cleanup error expected when not installed"

  $resCleanupErr = Invoke-QualificationLifecycleWithGuaranteedCleanup `
    -ExecuteInstall { return $true } `
    -ExecuteBody { } `
    -ExecuteCleanupQ04AndQ22 { throw "Simulated uninstall lock" }
  Assert-True $resCleanupErr.CleanupExecuted "Expected cleanup attempted"
  Assert-True ($resCleanupErr.CleanupError -like "*Simulated uninstall lock*") "Cleanup failure must be captured"
}

Assert-Case "summary_rejects_incomplete_skipped_blocked_and_never_grants_client_verdict_on_server" {
  $partial = @(
    [pscustomobject]@{ checkId = "Q01"; status = "PASS"; passed = $true },
    [pscustomobject]@{ checkId = "Q02"; status = "PASS"; passed = $true }
  )
  $sumPartial = Build-QualificationSummary -AllChecks $partial -OsClassification "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"
  Assert-True (-not $sumPartial.allMandatoryExecutedAndPassed) "Incomplete 2-check report must not pass"
  Assert-True ($sumPartial.verdict -eq "FAILED") "Incomplete report verdict must be FAILED"

  $full22 = @(foreach ($id in $Script:AllMandatoryCheckIds) {
    [pscustomobject]@{ checkId = $id; status = "PASS"; passed = $true }
  })
  $sumServer = Build-QualificationSummary -AllChecks $full22 -OsClassification "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"
  Assert-True $sumServer.allMandatoryExecutedAndPassed "22/22 pass must succeed"
  Assert-True ($sumServer.verdict -eq "HOSTED_SERVER_RUNTIME_PASSED_CLIENT_PENDING") "Windows Server must never emit CLIENT_RUNTIME_QUALIFIED"

  $withSkipped = @($full22)
  $withSkipped[4] = [pscustomobject]@{ checkId = "Q05"; status = "SKIPPED"; passed = $false }
  $sumSkip = Build-QualificationSummary -AllChecks $withSkipped -OsClassification "WINDOWS_11_CLIENT"
  Assert-True (-not $sumSkip.allMandatoryExecutedAndPassed) "Any SKIPPED check must fail verdict"
  Assert-True ($sumSkip.skippedChecks -eq 1 -and $sumSkip.verdict -eq "FAILED") "Expected skippedChecks=1 and FAILED"
}

Assert-Case "q09_isolated_config_and_stderr_sanitization_and_lifecycle_acl_syntax" {
  $q09Toml = New-IsolatedQ09ConfigContent -DataDir 'C:\Temp\qual-q09\data' -LogDir 'C:\Temp\qual-q09\logs'
  Assert-True ($q09Toml -like '*data_dir = "C:\\Temp\\qual-q09\\data"*') "Q09 config must specify escaped isolated data_dir"
  Assert-True ($q09Toml -like '*log_dir = "C:\\Temp\\qual-q09\\logs"*') "Q09 config must specify escaped isolated log_dir"
  Assert-True ($q09Toml -like '*allow_test_keys = false*') "Q09 config must preserve allow_test_keys = false"

  $sanitized = Format-SanitizedStderrExcerpt -Text "line1`r`n`tline2"
  Assert-True ($sanitized -eq "line1 line2") "Expected collapsed single-line stderr excerpt, got '$sanitized'"
  $redacted = Format-SanitizedStderrExcerpt -Text ("-----" + "BEGIN " + "PRIVATE KEY" + "-----")
  Assert-True ($redacted -eq "<redacted-sensitive-output>") "Expected sensitive stderr excerpt redaction"

  $lifeScriptRaw = Get-Content -LiteralPath (Join-Path $PSScriptRoot "Test-TrustAndPolicyLifecycle.ps1") -Raw
  Assert-True ($lifeScriptRaw -match '"/grant:r",\s*"\*S-1-5-18:\(F\)"') "Set-SyBaOnlyAcl must pass explicit /grant:r for SYSTEM"
  Assert-True ($lifeScriptRaw -match '"/grant:r",\s*"\*S-1-5-32-544:\(F\)"') "Set-SyBaOnlyAcl must pass explicit /grant:r for Administrators"
  Assert-True ($lifeScriptRaw -match '"/reset"') "Set-SyBaOnlyAcl must clear stray explicit ACEs via /reset first"
}

# ── 4b. T0M.21 RG-09 Client OS Support & Cross-Platform Verifier Tests ──────
Assert-Case "rg09_client_support_assessment_enforces_dec2026_win10_esu_and_win11_lifecycle" {
  $srv = Get-WindowsClientSupportAssessment -ProductType 3 -Caption "Microsoft Windows Server 2025 Datacenter" -BuildNumber 26100 -DisplayVersion "24H2" -EditionId "ServerDatacenter" -LicensingStatus "Licensed"
  Assert-True (-not $srv.IsClientOs -and (-not $srv.SupportedClientSku) -and $srv.QualificationCategory -eq "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION") "Windows Server must never qualify as client"

  $w11_26h2 = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 11 Enterprise" -BuildNumber 26300 -DisplayVersion "26H2" -EditionId "Enterprise" -LicensingStatus "Licensed"
  Assert-True ($w11_26h2.SupportedClientSku -and $w11_26h2.QualificationCategory -eq "WINDOWS_11_CLIENT") "Licensed Win11 26H2 Enterprise must be supported"

  $w11_25h2 = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 11 Pro" -BuildNumber 26200 -DisplayVersion "25H2" -EditionId "Professional" -LicensingStatus "Licensed"
  Assert-True ($w11_25h2.SupportedClientSku) "Licensed Win11 25H2 Pro must be supported"

  $w11_24h2_ent = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 11 Enterprise" -BuildNumber 26100 -DisplayVersion "24H2" -EditionId "Enterprise" -LicensingStatus "Licensed"
  Assert-True ($w11_24h2_ent.SupportedClientSku) "Licensed Win11 24H2 Enterprise must remain supported through Oct 2027"

  $w11_24h2_pro = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 11 Pro" -BuildNumber 26100 -DisplayVersion "24H2" -EditionId "Professional" -LicensingStatus "Licensed"
  Assert-True (-not $w11_24h2_pro.SupportedClientSku) "Win11 24H2 Pro reached EOS Oct 13, 2026 and must be rejected"

  $w11_unlic = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 11 Enterprise" -BuildNumber 26300 -DisplayVersion "26H2" -EditionId "Enterprise" -LicensingStatus "Unlicensed"
  Assert-True (-not $w11_unlic.SupportedClientSku) "Unlicensed Win11 client must be rejected"

  $w10_esu = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 10 Enterprise" -BuildNumber 19045 -DisplayVersion "22H2" -EditionId "Enterprise" -LicensingStatus "Licensed" -EsuAddonLicensed $true
  Assert-True ($w10_esu.SupportedClientSku -and $w10_esu.EsuVerified -and $w10_esu.QualificationCategory -eq "WINDOWS_10_CLIENT") "Win10 22H2 Enterprise with active ESU must be supported"

  $w10_no_esu = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 10 Enterprise" -BuildNumber 19045 -DisplayVersion "22H2" -EditionId "Enterprise" -LicensingStatus "Licensed" -EsuAddonLicensed $false
  Assert-True (-not $w10_no_esu.SupportedClientSku) "Win10 22H2 without active ESU must be rejected"

  $w10_home = Get-WindowsClientSupportAssessment -ProductType 1 -Caption "Microsoft Windows 10 Home" -BuildNumber 19045 -DisplayVersion "22H2" -EditionId "Core" -LicensingStatus "Licensed" -EsuAddonLicensed $true
  Assert-True (-not $w10_home.SupportedClientSku) "Win10 Home is not eligible for commercial ESU qualification"

  $full22 = @(foreach ($id in $Script:AllMandatoryCheckIds) { [pscustomobject]@{ checkId = $id; status = "PASS"; passed = $true } })
  $unsupSum = Build-QualificationSummary -AllChecks $full22 -OsClassification "WINDOWS_10_CLIENT" -SupportedClientSku $false
  Assert-True ($unsupSum.verdict -eq "CLIENT_OS_UNSUPPORTED_OR_UNLICENSED") "Unsupported client SKU must not receive CLIENT_RUNTIME_QUALIFIED"
}

# ── 4c. DEF-T0M24-002 SoftwareLicensingProduct Resolution Regression Tests ───
Assert-Case "def_t0m24_002_windows_os_application_id_matches_official_microsoft_guid" {
  Assert-True ((Get-VeyonixWindowsOsApplicationId) -eq "55c92734-d682-4d71-983e-d6ec3f16059f") "Expected official Microsoft Windows OS ApplicationID (983e, not typo 98e3)"
}

Assert-Case "def_t0m24_002_licensing_resolution_covers_all_8_mandatory_cases" {
  $winAppId = Get-VeyonixWindowsOsApplicationId
  $officeAppId = "0ff1ce15-a989-479d-af46-f275c6370663"

  # 1. Valid Enterprise Evaluation licence
  $evalRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), EnterpriseEval edition"; LicenseStatus = 1; HasPartialProductKey = $true }
  )
  Assert-True ($evalRes.LicensingStatus -eq "Licensed" -and (-not $evalRes.EsuAddonLicensed)) "Case 1 failed: valid EnterpriseEval must resolve to Licensed, got '$($evalRes.LicensingStatus)'"

  # 2. Valid commercial Windows licence
  $commRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Enterprise edition"; LicenseStatus = 1; HasPartialProductKey = $true }
  )
  Assert-True ($commRes.LicensingStatus -eq "Licensed") "Case 2 failed: valid commercial Windows must resolve to Licensed"

  # 3. Non-licensed Windows entry (Notification & Unlicensed)
  $notifRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Professional edition"; LicenseStatus = 5; HasPartialProductKey = $true }
  )
  Assert-True ($notifRes.LicensingStatus -eq "Notification") "Case 3a failed: Notification status expected, got '$($notifRes.LicensingStatus)'"
  $unlicKeyedRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Professional edition"; LicenseStatus = 0; HasPartialProductKey = $true }
  )
  Assert-True ($unlicKeyedRes.LicensingStatus -eq "Unlicensed") "Case 3b failed: Unlicensed status expected, got '$($unlicKeyedRes.LicensingStatus)'"

  # 4. Empty CIM result
  $emptyRes = Resolve-WindowsOsLicensingStatus -Records @()
  Assert-True ($emptyRes.LicensingStatus -eq "Unknown" -and (-not $emptyRes.EsuAddonLicensed)) "Case 4 failed: empty CIM result must return Unknown"

  # 5. Null PartialProductKey (even if LicenseStatus=1, must NEVER claim Licensed)
  $nullKeyRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Enterprise edition"; LicenseStatus = 1; PartialProductKey = $null }
  )
  Assert-True ($nullKeyRes.LicensingStatus -eq "Unlicensed") "Case 5 failed: null PartialProductKey must never resolve to Licensed, got '$($nullKeyRes.LicensingStatus)'"

  # 6. Multiple returned entries (unkeyed templates + Office SKU + keyed EnterpriseEval + licensed ESU add-on)
  $multiRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $officeAppId; Name = "Office 21, ProPlus"; LicenseStatus = 1; HasPartialProductKey = $true },
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Professional edition"; LicenseStatus = 0; HasPartialProductKey = $false },
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Enterprise edition"; LicenseStatus = 0; HasPartialProductKey = $false },
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), EnterpriseEval edition"; LicenseStatus = 1; HasPartialProductKey = $true },
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Client-ESU-Year2 add-on for Extended Security Updates"; LicenseStatus = 1; HasPartialProductKey = $true }
  )
  Assert-True ($multiRes.LicensingStatus -eq "Licensed" -and $multiRes.EsuAddonLicensed) "Case 6 failed: multi-entry active SKU + ESU must resolve cleanly"

  # 7. CIM failure (must fail closed, never convert into Licensed)
  $failRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Enterprise edition"; LicenseStatus = 1; HasPartialProductKey = $true }
  ) -QueryFailed $true
  Assert-True ($failRes.LicensingStatus -eq "QueryFailed" -and (-not $failRes.EsuAddonLicensed)) "Case 7 failed: CIM query exception must fail closed as QueryFailed"

  # 8. Ambiguous Windows product identity (conflicting keyed statuses AND unrecognized/blank product name)
  $conflictRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Enterprise edition"; LicenseStatus = 1; HasPartialProductKey = $true },
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Windows(R), Professional edition"; LicenseStatus = 5; HasPartialProductKey = $true }
  )
  Assert-True ($conflictRes.LicensingStatus -eq "Ambiguous") "Case 8a failed: conflicting keyed statuses must fail closed as Ambiguous, got '$($conflictRes.LicensingStatus)'"

  $ambigNameRes = Resolve-WindowsOsLicensingStatus -Records @(
    [pscustomobject]@{ ApplicationID = $winAppId; Name = "Unrecognized Generic SKU"; LicenseStatus = 1; HasPartialProductKey = $true },
    [pscustomobject]@{ ApplicationID = $winAppId; Name = ""; LicenseStatus = 1; HasPartialProductKey = $true }
  )
  Assert-True ($ambigNameRes.LicensingStatus -eq "Ambiguous") "Case 8b failed: unrecognized/blank product identity must fail closed as Ambiguous, got '$($ambigNameRes.LicensingStatus)'"
}

Assert-Case "rg09_cross_platform_verifier_accepts_valid_pair_and_fails_closed_on_violations" {
  $tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veyonix-rg09-verify-test-" + [guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null
  try {
    $msiHashA = "a" * 64
    $msiHashB = "b" * 64
    $fullChecks = @(foreach ($id in $Script:AllMandatoryCheckIds) {
      [ordered]@{ checkId = $id; label = "Check $id"; status = "PASS"; passed = $true; detail = "PASS" }
    })

    function New-SynthReport([string]$Path, [hashtable]$OsOverrides, [string]$MsiSha, [bool]$AllowPreClean = $false, [object[]]$Checks = $null, [string]$Verdict = "CLIENT_RUNTIME_QUALIFIED") {
      $useChecks = if ($null -eq $Checks) { $fullChecks } else { $Checks }
      $osEnv = [ordered]@{
        caption                          = "Microsoft Windows 11 Enterprise"
        version                          = "10.0.26300"
        buildNumber                      = "26300"
        ubr                              = 100
        fullBuild                        = "10.0.26300.100"
        displayVersion                   = "26H2"
        editionId                        = "Enterprise"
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
        schemaVersion         = "1.3.0"
        mission               = "VEYONIX-T0M.21"
        executedAtUtc         = "2026-12-30T08:00:00Z"
        releaseClassification = "NOT FOR PRODUCTION DEPLOYMENT"
        safetyControls        = [ordered]@{
          allowPreClean       = $AllowPreClean
          preExistingDetected = $false
          preCleanPerformed   = $false
          cleanupGuaranteed   = $true
          bodyError           = $null
          cleanupError        = $null
        }
        osEnvironment         = $osEnv
        msiArtifact           = [ordered]@{
          filename       = "veyonix-agent-0.1.0-x64.msi"
          productVersion = "0.1.0"
          upgradeCode    = "{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}"
          sha256         = $MsiSha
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
      $doc | ConvertTo-Json -Depth 8 | Set-Content -Path $Path -Encoding UTF8
    }

    $w10Ok = Join-Path $tmpDir "win10-ok.json"
    New-SynthReport -Path $w10Ok -MsiSha $msiHashA -OsOverrides @{
      caption               = "Microsoft Windows 10 Enterprise"
      version               = "10.0.19045"
      buildNumber           = "19045"
      displayVersion        = "22H2"
      editionId             = "Enterprise"
      esuAddonLicensed      = $true
      qualificationCategory = "WINDOWS_10_CLIENT"
    }
    $w11Ok = Join-Path $tmpDir "win11-ok.json"
    New-SynthReport -Path $w11Ok -MsiSha $msiHashA -OsOverrides @{}

    $okRes = Invoke-Rg09CrossPlatformVerification -Win10Path $w10Ok -Win11Paths @($w11Ok) -ExpectedSha256 $msiHashA
    Assert-True ($okRes.rg09Qualified -and $okRes.verdict -eq "RG09_QUALIFIED") "Valid Win10 ESU + Win11 26H2 pair must pass: $($okRes.errors -join '; ')"

    # 1. Server OS substituted as Win11 must fail closed
    $srvSub = Join-Path $tmpDir "server-sub.json"
    New-SynthReport -Path $srvSub -MsiSha $msiHashA -OsOverrides @{
      caption     = "Microsoft Windows Server 2025 Datacenter"
      productType = 3
      editionId   = "ServerDatacenter"
    }
    $srvRes = Invoke-Rg09CrossPlatformVerification -Win10Path $w10Ok -Win11Paths @($srvSub) -ExpectedSha256 $msiHashA
    Assert-True (-not $srvRes.rg09Qualified -and (($srvRes.errors -join " ") -like "*NON_CLIENT_OS*")) "Windows Server substitution must be rejected"

    # 2. EOL Win11 24H2 Pro (even with spoofed supportedClientSku=true) must fail closed
    $eol24h2 = Join-Path $tmpDir "win11-24h2-pro.json"
    New-SynthReport -Path $eol24h2 -MsiSha $msiHashA -OsOverrides @{
      caption        = "Microsoft Windows 11 Pro"
      buildNumber    = "26100"
      displayVersion = "24H2"
      editionId      = "Professional"
    }
    $eolRes = Invoke-Rg09CrossPlatformVerification -Win10Path $w10Ok -Win11Paths @($eol24h2) -ExpectedSha256 $msiHashA
    Assert-True (-not $eolRes.rg09Qualified -and (($eolRes.errors -join " ") -like "*UNSUPPORTED_OR_UNLICENSED_CLIENT*")) "EOL Win11 24H2 Pro must be rejected"

    # 3. Win10 without ESU must fail closed
    $w10NoEsu = Join-Path $tmpDir "win10-noesu.json"
    New-SynthReport -Path $w10NoEsu -MsiSha $msiHashA -OsOverrides @{
      caption               = "Microsoft Windows 10 Enterprise"
      buildNumber           = "19045"
      displayVersion        = "22H2"
      editionId             = "Enterprise"
      esuAddonLicensed      = $false
      qualificationCategory = "WINDOWS_10_CLIENT"
    }
    $noEsuRes = Invoke-Rg09CrossPlatformVerification -Win10Path $w10NoEsu -Win11Paths @($w11Ok) -ExpectedSha256 $msiHashA
    Assert-True (-not $noEsuRes.rg09Qualified -and (($noEsuRes.errors -join " ") -like "*UNSUPPORTED_OR_UNLICENSED_CLIENT*")) "Win10 without active ESU must be rejected"

    # 4. Mismatched MSI SHA-256 across Win10 and Win11 must fail closed
    $w11DiffMsi = Join-Path $tmpDir "win11-diffmsi.json"
    New-SynthReport -Path $w11DiffMsi -MsiSha $msiHashB -OsOverrides @{}
    $diffRes = Invoke-Rg09CrossPlatformVerification -Win10Path $w10Ok -Win11Paths @($w11DiffMsi) -ExpectedSha256 $msiHashA
    Assert-True (-not $diffRes.rg09Qualified -and (($diffRes.errors -join " ") -like "*CROSS_PLATFORM_MSI_MISMATCH*")) "Cross-platform MSI digest mismatch must be rejected"

    # 5. allowPreClean=true and incomplete check count must fail closed
    $badPre = Join-Path $tmpDir "win11-preclean.json"
    New-SynthReport -Path $badPre -MsiSha $msiHashA -AllowPreClean $true -Checks ($fullChecks[0..20]) -OsOverrides @{}
    $preRes = Invoke-Rg09CrossPlatformVerification -Win10Path $w10Ok -Win11Paths @($badPre) -ExpectedSha256 $msiHashA
    Assert-True (-not $preRes.rg09Qualified -and (($preRes.errors -join " ") -like "*PRECLEAN_PROHIBITED*") -and (($preRes.errors -join " ") -like "*INCOMPLETE_CHECKS*")) "allowPreClean=true and 21/22 report must be rejected"
  } finally {
    if (Test-Path -LiteralPath $tmpDir) {
      Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

Assert-Case "t0m26_mission_metadata_supports_default_supplied_both_paths_validation_and_verifier_compat" {
  # 0. Static invariant: Invoke-VeyonixWindowsQualification.ps1 must contain zero hardcoded stale VEYONIX-T0M.21 mission IDs
  $harnessSrc = Get-Content -LiteralPath $masterScript -Raw
  Assert-True ($harnessSrc -notmatch 'mission\s*=\s*"VEYONIX-T0M\.21"') "Invoke-VeyonixWindowsQualification.ps1 must not hardcode stale mission VEYONIX-T0M.21"

  # 1. Default mission ID when omitted
  $defaultId = Get-VeyonixDefaultQualificationMissionId
  Assert-True ($defaultId -eq "VEYONIX-WINDOWS-QUALIFICATION") "Expected default mission ID VEYONIX-WINDOWS-QUALIFICATION, got '$defaultId'"
  $resolvedDefault = Resolve-QualificationMissionId
  Assert-True ($resolvedDefault -eq $defaultId) "Omitting -MissionId must resolve to default '$defaultId', got '$resolvedDefault'"

  # 2. Supplied mission ID is preserved verbatim
  $suppliedId = "VEYONIX-T0M.26"
  $resolvedSupplied = Resolve-QualificationMissionId -MissionId $suppliedId -WasExplicitlySpecified $true
  Assert-True ($resolvedSupplied -eq $suppliedId) "Supplied mission ID must be preserved verbatim, got '$resolvedSupplied'"

  # 3. Both report-generation paths (normal completion & safety-block) agree identically for default and supplied mission IDs
  $synthOs = [pscustomobject]@{
    Caption            = "Microsoft Windows 11 Enterprise Evaluation"
    Version            = "10.0.26300"
    BuildNumber        = "26300"
    Ubr                = 9457
    FullBuild          = "10.0.26300.9457"
    DisplayVersion     = "26H2"
    EditionId          = "EnterpriseEval"
    ProductType        = 1
    OsArchitecture     = "64-bit"
    LicensingStatus    = "Licensed"
    EsuAddonLicensed   = $false
    SupportedClientSku = $true
    SupportAssessment  = "Supported Windows 11 26H2+ client"
  }
  $all22 = @(foreach ($cid in (Get-VeyonixMandatoryCheckIds)) {
    [pscustomobject][ordered]@{ checkId = $cid; label = "Check $cid"; status = "PASS"; passed = $true; detail = "PASS" }
  })
  $sum22 = Build-QualificationSummary -AllChecks $all22 -OsClassification "WINDOWS_11_CLIENT" -SupportedClientSku $true
  $msiHex = "d" * 64

  $normDefault = New-QualificationReport `
    -AllowPreCleanFlag $false -PreExistingDetected $false -PreCleanPerformed $false -CleanupGuaranteed $true `
    -OsMeta $synthOs -OsClassification "WINDOWS_11_CLIENT" `
    -MsiFilename "veyonix-agent-0.1.0-x64.msi" -ProductVersion "0.1.0" -UpgradeCode (Get-VeyonixExpectedUpgradeCode) -MsiSha256 $msiHex `
    -Summary $sum22 -Checks $all22
  $blockDefault = New-SafetyBlockQualificationReport `
    -OsMeta $synthOs -OsClassification "WINDOWS_11_CLIENT" `
    -ExistingService $true -ExistingRegistry $null -ExistingBinary $false
  Assert-True ($normDefault.mission -eq $defaultId -and $blockDefault.mission -eq $defaultId) "Both report paths must emit default mission '$defaultId' (norm=$($normDefault.mission), block=$($blockDefault.mission))"
  Assert-True ($normDefault.schemaVersion -eq "1.3.0" -and $blockDefault.schemaVersion -eq "1.3.0") "Schema version 1.3.0 must remain unchanged"

  $normSupplied = New-QualificationReport `
    -MissionId $suppliedId -MissionIdSpecified $true `
    -AllowPreCleanFlag $false -PreExistingDetected $false -PreCleanPerformed $false -CleanupGuaranteed $true `
    -OsMeta $synthOs -OsClassification "WINDOWS_11_CLIENT" `
    -MsiFilename "veyonix-agent-0.1.0-x64.msi" -ProductVersion "0.1.0" -UpgradeCode (Get-VeyonixExpectedUpgradeCode) -MsiSha256 $msiHex `
    -Summary $sum22 -Checks $all22
  $blockSupplied = New-SafetyBlockQualificationReport `
    -MissionId $suppliedId -MissionIdSpecified $true `
    -OsMeta $synthOs -OsClassification "WINDOWS_11_CLIENT" `
    -ExistingService $true -ExistingRegistry $null -ExistingBinary $false
  Assert-True ($normSupplied.mission -eq $suppliedId -and $blockSupplied.mission -eq $suppliedId) "Both report paths must emit supplied mission '$suppliedId' (norm=$($normSupplied.mission), block=$($blockSupplied.mission))"

  # 4. Invalid mission IDs fail safely (unit helper AND real CLI child-process execution)
  $invalidCases = @(
    @{ Val = ""; Explicit = $true; Desc = "explicit_empty" },
    @{ Val = "   "; Explicit = $true; Desc = "whitespace_only" },
    @{ Val = "VEYONIX T0M26"; Explicit = $true; Desc = "contains_space" },
    @{ Val = "VEYONIX-T0M.26`nINJECT"; Explicit = $true; Desc = "contains_newline" },
    @{ Val = " VEYONIX-T0M.26"; Explicit = $true; Desc = "leading_space" },
    @{ Val = "-VEYONIX-T0M.26"; Explicit = $true; Desc = "leading_dash" },
    @{ Val = ".VEYONIX-T0M.26"; Explicit = $true; Desc = "leading_dot" },
    @{ Val = "../escape"; Explicit = $true; Desc = "path_traversal" },
    @{ Val = "A"; Explicit = $true; Desc = "too_short" },
    @{ Val = ("M" * 65); Explicit = $true; Desc = "too_long_65" }
  )
  foreach ($bad in $invalidCases) {
    $threw = $false
    try {
      [void](Resolve-QualificationMissionId -MissionId $bad.Val -WasExplicitlySpecified $bad.Explicit)
    } catch {
      $threw = ($_.Exception.Message -like "*INVALID_MISSION_ID*")
    }
    Assert-True $threw "Invalid mission ID case '$($bad.Desc)' must throw INVALID_MISSION_ID"
  }

  # Real child-process CLI rejection before host mutation (works identically on Linux pwsh 7 and Windows PS 5.1)
  $tmpMetaDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veyonix-t0m26-meta-test-" + [guid]::NewGuid().ToString("N"))
  New-Item -ItemType Directory -Force -Path $tmpMetaDir | Out-Null
  try {
    $cliBadCharRun = Invoke-IsolatedChildPowerShellScript `
      -ScriptPath $masterScript `
      -ScriptArguments @("-MsiPath", "nonexistent.msi", "-MissionId", "../escape") `
      -StderrLogPath (Join-Path $tmpMetaDir "bad-char-mission.stderr.log")
    Assert-True ($cliBadCharRun.ExitCode -ne 0) "CLI invocation with disallowed -MissionId must exit non-zero (got $($cliBadCharRun.ExitCode))"
    Assert-True (($cliBadCharRun.Stderr + $cliBadCharRun.Stdout) -like "*INVALID_MISSION_ID*") "CLI rejection for disallowed -MissionId must report INVALID_MISSION_ID (stderr=$($cliBadCharRun.Stderr) err=$($cliBadCharRun.InvokeError))"

    # Also test space-containing and explicit empty -MissionId via ProcessStartInfo with exact quoting
    $psBin = Get-CurrentPowerShellExecutable
    foreach ($cliCase in @(
      @{ Arg = '"bad mission id"'; Label = "space_mission_id" },
      @{ Arg = '""'; Label = "empty_mission_id" }
    )) {
      $psi = [System.Diagnostics.ProcessStartInfo]::new()
      $psi.FileName = $psBin
      $psi.Arguments = "-NoProfile -NonInteractive -File `"$masterScript`" -MsiPath nonexistent.msi -MissionId $($cliCase.Arg)"
      $psi.UseShellExecute = $false
      $psi.RedirectStandardOutput = $true
      $psi.RedirectStandardError = $true
      $psi.CreateNoWindow = $true
      $proc = [System.Diagnostics.Process]::Start($psi)
      try {
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $proc.WaitForExit()
        $cOut = $outTask.GetAwaiter().GetResult()
        $cErr = $errTask.GetAwaiter().GetResult()
        $cCode = $proc.ExitCode
      } finally {
        $proc.Dispose()
      }
      Assert-True ($cCode -ne 0) "CLI invocation for $($cliCase.Label) must exit non-zero (got $cCode)"
      Assert-True (($cErr + $cOut) -like "*INVALID_MISSION_ID*") "CLI rejection for $($cliCase.Label) must report INVALID_MISSION_ID (stderr=$cErr)"
    }

    # 5. Existing verifier behavior remains unchanged for both default and supplied mission IDs
    $w10Os = [pscustomobject]@{
      Caption            = "Microsoft Windows 10 Enterprise"
      Version            = "10.0.19045"
      BuildNumber        = "19045"
      Ubr                = 6456
      FullBuild          = "10.0.19045.6456"
      DisplayVersion     = "22H2"
      EditionId          = "Enterprise"
      ProductType        = 1
      OsArchitecture     = "64-bit"
      LicensingStatus    = "Licensed"
      EsuAddonLicensed   = $true
      SupportedClientSku = $true
      SupportAssessment  = "Supported Windows 10 22H2 with ESU"
    }
    $sumW10 = Build-QualificationSummary -AllChecks $all22 -OsClassification "WINDOWS_10_CLIENT" -SupportedClientSku $true
    $w10Rep = New-QualificationReport `
      -MissionId $suppliedId -MissionIdSpecified $true `
      -AllowPreCleanFlag $false -PreExistingDetected $false -PreCleanPerformed $false -CleanupGuaranteed $true `
      -OsMeta $w10Os -OsClassification "WINDOWS_10_CLIENT" `
      -MsiFilename "veyonix-agent-0.1.0-x64.msi" -ProductVersion "0.1.0" -UpgradeCode (Get-VeyonixExpectedUpgradeCode) -MsiSha256 $msiHex `
      -Summary $sumW10 -Checks $all22

    $pW10 = Join-Path $tmpMetaDir "w10-t0m26.json"
    $pW11Default = Join-Path $tmpMetaDir "w11-default.json"
    $pW11Supplied = Join-Path $tmpMetaDir "w11-t0m26.json"
    $w10Rep | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $pW10 -Encoding UTF8
    $normDefault | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $pW11Default -Encoding UTF8
    $normSupplied | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $pW11Supplied -Encoding UTF8

    $vDefault = Invoke-Rg09CrossPlatformVerification -Win10Path $pW10 -Win11Paths @($pW11Default) -ExpectedSha256 $msiHex
    Assert-True ($vDefault.rg09Qualified -and $vDefault.errorCount -eq 0) "Verifier must accept report with default mission ID: $($vDefault.errors -join '; ')"

    $vSupplied = Invoke-Rg09CrossPlatformVerification -Win10Path $pW10 -Win11Paths @($pW11Supplied) -ExpectedSha256 $msiHex
    Assert-True ($vSupplied.rg09Qualified -and $vSupplied.errorCount -eq 0) "Verifier must accept report with supplied mission ID '$suppliedId': $($vSupplied.errors -join '; ')"
  } finally {
    if (Test-Path -LiteralPath $tmpMetaDir) {
      Remove-Item -LiteralPath $tmpMetaDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

# ── 5. Genuine Windows Runtime Tests (RawSecurityDescriptor + Real %ProgramFiles%) ──
if ($isWinHost) {
  Assert-Case "windows_raw_security_descriptor_extracts_appcontainer_and_orphan_sids_without_translation" {
    # Includes SYSTEM (SY), Administrators (BA), Users RX (BU), ALL APPLICATION PACKAGES RX (AC / S-1-15-2-1),
    # ALL RESTRICTED APPLICATION PACKAGES RX (S-1-15-2-2), and a guaranteed-orphan domain SID
    $sddl = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)(A;OICI;0x1200a9;;;AC)(A;OICI;0x1200a9;;;S-1-15-2-2)(A;OICI;0x1200a9;;;S-1-5-21-999999999-111111111-222222222-9999)"
    $rsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($sddl)
    $bytes = New-Object byte[] $rsd.BinaryLength
    $rsd.GetBinaryForm($bytes, 0)

    $snap = Convert-RawBinarySdToDaclSnapshot -BinaryForm $bytes
    Assert-True ($snap.SourceMethod -eq "RawSecurityDescriptor") "Expected RawSecurityDescriptor path"
    Assert-True (@($snap.Entries).Count -eq 6) "Expected all 6 binary ACEs extracted"
    Assert-True (@($snap.Entries | Where-Object { $_.Sid -eq "S-1-15-2-1" }).Count -eq 1) "Expected S-1-15-2-1 extracted directly"
    Assert-True (@($snap.Entries | Where-Object { $_.Sid -eq "S-1-15-2-2" }).Count -eq 1) "Expected S-1-15-2-2 extracted directly"
    Assert-True (@($snap.Entries | Where-Object { $_.Sid -eq "S-1-5-21-999999999-111111111-222222222-9999" }).Count -eq 1) "Expected orphan SID extracted directly"

    # Compliant RX for AppContainer/Users passes Q05, fails Q06-Q08 strict SY+BA
    $q05Eval = Evaluate-InstallDirDaclSnapshot -Snapshot $snap
    Assert-True $q05Eval.Passed "Compliant ProgramFiles SDDL with AppContainer & orphan RX must pass Q05: $($q05Eval.Detail)"
    $q06Eval = Evaluate-StrictSyBaDaclSnapshot -Snapshot $snap
    Assert-True (-not $q06Eval.Passed) "Non-SY/BA SDDL must fail Q06-Q08"

    # Forbidden write for ALL APPLICATION PACKAGES (S-1-15-2-1) MUST fail Q05
    $badSddl = "D:AI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;AC)"
    $badRsd = New-Object System.Security.AccessControl.RawSecurityDescriptor($badSddl)
    $badBytes = New-Object byte[] $badRsd.BinaryLength
    $badRsd.GetBinaryForm($badBytes, 0)
    $badSnap = Convert-RawBinarySdToDaclSnapshot -BinaryForm $badBytes
    Assert-True (-not (Evaluate-InstallDirDaclSnapshot -Snapshot $badSnap).Passed) "AppContainer Modify ACE must fail Q05"

    # Direct SecurityIdentifier via Resolve-AclIdentitySid
    $sidObj = New-Object System.Security.Principal.SecurityIdentifier("S-1-5-18")
    $sidRes = Resolve-AclIdentitySid -IdentityReference $sidObj
    Assert-True ($sidRes.Resolved -and $sidRes.Sid -eq "S-1-5-18" -and $sidRes.Method -eq "DirectSecurityIdentifier") "Direct SecurityIdentifier check failed"

    # Real resolvable NTAccount via Windows LSA
    $ntObj = New-Object System.Security.Principal.NTAccount("NT AUTHORITY\SYSTEM")
    $ntRes = Resolve-AclIdentitySid -IdentityReference $ntObj
    Assert-True ($ntRes.Resolved -and $ntRes.Sid -eq "S-1-5-18") "Resolvable NTAccount check failed"

    # Real unresolvable NTAccount fails closed via Windows LSA
    $badNt = New-Object System.Security.Principal.NTAccount("NONEXISTENT_DOMAIN_T0M19\NoSuchUser")
    $badNtRes = Resolve-AclIdentitySid -IdentityReference $badNt
    Assert-True (-not $badNtRes.Resolved) "Unresolvable NTAccount must fail closed"
  }

  Assert-Case "windows_real_programfiles_directory_passes_q05_without_translation_crash" {
    $q05Real = Test-InstallDirNonUserWritable -Path $env:ProgramFiles
    Assert-True ($q05Real.checkId -eq "Q05") "Expected Q05"
    Assert-True $q05Real.passed "Real ProgramFiles directory must pass Q05 via RawSecurityDescriptor: $($q05Real.detail)"
  }

  Assert-Case "windows_host_os_audit_metadata_collects_non_secret_edition_and_build" {
    $osObj = Get-CimInstance -ClassName Win32_OperatingSystem
    $meta = Get-HostOsAuditMetadata -OsCim $osObj
    Assert-True (-not [string]::IsNullOrWhiteSpace($meta.Caption)) "Expected OS caption"
    Assert-True (-not [string]::IsNullOrWhiteSpace($meta.BuildNumber)) "Expected OS build number"
    Assert-True ($meta.ProductType -in @(1, 2, 3)) "Expected valid Win32 ProductType"
    $jsonStr = $meta | ConvertTo-Json -Depth 4
    Assert-True ($jsonStr -notmatch "PartialProductKey|ProductKeyID") "OS audit metadata must never include product key fields"
  }
}

$passed = @($results | Where-Object { $_.passed }).Count
$failed = @($results | Where-Object { -not $_.passed }).Count
$payload = [ordered]@{
  ok        = ($failed -eq 0)
  hostIsWin = $isWinHost
  psVersion = $PSVersionTable.PSVersion.ToString()
  total     = $results.Count
  passed    = $passed
  failed    = $failed
  tests     = @($results.ToArray())
}
$payload | ConvertTo-Json -Depth 6
if ($failed -gt 0) {
  exit 1
}
