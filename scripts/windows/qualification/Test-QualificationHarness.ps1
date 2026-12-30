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

. $daclScript -LibraryOnly
. $masterScript -LibraryOnly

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
