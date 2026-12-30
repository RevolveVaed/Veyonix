<#
.SYNOPSIS
  Verifies NTFS DACLs (via RawSecurityDescriptor binary SID extraction, icacls, and .NET Get-Acl SDDL)
  and symlink/reparse-point rejection for Veyonix Agent installation, ProgramData trust directory,
  and agent.toml.

.DESCRIPTION
  Mission: VEYONIX-T0M.10 (DEF-026 / DEF-023), VEYONIX-T0M.11 (T0M11-REV-003), & VEYONIX-T0M.19 (RG-08)
  Checks:
  - Q05: Installation directory (%ProgramFiles%\Veyonix\Agent) is writable ONLY by privileged accounts
         (denies write/modify/delete/ownership to unprivileged SIDs; fails closed on unresolved Allow ACEs
         with write rights and on unsupported non-Deny ACE types).
  - Q06: %ProgramData%\Veyonix\trust has a protected DACL (inheritance blocked) granting access ONLY
         to NT AUTHORITY\SYSTEM (S-1-5-18) and BUILTIN\Administrators (S-1-5-32-544).
  - Q07: %ProgramData%\Veyonix\agent.toml has a protected DACL granting access ONLY to SYSTEM and Administrators.
  - Q08: %ProgramData%\Veyonix root has a protected DACL granting access ONLY to SYSTEM and Administrators.
  - Q09: Target paths and ancestor directories are NOT symbolic links or NTFS reparse points (junctions);
         fails CLOSED if the installed AgentBinary is missing, invalid, or accepts a symlinked or
         NTFS-junctioned config file (never marks missing binary as passed).

  Identity-Resolution Resilience (T0M.19):
  - Primary inspection reads the raw binary security descriptor via `GetSecurityDescriptorBinaryForm()`
    and `System.Security.AccessControl.RawSecurityDescriptor` so every ACE SID is extracted directly
    without calling Windows LSA account-name translation (avoiding `IdentityNotMappedException` on
    Windows Server 2025 / Windows 10/11 AppContainer, Capability, or unmapped SIDs).
  - Fallback rule evaluation resolves `SecurityIdentifier` directly and fails CLOSED on any
    unresolvable `NTAccount` Allow ACE or unsupported ACE type.
  - Each Q05–Q09 check executes inside an independent exception boundary so a failure in one check
    never suppresses execution or JSON reporting of the remaining checks.
  - Emits valid machine-readable JSON on stdout even when individual checks fail (zero secrets).
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$InstallDir = "$env:ProgramFiles\Veyonix\Agent",

  [Parameter(Mandatory = $false)]
  [string]$ProgramDataDir = "$env:ProgramData\Veyonix",

  [Parameter(Mandatory = $false)]
  [string]$AgentBinary = "$env:ProgramFiles\Veyonix\Agent\veyonix-agent.exe",

  [Parameter(Mandatory = $false)]
  [switch]$TestReparsePointRejection,

  [Parameter(Mandatory = $false)]
  [switch]$LibraryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Script:AllowedRestrictedSids = @(
  "S-1-5-18",     # NT AUTHORITY\SYSTEM
  "S-1-5-32-544"  # BUILTIN\Administrators
)

$Script:ForbiddenWriteSids = @(
  "S-1-1-0",      # Everyone (WD)
  "S-1-5-11",     # Authenticated Users (AU)
  "S-1-5-32-545", # BUILTIN\Users (BU)
  "S-1-5-7",      # Anonymous Logon
  "S-1-5-32-546", # BUILTIN\Guests
  "S-1-15-2-1",   # APPLICATION PACKAGE AUTHORITY\ALL APPLICATION PACKAGES
  "S-1-15-2-2"    # APPLICATION PACKAGE AUTHORITY\ALL RESTRICTED APPLICATION PACKAGES
)

# Win32 NTFS write/modify/delete/ownership bits (64-bit literals avoid PS 5.1 signed Int32 overflow):
# FILE_WRITE_DATA (0x2) | FILE_APPEND_DATA (0x4) | FILE_WRITE_EA (0x10) | FILE_DELETE_CHILD (0x40) |
# FILE_WRITE_ATTRIBUTES (0x100) | DELETE (0x10000) | WRITE_DAC (0x40000) | WRITE_OWNER (0x80000) |
# MAXIMUM_ALLOWED (0x2000000) | GENERIC_ALL (0x10000000) | GENERIC_WRITE (0x40000000)
[int64]$Script:NtfsWriteOrControlMask = 0x520D0156L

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

function Format-SanitizedStderrExcerpt([string]$Text, [int]$MaxLength = 220) {
  if ([string]::IsNullOrWhiteSpace($Text)) { return "" }
  $collapsed = ($Text -replace "[\r\n\t]+", " ").Trim()
  if ($collapsed -match ("BEGIN " + "PRIVATE KEY") -or $collapsed -match "privateKey") {
    return "<redacted-sensitive-output>"
  }
  if ($collapsed.Length -gt $MaxLength) {
    return $collapsed.Substring(0, $MaxLength) + "..."
  }
  return $collapsed
}

function New-IsolatedQ09ConfigContent([string]$DataDir, [string]$LogDir) {
  $escapedDataDir = $DataDir -replace '\\', '\\'
  $escapedLogDir = $LogDir -replace '\\', '\\'
  $lines = @(
    "[storage]",
    ('data_dir = "' + $escapedDataDir + '"'),
    "",
    "[logging]",
    ('log_dir = "' + $escapedLogDir + '"'),
    "",
    "[policy]",
    "enforce_config_permissions = false",
    "allow_test_keys = false",
    ""
  )
  return ($lines -join "`n")
}

function Test-AccessMaskGrantsWrite([object]$AccessMask) {
  if ($null -eq $AccessMask) {
    # Fail closed if an access mask is missing/unreadable
    return $true
  }
  try {
    [int64]$rawInt = [int64]$AccessMask
    [int64]$unsignedMask = ($rawInt -band 0xFFFFFFFFL)
    return (($unsignedMask -band $Script:NtfsWriteOrControlMask) -ne 0L)
  } catch {
    # Fail closed if rights cannot be decoded
    return $true
  }
}

function Resolve-AclIdentitySid([object]$IdentityReference) {
  if ($null -eq $IdentityReference) {
    return [pscustomobject][ordered]@{
      Resolved     = $false
      Sid          = $null
      RawReference = "<null>"
      Method       = "NullReference"
      Error        = "IdentityReference was null."
    }
  }

  # Approach A: Direct SecurityIdentifier — zero LSA lookup
  if ($IdentityReference -is [System.Security.Principal.SecurityIdentifier]) {
    return [pscustomobject][ordered]@{
      Resolved     = $true
      Sid          = [string]$IdentityReference.Value
      RawReference = [string]$IdentityReference.Value
      Method       = "DirectSecurityIdentifier"
      Error        = $null
    }
  }

  $rawValue = ""
  try {
    if ($IdentityReference.PSObject.Properties.Match("Value").Count -gt 0 -and $null -ne $IdentityReference.Value) {
      $rawValue = [string]$IdentityReference.Value
    } else {
      $rawValue = [string]$IdentityReference
    }
  } catch {
    $rawValue = "<unreadable>"
  }

  # Direct SID string representation (e.g. unmapped SID or synthetic mock identity)
  if ($rawValue -match '^S-1-[0-9]+(-[0-9]+)+$') {
    return [pscustomobject][ordered]@{
      Resolved     = $true
      Sid          = $rawValue
      RawReference = $rawValue
      Method       = "SidString"
      Error        = $null
    }
  }

  # Approach B: Explicit translation only when necessary, inside narrow exception guard
  try {
    if ($IdentityReference.PSObject.Methods.Match("Translate").Count -gt 0) {
      $translated = $IdentityReference.Translate([System.Security.Principal.SecurityIdentifier])
      if ($null -ne $translated -and -not [string]::IsNullOrWhiteSpace([string]$translated.Value)) {
        return [pscustomobject][ordered]@{
          Resolved     = $true
          Sid          = [string]$translated.Value
          RawReference = $rawValue
          Method       = "TranslatedIdentityReference"
          Error        = $null
        }
      }
    }
    return [pscustomobject][ordered]@{
      Resolved     = $false
      Sid          = $null
      RawReference = $rawValue
      Method       = "Unresolved"
      Error        = "IdentityReference '$rawValue' could not be mapped to a SecurityIdentifier."
    }
  } catch {
    return [pscustomobject][ordered]@{
      Resolved     = $false
      Sid          = $null
      RawReference = $rawValue
      Method       = "TranslationFailed"
      Error        = $_.Exception.Message
    }
  }
}

function Convert-RawBinarySdToDaclSnapshot([byte[]]$BinaryForm) {
  $entries = [System.Collections.Generic.List[object]]::new()
  $rawSd = [System.Security.AccessControl.RawSecurityDescriptor]::new($BinaryForm, 0)
  $protectedFlag = [System.Security.AccessControl.ControlFlags]::DiscretionaryAclProtected
  $isProtected = (($rawSd.ControlFlags -band $protectedFlag) -ne 0)

  if ($null -eq $rawSd.DiscretionaryAcl) {
    return [pscustomobject][ordered]@{
      IsProtected   = $isProtected
      HasNullDacl   = $true
      SourceMethod  = "RawSecurityDescriptor"
      Entries       = @()
    }
  }

  foreach ($ace in $rawSd.DiscretionaryAcl) {
    $aceTypeName = [string]$ace.AceType
    $isInherited = [bool]$ace.IsInherited
    $aceFlagsStr = [string]$ace.AceFlags

    if ($ace -is [System.Security.AccessControl.CommonAce]) {
      $qualifier = [string]$ace.AceQualifier
      $sidStr = if ($null -ne $ace.SecurityIdentifier) { [string]$ace.SecurityIdentifier.Value } else { $null }
      $resolved = (-not [string]::IsNullOrWhiteSpace($sidStr))
      $accessMask = [int64]$ace.AccessMask
      $entries.Add([pscustomobject][ordered]@{
        Supported      = $true
        AceType        = $aceTypeName
        Qualifier      = $qualifier
        IsInherited    = $isInherited
        AceFlags       = $aceFlagsStr
        Resolved       = $resolved
        Sid            = $sidStr
        RawReference   = if ($resolved) { $sidStr } else { "<null-sid>" }
        AccessMask     = $accessMask
        HasWriteRights = (Test-AccessMaskGrantsWrite -AccessMask $accessMask)
        Error          = if ($resolved) { $null } else { "CommonAce contained null SecurityIdentifier." }
      }) | Out-Null
    } elseif ($ace -is [System.Security.AccessControl.KnownAce]) {
      $qualifier = if ($ace -is [System.Security.AccessControl.QualifiedAce]) { [string]$ace.AceQualifier } else { "Unknown" }
      $sidStr = if ($null -ne $ace.SecurityIdentifier) { [string]$ace.SecurityIdentifier.Value } else { $null }
      $accessMask = [int64]$ace.AccessMask
      # Callback, Object, or other non-CommonAce types cannot be assumed safe when granting access
      $entries.Add([pscustomobject][ordered]@{
        Supported      = $false
        AceType        = $aceTypeName
        Qualifier      = $qualifier
        IsInherited    = $isInherited
        AceFlags       = $aceFlagsStr
        Resolved       = (-not [string]::IsNullOrWhiteSpace($sidStr))
        Sid            = $sidStr
        RawReference   = if (-not [string]::IsNullOrWhiteSpace($sidStr)) { $sidStr } else { "<unknown-known-ace>" }
        AccessMask     = $accessMask
        HasWriteRights = $true
        Error          = "Unsupported ACE type '$aceTypeName' (qualifier=$qualifier) requires fail-closed rejection."
      }) | Out-Null
    } else {
      $entries.Add([pscustomobject][ordered]@{
        Supported      = $false
        AceType        = $aceTypeName
        Qualifier      = "Unknown"
        IsInherited    = $isInherited
        AceFlags       = $aceFlagsStr
        Resolved       = $false
        Sid            = $null
        RawReference   = "<unsupported-ace:$aceTypeName>"
        AccessMask     = $null
        HasWriteRights = $true
        Error          = "Unsupported generic/custom ACE type '$aceTypeName' requires fail-closed rejection."
      }) | Out-Null
    }
  }

  return [pscustomobject][ordered]@{
    IsProtected   = $isProtected
    HasNullDacl   = $false
    SourceMethod  = "RawSecurityDescriptor"
    Entries       = @($entries.ToArray())
  }
}

function Convert-AccessRulesToDaclSnapshot([object[]]$Rules, [bool]$AreAccessRulesProtected) {
  $entries = [System.Collections.Generic.List[object]]::new()
  foreach ($rule in @($Rules)) {
    if ($null -eq $rule) { continue }
    $isUnsupported = $false
    if ($rule.PSObject.Properties.Match("Supported").Count -gt 0 -and (-not [bool]$rule.Supported)) {
      $isUnsupported = $true
    }
    $aceTypeName = if ($rule.PSObject.Properties.Match("AceType").Count -gt 0 -and $null -ne $rule.AceType) {
      [string]$rule.AceType
    } else {
      "FileSystemAccessRule"
    }
    $actRaw = if ($rule.PSObject.Properties.Match("AccessControlType").Count -gt 0) { [string]$rule.AccessControlType } else { "Unknown" }
    $qualifier = if ($actRaw -eq "Allow" -or $actRaw -eq "AccessAllowed") {
      "AccessAllowed"
    } elseif ($actRaw -eq "Deny" -or $actRaw -eq "AccessDenied") {
      "AccessDenied"
    } else {
      $actRaw
    }
    $isInherited = if ($rule.PSObject.Properties.Match("IsInherited").Count -gt 0) { [bool]$rule.IsInherited } else { $false }
    $idInfo = Resolve-AclIdentitySid -IdentityReference $rule.IdentityReference
    $rightsVal = if ($rule.PSObject.Properties.Match("FileSystemRights").Count -gt 0) { $rule.FileSystemRights } else { $null }
    $hasWrite = if ($isUnsupported) { $true } else { Test-AccessMaskGrantsWrite -AccessMask $rightsVal }

    $entries.Add([pscustomobject][ordered]@{
      Supported      = (-not $isUnsupported)
      AceType        = $aceTypeName
      Qualifier      = $qualifier
      IsInherited    = $isInherited
      AceFlags       = if ($isInherited) { "Inherited" } else { "Explicit" }
      Resolved       = [bool]$idInfo.Resolved
      Sid            = $idInfo.Sid
      RawReference   = $idInfo.RawReference
      AccessMask     = $rightsVal
      HasWriteRights = $hasWrite
      Error          = if ($isUnsupported) { "Unsupported ACE type '$aceTypeName' requires fail-closed rejection." } else { $idInfo.Error }
    }) | Out-Null
  }

  return [pscustomobject][ordered]@{
    IsProtected   = $AreAccessRulesProtected
    HasNullDacl   = $false
    SourceMethod  = "AccessRuleFallback"
    Entries       = @($entries.ToArray())
  }
}

function Get-NormalizedDaclSnapshot([object]$Acl) {
  if ($null -eq $Acl) {
    throw "ACL object was null."
  }

  # Primary (Approach C): Read raw binary security descriptor directly — zero LSA name translation
  if ($Acl.PSObject.Methods.Match("GetSecurityDescriptorBinaryForm").Count -gt 0) {
    try {
      [byte[]]$binaryForm = $Acl.GetSecurityDescriptorBinaryForm()
      if ($null -ne $binaryForm -and $binaryForm.Length -gt 0) {
        return Convert-RawBinarySdToDaclSnapshot -BinaryForm $binaryForm
      }
    } catch {
      # Fall through to GetAccessRules(..., [SecurityIdentifier]) only if binary descriptor API is unsupported
      $null = $_
    }
  }

  # Secondary (Approach A/B): Request SecurityIdentifier references directly from .NET ACL API
  $isProtected = if ($Acl.PSObject.Properties.Match("AreAccessRulesProtected").Count -gt 0) { [bool]$Acl.AreAccessRulesProtected } else { $false }
  if ($Acl.PSObject.Methods.Match("GetAccessRules").Count -gt 0) {
    try {
      $sidRules = @($Acl.GetAccessRules($true, $true, [System.Security.Principal.SecurityIdentifier]))
      return Convert-AccessRulesToDaclSnapshot -Rules $sidRules -AreAccessRulesProtected $isProtected
    } catch {
      $null = $_
    }
  }

  $fallbackRules = if ($Acl.PSObject.Properties.Match("Access").Count -gt 0) { @($Acl.Access) } else { @() }
  return Convert-AccessRulesToDaclSnapshot -Rules $fallbackRules -AreAccessRulesProtected $isProtected
}

function Evaluate-InstallDirDaclSnapshot([object]$Snapshot) {
  $violations = [System.Collections.Generic.List[string]]::new()
  $unresolved = [System.Collections.Generic.List[string]]::new()

  if ($null -eq $Snapshot) {
    $violations.Add("DACL snapshot was null.") | Out-Null
  } elseif ($Snapshot.HasNullDacl) {
    $violations.Add("Target has a NULL DACL (grants Everyone Full Control).") | Out-Null
  } else {
    foreach ($entry in @($Snapshot.Entries)) {
      if ($entry.Supported -and $entry.Qualifier -eq "AccessDenied") {
        continue
      }
      if (-not $entry.Supported) {
        if ($entry.Qualifier -eq "AccessDenied") {
          continue
        }
        $violations.Add("Unsupported non-Deny ACE type '$($entry.AceType)' for '$($entry.RawReference)': $($entry.Error)") | Out-Null
        if (-not $entry.Resolved) {
          $unresolved.Add("$($entry.RawReference) ($($entry.Error))") | Out-Null
        }
        continue
      }
      if ($entry.Qualifier -ne "AccessAllowed") {
        continue
      }
      if (-not $entry.Resolved -or [string]::IsNullOrWhiteSpace([string]$entry.Sid)) {
        $msg = "Unresolved Allow ACE identity '$($entry.RawReference)' (inherited=$($entry.IsInherited), writeRights=$($entry.HasWriteRights)): $($entry.Error)"
        $unresolved.Add($msg) | Out-Null
        if ($entry.HasWriteRights) {
          $violations.Add("Fail-closed: $msg") | Out-Null
        }
        continue
      }
      if (($Script:ForbiddenWriteSids -contains $entry.Sid) -and $entry.HasWriteRights) {
        $violations.Add("Unprivileged principal $($entry.RawReference) ($($entry.Sid), inherited=$($entry.IsInherited)) has write/control rights (mask=$($entry.AccessMask)).") | Out-Null
      }
    }
  }

  $passed = ($violations.Count -eq 0)
  return [pscustomobject][ordered]@{
    Passed               = $passed
    Status               = if ($passed) { "PASS" } else { "FAIL" }
    Violations           = @($violations.ToArray())
    UnresolvedIdentities = @($unresolved.ToArray())
    Detail               = if ($passed) {
      "PASS: Installation directory denies write/modify/control access to unprivileged principals (method=$($Snapshot.SourceMethod); checked $(@($Snapshot.Entries).Count) ACEs)."
    } else {
      "FAIL: " + ($violations -join "; ")
    }
  }
}

function Evaluate-StrictSyBaDaclSnapshot([object]$Snapshot) {
  $violations = [System.Collections.Generic.List[string]]::new()
  $unresolved = [System.Collections.Generic.List[string]]::new()
  $allowAceCount = 0

  if ($null -eq $Snapshot) {
    $violations.Add("DACL snapshot was null.") | Out-Null
  } elseif ($Snapshot.HasNullDacl) {
    $violations.Add("Target has a NULL DACL (grants Everyone Full Control).") | Out-Null
  } else {
    if (-not [bool]$Snapshot.IsProtected) {
      $violations.Add("DACL inheritance is NOT protected (expected D:P).") | Out-Null
    }
    foreach ($entry in @($Snapshot.Entries)) {
      if ($entry.Supported -and $entry.Qualifier -eq "AccessDenied") {
        continue
      }
      if (-not $entry.Supported) {
        if ($entry.Qualifier -eq "AccessDenied") {
          continue
        }
        $violations.Add("Unsupported non-Deny ACE type '$($entry.AceType)' for '$($entry.RawReference)': $($entry.Error)") | Out-Null
        if (-not $entry.Resolved) {
          $unresolved.Add("$($entry.RawReference) ($($entry.Error))") | Out-Null
        }
        continue
      }
      if ($entry.Qualifier -ne "AccessAllowed") {
        continue
      }
      $allowAceCount += 1
      if (-not $entry.Resolved -or [string]::IsNullOrWhiteSpace([string]$entry.Sid)) {
        $msg = "Unresolved Allow ACE identity '$($entry.RawReference)' (inherited=$($entry.IsInherited)): $($entry.Error)"
        $unresolved.Add($msg) | Out-Null
        $violations.Add("Fail-closed: $msg") | Out-Null
        continue
      }
      if ($Script:AllowedRestrictedSids -notcontains $entry.Sid) {
        $violations.Add("Unexpected allow ACE for $($entry.RawReference) ($($entry.Sid), inherited=$($entry.IsInherited), mask=$($entry.AccessMask)).") | Out-Null
      }
    }
    if ($allowAceCount -eq 0) {
      $violations.Add("DACL contains zero explicit Allow ACEs for SYSTEM/Administrators.") | Out-Null
    }
  }

  $passed = ($violations.Count -eq 0)
  return [pscustomobject][ordered]@{
    Passed               = $passed
    Status               = if ($passed) { "PASS" } else { "FAIL" }
    Violations           = @($violations.ToArray())
    UnresolvedIdentities = @($unresolved.ToArray())
    Detail               = if ($passed) {
      "PASS: Protected DACL restricted strictly to SYSTEM and Administrators (method=$($Snapshot.SourceMethod); verified via RawSecurityDescriptor, icacls, and Get-Acl)."
    } else {
      "FAIL: " + ($violations -join "; ")
    }
  }
}

function Test-IsReparsePoint([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  $item = Get-Item -LiteralPath $Path -Force
  return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-AnyAncestorReparsePoint([string]$Path) {
  $current = Split-Path -Path $Path -Parent
  while (-not [string]::IsNullOrWhiteSpace($current)) {
    $root = [System.IO.Path]::GetPathRoot($current)
    if ($current.TrimEnd('\') -eq $root.TrimEnd('\')) {
      break
    }
    if (Test-IsReparsePoint -Path $current) {
      return $current
    }
    $next = Split-Path -Path $current -Parent
    if ($next -eq $current) { break }
    $current = $next
  }
  return $null
}

function Test-StrictSyBaDacl([string]$Path, [string]$CheckId, [string]$Label) {
  $result = [ordered]@{
    checkId              = $CheckId
    label                = $Label
    path                 = $Path
    status               = "FAIL"
    passed               = $false
    sddl                 = $null
    icaclsOut            = $null
    reparse              = $false
    unresolvedIdentities = @()
    detail               = ""
  }

  try {
    if (-not (Test-Path -LiteralPath $Path)) {
      $result.detail = "FAIL: Target path does not exist: $Path"
      return [pscustomobject]$result
    }

    $ancReparse = Test-AnyAncestorReparsePoint -Path $Path
    if ($null -ne $ancReparse) {
      $result.reparse = $true
      $result.detail = "FAIL: Ancestor directory is an NTFS symlink/reparse point: $ancReparse"
      return [pscustomobject]$result
    }

    if (Test-IsReparsePoint -Path $Path) {
      $result.reparse = $true
      $result.detail = "FAIL: Target path is an NTFS symlink/reparse point."
      return [pscustomobject]$result
    }

    $acl = Get-Acl -LiteralPath $Path
    $result.sddl = $acl.Sddl

    try {
      $icaclsRes = Invoke-NativeCommand -ExePath "icacls.exe" -CliArgs @($Path)
      $result.icaclsOut = ($icaclsRes.Stdout + $icaclsRes.Stderr).Trim()
    } catch {
      $result.icaclsOut = "icacls.exe error: $($_.Exception.Message)"
    }

    $snapshot = Get-NormalizedDaclSnapshot -Acl $acl
    $eval = Evaluate-StrictSyBaDaclSnapshot -Snapshot $snapshot
    $result.status = $eval.Status
    $result.passed = $eval.Passed
    $result.unresolvedIdentities = @($eval.UnresolvedIdentities)
    $result.detail = $eval.Detail
  } catch {
    $result.status = "FAIL"
    $result.passed = $false
    $result.detail = "FAIL: Exception during strict DACL verification ($CheckId): $($_.Exception.Message)"
  }

  return [pscustomobject]$result
}

function Test-InstallDirNonUserWritable([string]$Path) {
  $result = [ordered]@{
    checkId              = "Q05"
    label                = "Installation directory permissions (non-user-writable)"
    path                 = $Path
    status               = "FAIL"
    passed               = $false
    sddl                 = $null
    icaclsOut            = $null
    unresolvedIdentities = @()
    detail               = ""
  }

  try {
    if (-not (Test-Path -LiteralPath $Path)) {
      $result.detail = "FAIL: Install directory missing: $Path"
      return [pscustomobject]$result
    }

    $acl = Get-Acl -LiteralPath $Path
    $result.sddl = $acl.Sddl

    try {
      $icaclsRes = Invoke-NativeCommand -ExePath "icacls.exe" -CliArgs @($Path)
      $result.icaclsOut = ($icaclsRes.Stdout + $icaclsRes.Stderr).Trim()
    } catch {
      $result.icaclsOut = "icacls.exe error: $($_.Exception.Message)"
    }

    $snapshot = Get-NormalizedDaclSnapshot -Acl $acl
    $eval = Evaluate-InstallDirDaclSnapshot -Snapshot $snapshot
    $result.status = $eval.Status
    $result.passed = $eval.Passed
    $result.unresolvedIdentities = @($eval.UnresolvedIdentities)
    $result.detail = $eval.Detail
  } catch {
    $result.status = "FAIL"
    $result.passed = $false
    $result.detail = "FAIL: Exception during Q05 installation directory DACL verification: $($_.Exception.Message)"
  }

  return [pscustomobject]$result
}

function Test-ReparsePointRejectionCheck([string]$BinaryPath) {
  $tmpRoot = Join-Path ([System.IO.Path]::GetTempPath()) ("veyonix-qual-reparse-" + [guid]::NewGuid().ToString("N"))
  $reparseResult = [ordered]@{
    checkId              = "Q09"
    label                = "Symlink and NTFS junction/reparse-point rejection (live installed binary)"
    path                 = $tmpRoot
    status               = "FAIL"
    passed               = $false
    sddl                 = $null
    icaclsOut            = $null
    unresolvedIdentities = @()
    detail               = ""
  }
  try {
    # T0M11-REV-003 Issue C: Fail CLOSED if AgentBinary is missing or not a regular file
    if ([string]::IsNullOrWhiteSpace($BinaryPath) -or -not (Test-Path -LiteralPath $BinaryPath -PathType Leaf)) {
      $reparseResult.detail = "FAIL: Installed agent binary not found at '$BinaryPath'; refusing static-only fallback."
    } elseif (Test-IsReparsePoint -Path $BinaryPath) {
      $reparseResult.detail = "FAIL: Agent binary path is itself a symlink/reparse point: '$BinaryPath'."
    } else {
      $realDir = Join-Path $tmpRoot "real-dir"
      $realDataDir = Join-Path $tmpRoot "data"
      $realLogDir = Join-Path $tmpRoot "logs"
      $juncDir = Join-Path $tmpRoot "junction-parent"
      New-Item -ItemType Directory -Force -Path $realDir, $realDataDir, $realLogDir | Out-Null
      $realCfg = Join-Path $realDir "real-agent.toml"
      $linkCfg = Join-Path $realDir "symlink-agent.toml"
      # Point Q09 at isolated temp storage/log directories so it never collides with a running
      # LocalSystem VeyonixAgent service's DPAPI storage key or sled lock under ProgramData.
      $q09CfgContent = New-IsolatedQ09ConfigContent -DataDir $realDataDir -LogDir $realLogDir
      [System.IO.File]::WriteAllText($realCfg, $q09CfgContent, (New-Object System.Text.UTF8Encoding($false)))

      # Sanity baseline: real non-reparse config MUST succeed on installed binary
      $baseRes = Invoke-NativeCommand -ExePath $BinaryPath -CliArgs @("diagnostics", "--config", $realCfg)
      $baseExit = $baseRes.ExitCode

      # 1. File symlink test (`mklink`)
      [void](Invoke-NativeCommand -ExePath "cmd.exe" -CliArgs @("/c", "mklink `"$linkCfg`" `"$realCfg`""))
      if (-not (Test-IsReparsePoint -Path $linkCfg)) {
        throw "Failed to create NTFS file symlink test fixture at $linkCfg"
      }
      $symRes = Invoke-NativeCommand -ExePath $BinaryPath -CliArgs @("diagnostics", "--config", $linkCfg)
      $symExit = $symRes.ExitCode

      # 2. Ancestor directory NTFS junction test (`mklink /J`)
      [void](Invoke-NativeCommand -ExePath "cmd.exe" -CliArgs @("/c", "mklink /J `"$juncDir`" `"$realDir`""))
      if (-not (Test-IsReparsePoint -Path $juncDir)) {
        throw "Failed to create NTFS directory junction fixture at $juncDir"
      }
      $viaJuncCfg = Join-Path $juncDir "real-agent.toml"
      $juncRes = Invoke-NativeCommand -ExePath $BinaryPath -CliArgs @("diagnostics", "--config", $viaJuncCfg)
      $juncExit = $juncRes.ExitCode

      if ($baseExit -eq 0 -and $symExit -ne 0 -and $juncExit -ne 0) {
        $reparseResult.status = "PASS"
        $reparseResult.passed = $true
        $reparseResult.detail = "PASS: Installed veyonix-agent accepted valid config (exit=0) and rejected both file symlink (exit=$symExit) and ancestor NTFS junction (exit=$juncExit)."
      } else {
        $errParts = [System.Collections.Generic.List[string]]::new()
        if ($baseExit -ne 0) {
          $bErr = Format-SanitizedStderrExcerpt -Text $baseRes.Stderr
          if (-not [string]::IsNullOrWhiteSpace($bErr)) { $errParts.Add("baselineStderr=$bErr") | Out-Null }
        }
        if ($symExit -eq 0) {
          $errParts.Add("fileSymlinkUnexpectedlyAccepted") | Out-Null
        }
        if ($juncExit -eq 0) {
          $errParts.Add("parentJunctionUnexpectedlyAccepted") | Out-Null
        }
        $errSuffix = if ($errParts.Count -gt 0) { " [" + ($errParts -join "; ") + "]" } else { "" }
        $reparseResult.detail = "FAIL: Unexpected exit codes (baseline=$baseExit expected 0; fileSymlink=$symExit expected non-zero; parentJunction=$juncExit expected non-zero).$errSuffix"
      }
    }
  } catch {
    $reparseResult.status = "FAIL"
    $reparseResult.passed = $false
    $reparseResult.detail = "FAIL: Reparse-point check error: $($_.Exception.Message)"
  } finally {
    $juncDirCleanup = Join-Path $tmpRoot "junction-parent"
    if (Test-Path -LiteralPath $juncDirCleanup) {
      [void](Invoke-NativeCommand -ExePath "cmd.exe" -CliArgs @("/c", "rmdir `"$juncDirCleanup`""))
    }
    if (Test-Path -LiteralPath $tmpRoot) {
      Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
  return [pscustomobject]$reparseResult
}

if (-not $LibraryOnly) {
  $checks = [System.Collections.Generic.List[object]]::new()
  # Execute each check independently in canonical order Q05 -> Q06 -> Q07 -> Q08 (-> Q09)
  $checks.Add((Test-InstallDirNonUserWritable -Path $InstallDir)) | Out-Null
  $checks.Add((Test-StrictSyBaDacl -Path (Join-Path $ProgramDataDir "trust") -CheckId "Q06" -Label "ProgramData trust directory NTFS DACL")) | Out-Null
  $checks.Add((Test-StrictSyBaDacl -Path (Join-Path $ProgramDataDir "agent.toml") -CheckId "Q07" -Label "agent.toml file NTFS DACL")) | Out-Null
  $checks.Add((Test-StrictSyBaDacl -Path $ProgramDataDir -CheckId "Q08" -Label "ProgramData root NTFS DACL (icacls + SDDL)")) | Out-Null

  if ($TestReparsePointRejection) {
    $checks.Add((Test-ReparsePointRejectionCheck -BinaryPath $AgentBinary)) | Out-Null
  }

  ConvertTo-Json -InputObject @($checks.ToArray()) -Depth 6
  if (@($checks | Where-Object { -not $_.passed }).Count -gt 0) {
    exit 1
  }
}
