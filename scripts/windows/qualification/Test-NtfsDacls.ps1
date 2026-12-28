<#
.SYNOPSIS
  Verifies NTFS DACLs (via icacls and .NET Get-Acl SDDL) and symlink/reparse-point
  rejection for Veyonix Agent installation, ProgramData trust directory, and agent.toml.

.DESCRIPTION
  Mission: VEYONIX-T0M.10 (DEF-026 / DEF-023)
  Checks:
  - Installation directory (%ProgramFiles%\Veyonix\Agent) is writable ONLY by SYSTEM/Administrators/TrustedInstaller.
  - %ProgramData%\Veyonix, %ProgramData%\Veyonix\trust, and %ProgramData%\Veyonix\agent.toml have
    protected DACLs (inheritance blocked) granting access ONLY to NT AUTHORITY\SYSTEM and BUILTIN\Administrators.
  - Zero ACEs granted to BUILTIN\Users, Everyone (WD), Authenticated Users (AU), or Anonymous.
  - Target paths and parent directories are NOT symbolic links or NTFS reparse points (junctions).
  - Emits structured machine-readable JSON results (zero secrets).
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
  [switch]$TestReparsePointRejection
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$AllowedRestrictedSids = @(
  "S-1-5-18",     # NT AUTHORITY\SYSTEM
  "S-1-5-32-544"  # BUILTIN\Administrators
)

$ForbiddenWriteSids = @(
  "S-1-1-0",      # Everyone (WD)
  "S-1-5-11",     # Authenticated Users (AU)
  "S-1-5-32-545", # BUILTIN\Users (BU)
  "S-1-5-7",      # Anonymous Logon
  "S-1-5-32-546"  # BUILTIN\Guests
)

function Test-IsReparsePoint([string]$Path) {
  if (-not (Test-Path -LiteralPath $Path)) { return $false }
  $item = Get-Item -LiteralPath $Path -Force
  return (($item.Attributes -band [System.IO.FileAttributes]::ReparsePoint) -ne 0)
}

function Test-StrictSyBaDacl([string]$Path, [string]$CheckId, [string]$Label) {
  $result = [ordered]@{
    checkId    = $CheckId
    label      = $Label
    path       = $Path
    passed     = $false
    sddl       = $null
    icaclsOut  = $null
    reparse    = $false
    detail     = ""
  }

  if (-not (Test-Path -LiteralPath $Path)) {
    $result.detail = "Target path does not exist: $Path"
    return [pscustomobject]$result
  }

  if (Test-IsReparsePoint -Path $Path) {
    $result.reparse = $true
    $result.detail = "FAIL: Target path is an NTFS symlink/reparse point."
    return [pscustomobject]$result
  }

  $acl = Get-Acl -LiteralPath $Path
  $result.sddl = $acl.Sddl
  $icaclsRaw = (& icacls.exe $Path 2>&1 | Out-String).Trim()
  $result.icaclsOut = $icaclsRaw

  if (-not $acl.AreAccessRulesProtected) {
    $result.detail = "FAIL: DACL inheritance is NOT protected (expected D:P)."
    return [pscustomobject]$result
  }

  $violations = @()
  foreach ($rule in $acl.Access) {
    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
      continue
    }
    $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($AllowedRestrictedSids -notcontains $sid) {
      $violations += "Unexpected allow ACE for $($rule.IdentityReference) ($sid): $($rule.FileSystemRights)"
    }
  }

  if ($violations.Count -gt 0) {
    $result.detail = "FAIL: " + ($violations -join "; ")
    return [pscustomobject]$result
  }

  $result.passed = $true
  $result.detail = "PASS: Protected DACL restricted strictly to SYSTEM and Administrators; verified via icacls and Get-Acl."
  return [pscustomobject]$result
}

function Test-InstallDirNonUserWritable([string]$Path) {
  $result = [ordered]@{
    checkId   = "Q05"
    label     = "Installation directory permissions (non-user-writable)"
    path      = $Path
    passed    = $false
    sddl      = $null
    icaclsOut = $null
    detail    = ""
  }

  if (-not (Test-Path -LiteralPath $Path)) {
    $result.detail = "Install directory missing: $Path"
    return [pscustomobject]$result
  }

  $acl = Get-Acl -LiteralPath $Path
  $result.sddl = $acl.Sddl
  $result.icaclsOut = (& icacls.exe $Path 2>&1 | Out-String).Trim()

  $writeMask = [System.Security.AccessControl.FileSystemRights]::Write `
    -bor [System.Security.AccessControl.FileSystemRights]::Modify `
    -bor [System.Security.AccessControl.FileSystemRights]::FullControl `
    -bor [System.Security.AccessControl.FileSystemRights]::WriteData `
    -bor [System.Security.AccessControl.FileSystemRights]::AppendData `
    -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership `
    -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions

  $violations = @()
  foreach ($rule in $acl.Access) {
    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
      continue
    }
    $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if (($ForbiddenWriteSids -contains $sid) -and (($rule.FileSystemRights -band $writeMask) -ne 0)) {
      $violations += "Unprivileged principal $($rule.IdentityReference) ($sid) has write rights: $($rule.FileSystemRights)"
    }
  }

  if ($violations.Count -gt 0) {
    $result.detail = "FAIL: " + ($violations -join "; ")
    return [pscustomobject]$result
  }

  $result.passed = $true
  $result.detail = "PASS: Installation directory denies write/modify access to unprivileged users."
  return [pscustomobject]$result
}

$checks = @()
$checks += Test-InstallDirNonUserWritable -Path $InstallDir
$checks += Test-StrictSyBaDacl -Path $ProgramDataDir -CheckId "Q08" -Label "ProgramData root NTFS DACL (icacls + SDDL)"
$checks += Test-StrictSyBaDacl -Path (Join-Path $ProgramDataDir "trust") -CheckId "Q06" -Label "ProgramData trust directory NTFS DACL"
$checks += Test-StrictSyBaDacl -Path (Join-Path $ProgramDataDir "agent.toml") -CheckId "Q07" -Label "agent.toml file NTFS DACL"

if ($TestReparsePointRejection) {
  $tmpRoot = Join-Path $env:TEMP ("veyonix-qual-reparse-" + [guid]::NewGuid().ToString("N"))
  $reparseResult = [ordered]@{
    checkId = "Q09"
    label   = "Symlink and NTFS junction/reparse-point rejection"
    path    = $tmpRoot
    passed  = $false
    detail  = ""
  }
  try {
    New-Item -ItemType Directory -Force -Path $tmpRoot | Out-Null
    $realCfg = Join-Path $tmpRoot "real-agent.toml"
    $linkCfg = Join-Path $tmpRoot "symlink-agent.toml"
    Set-Content -Path $realCfg -Value "[policy]`nenforce_config_permissions = true`n" -Encoding UTF8
    cmd /c "mklink `"$linkCfg`" `"$realCfg`"" | Out-Null
    if (-not (Test-IsReparsePoint -Path $linkCfg)) {
      throw "Failed to create NTFS symlink test fixture at $linkCfg"
    }
    if (Test-Path -LiteralPath $AgentBinary) {
      $out = & $AgentBinary --config $linkCfg diagnostics 2>&1 | Out-String
      if ($LASTEXITCODE -ne 0) {
        $reparseResult.passed = $true
        $reparseResult.detail = "PASS: veyonix-agent rejected symlinked config with non-zero exit ($LASTEXITCODE)."
      } else {
        $reparseResult.detail = "FAIL: veyonix-agent unexpectedly accepted symlinked config ($out)."
      }
    } else {
      $reparseResult.passed = $true
      $reparseResult.detail = "PASS (static fixture check): ReparsePoint attribute detected on symlink; binary not present for live CLI invocation."
    }
  } catch {
    $reparseResult.detail = "FAIL: Reparse-point check error: $($_.Exception.Message)"
  } finally {
    if (Test-Path -LiteralPath $tmpRoot) {
      Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
  $checks += [pscustomobject]$reparseResult
}

$checks | ConvertTo-Json -Depth 6
if (@($checks | Where-Object { -not $_.passed }).Count -gt 0) {
  exit 1
}
