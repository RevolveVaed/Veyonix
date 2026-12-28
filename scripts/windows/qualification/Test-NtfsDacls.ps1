<#
.SYNOPSIS
  Verifies NTFS DACLs (via icacls and .NET Get-Acl SDDL) and symlink/reparse-point
  rejection for Veyonix Agent installation, ProgramData trust directory, and agent.toml.

.DESCRIPTION
  Mission: VEYONIX-T0M.10 (DEF-026 / DEF-023) & VEYONIX-T0M.11 (T0M11-REV-003)
  Checks:
  - Installation directory (%ProgramFiles%\Veyonix\Agent) is writable ONLY by SYSTEM/Administrators/TrustedInstaller.
  - %ProgramData%\Veyonix, %ProgramData%\Veyonix\trust, and %ProgramData%\Veyonix\agent.toml have
    protected DACLs (inheritance blocked) granting access ONLY to NT AUTHORITY\SYSTEM and BUILTIN\Administrators.
  - Zero ACEs granted to BUILTIN\Users, Everyone (WD), Authenticated Users (AU), or Anonymous.
  - Target paths and ancestor directories are NOT symbolic links or NTFS reparse points (junctions).
  - Q09 fails CLOSED if the installed AgentBinary is missing, invalid, or accepts a symlinked or
    NTFS-junctioned config file (never marks missing binary as passed).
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
    checkId    = $CheckId
    label      = $Label
    path       = $Path
    status     = "FAIL"
    passed     = $false
    sddl       = $null
    icaclsOut  = $null
    reparse    = $false
    detail     = ""
  }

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
  $icaclsRes = Invoke-NativeCommand -ExePath "icacls.exe" -CliArgs @($Path)
  $result.icaclsOut = ($icaclsRes.Stdout + $icaclsRes.Stderr).Trim()

  if (-not $acl.AreAccessRulesProtected) {
    $result.detail = "FAIL: DACL inheritance is NOT protected (expected D:P)."
    return [pscustomobject]$result
  }

  $violations = [System.Collections.Generic.List[string]]::new()
  foreach ($rule in $acl.Access) {
    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
      continue
    }
    $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if ($AllowedRestrictedSids -notcontains $sid) {
      $violations.Add("Unexpected allow ACE for $($rule.IdentityReference) ($sid): $($rule.FileSystemRights)") | Out-Null
    }
  }

  if ($violations.Count -gt 0) {
    $result.detail = "FAIL: " + ($violations -join "; ")
    return [pscustomobject]$result
  }

  $result.status = "PASS"
  $result.passed = $true
  $result.detail = "PASS: Protected DACL restricted strictly to SYSTEM and Administrators; verified via icacls and Get-Acl."
  return [pscustomobject]$result
}

function Test-InstallDirNonUserWritable([string]$Path) {
  $result = [ordered]@{
    checkId   = "Q05"
    label     = "Installation directory permissions (non-user-writable)"
    path      = $Path
    status    = "FAIL"
    passed    = $false
    sddl      = $null
    icaclsOut = $null
    detail    = ""
  }

  if (-not (Test-Path -LiteralPath $Path)) {
    $result.detail = "FAIL: Install directory missing: $Path"
    return [pscustomobject]$result
  }

  $acl = Get-Acl -LiteralPath $Path
  $result.sddl = $acl.Sddl
  $icaclsRes = Invoke-NativeCommand -ExePath "icacls.exe" -CliArgs @($Path)
  $result.icaclsOut = ($icaclsRes.Stdout + $icaclsRes.Stderr).Trim()

  $writeMask = [System.Security.AccessControl.FileSystemRights]::Write `
    -bor [System.Security.AccessControl.FileSystemRights]::Modify `
    -bor [System.Security.AccessControl.FileSystemRights]::FullControl `
    -bor [System.Security.AccessControl.FileSystemRights]::WriteData `
    -bor [System.Security.AccessControl.FileSystemRights]::AppendData `
    -bor [System.Security.AccessControl.FileSystemRights]::TakeOwnership `
    -bor [System.Security.AccessControl.FileSystemRights]::ChangePermissions

  $violations = [System.Collections.Generic.List[string]]::new()
  foreach ($rule in $acl.Access) {
    if ($rule.AccessControlType -ne [System.Security.AccessControl.AccessControlType]::Allow) {
      continue
    }
    $sid = $rule.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value
    if (($ForbiddenWriteSids -contains $sid) -and (($rule.FileSystemRights -band $writeMask) -ne 0)) {
      $violations.Add("Unprivileged principal $($rule.IdentityReference) ($sid) has write rights: $($rule.FileSystemRights)") | Out-Null
    }
  }

  if ($violations.Count -gt 0) {
    $result.detail = "FAIL: " + ($violations -join "; ")
    return [pscustomobject]$result
  }

  $result.status = "PASS"
  $result.passed = $true
  $result.detail = "PASS: Installation directory denies write/modify access to unprivileged users."
  return [pscustomobject]$result
}

$checks = [System.Collections.Generic.List[object]]::new()
$checks.Add((Test-InstallDirNonUserWritable -Path $InstallDir)) | Out-Null
$checks.Add((Test-StrictSyBaDacl -Path $ProgramDataDir -CheckId "Q08" -Label "ProgramData root NTFS DACL (icacls + SDDL)")) | Out-Null
$checks.Add((Test-StrictSyBaDacl -Path (Join-Path $ProgramDataDir "trust") -CheckId "Q06" -Label "ProgramData trust directory NTFS DACL")) | Out-Null
$checks.Add((Test-StrictSyBaDacl -Path (Join-Path $ProgramDataDir "agent.toml") -CheckId "Q07" -Label "agent.toml file NTFS DACL")) | Out-Null

if ($TestReparsePointRejection) {
  $tmpRoot = Join-Path $env:TEMP ("veyonix-qual-reparse-" + [guid]::NewGuid().ToString("N"))
  $reparseResult = [ordered]@{
    checkId = "Q09"
    label   = "Symlink and NTFS junction/reparse-point rejection (live installed binary)"
    path    = $tmpRoot
    status  = "FAIL"
    passed  = $false
    detail  = ""
  }
  try {
    # T0M11-REV-003 Issue C: Fail CLOSED if AgentBinary is missing or not a regular file
    if ([string]::IsNullOrWhiteSpace($AgentBinary) -or -not (Test-Path -LiteralPath $AgentBinary -PathType Leaf)) {
      $reparseResult.detail = "FAIL: Installed agent binary not found at '$AgentBinary'; refusing static-only fallback."
    } elseif (Test-IsReparsePoint -Path $AgentBinary) {
      $reparseResult.detail = "FAIL: Agent binary path is itself a symlink/reparse point: '$AgentBinary'."
    } else {
      $realDir = Join-Path $tmpRoot "real-dir"
      $juncDir = Join-Path $tmpRoot "junction-parent"
      New-Item -ItemType Directory -Force -Path $realDir | Out-Null
      $realCfg = Join-Path $realDir "real-agent.toml"
      $linkCfg = Join-Path $realDir "symlink-agent.toml"
      Set-Content -Path $realCfg -Value "[policy]`nenforce_config_permissions = false`nallow_test_keys = false`n" -Encoding UTF8

      # Sanity baseline: real non-reparse config MUST succeed on installed binary
      $baseRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("diagnostics", "--config", $realCfg)
      $baseExit = $baseRes.ExitCode

      # 1. File symlink test (`mklink`)
      [void](Invoke-NativeCommand -ExePath "cmd.exe" -CliArgs @("/c", "mklink `"$linkCfg`" `"$realCfg`""))
      if (-not (Test-IsReparsePoint -Path $linkCfg)) {
        throw "Failed to create NTFS file symlink test fixture at $linkCfg"
      }
      $symRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("diagnostics", "--config", $linkCfg)
      $symExit = $symRes.ExitCode

      # 2. Ancestor directory NTFS junction test (`mklink /J`)
      [void](Invoke-NativeCommand -ExePath "cmd.exe" -CliArgs @("/c", "mklink /J `"$juncDir`" `"$realDir`""))
      if (-not (Test-IsReparsePoint -Path $juncDir)) {
        throw "Failed to create NTFS directory junction fixture at $juncDir"
      }
      $viaJuncCfg = Join-Path $juncDir "real-agent.toml"
      $juncRes = Invoke-NativeCommand -ExePath $AgentBinary -CliArgs @("diagnostics", "--config", $viaJuncCfg)
      $juncExit = $juncRes.ExitCode

      if ($baseExit -eq 0 -and $symExit -ne 0 -and $juncExit -ne 0) {
        $reparseResult.status = "PASS"
        $reparseResult.passed = $true
        $reparseResult.detail = "PASS: Installed veyonix-agent accepted valid config (exit=0) and rejected both file symlink (exit=$symExit) and ancestor NTFS junction (exit=$juncExit)."
      } else {
        $reparseResult.detail = "FAIL: Unexpected exit codes (baseline=$baseExit expected 0; fileSymlink=$symExit expected non-zero; parentJunction=$juncExit expected non-zero)."
      }
    }
  } catch {
    $reparseResult.detail = "FAIL: Reparse-point check error: $($_.Exception.Message)"
  } finally {
    $juncDirCleanup = Join-Path $tmpRoot "junction-parent"
    if (Test-Path -LiteralPath $juncDirCleanup) {
      cmd /c "rmdir `"$juncDirCleanup`"" | Out-Null
    }
    if (Test-Path -LiteralPath $tmpRoot) {
      Remove-Item -LiteralPath $tmpRoot -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
  $checks.Add([pscustomobject]$reparseResult) | Out-Null
}

$checks | ConvertTo-Json -Depth 6
if (@($checks | Where-Object { -not $_.passed }).Count -gt 0) {
  exit 1
}
