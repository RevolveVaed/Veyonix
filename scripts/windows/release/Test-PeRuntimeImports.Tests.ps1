<#
.SYNOPSIS
  Deterministic regression suite for `Test-PeRuntimeImports.ps1` (`DEF-T0M24-001`).

.DESCRIPTION
  Verifies via actual child PowerShell CLI invocations (`pwsh -NoProfile -File ...`):
    1. A synthetic PE32+ binary importing `VCRUNTIME140.dll` is REJECTED (exit != 0).
    2. A synthetic PE32+ binary importing `MSVCP140.dll`, `CONCRT140.dll`, or `ucrtbased.dll` is REJECTED.
    3. A synthetic PE32+ binary importing only legitimate Windows inbox DLLs is ACCEPTED (exit == 0).
    4. Malformed / truncated / non-PE / out-of-bounds RVA / missing files ALL fail closed (exit != 0).
    5. When `-MsiPath` is supplied, validates the actual packaged MSI's extracted executable end-to-end.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$MsiPath = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$validatorScript = (Resolve-Path (Join-Path $PSScriptRoot "Test-PeRuntimeImports.ps1")).Path
$pwshExe = (Get-Process -Id $PID).Path
if ([string]::IsNullOrWhiteSpace($pwshExe)) { $pwshExe = (Get-Command "pwsh").Source }

function New-SyntheticPe32Plus([string]$OutPath, [string[]]$ImportDllNames) {
  # Minimal standards-compliant PE32+ (x64) layout:
  #   0x000..0x07F : DOS header (e_lfanew = 0x80)
  #   0x080..0x097 : PE\0\0 + COFF Header (Machine=0x8664, Sections=1, OptSize=0xF0)
  #   0x098..0x187 : Optional Header PE32+ (Magic=0x20B, NumRvaAndSizes=16, Import RVA=0x2000)
  #   0x188..0x1AF : Section Header ".rdata" (VirtualAddr=0x2000, RawPtr=0x200, RawSize=0x600)
  #   0x200..0x7FF : Section raw data containing IMAGE_IMPORT_DESCRIPTOR array + ASCII DLL names
  [byte[]]$buf = New-Object byte[] 0x800
  # DOS header
  $buf[0] = 0x4D; $buf[1] = 0x5A # 'MZ'
  [System.BitConverter]::GetBytes([uint32]0x80).CopyTo($buf, 0x3C)

  # PE signature + COFF header at 0x80
  $pe = 0x80
  $buf[$pe] = 0x50; $buf[$pe + 1] = 0x45; $buf[$pe + 2] = 0x00; $buf[$pe + 3] = 0x00
  [System.BitConverter]::GetBytes([uint16]0x8664).CopyTo($buf, $pe + 4)  # AMD64
  [System.BitConverter]::GetBytes([uint16]1).CopyTo($buf, $pe + 6)       # NumberOfSections = 1
  [System.BitConverter]::GetBytes([uint16]0xF0).CopyTo($buf, $pe + 20)   # SizeOfOptionalHeader = 240

  # Optional header PE32+ at 0x98
  $opt = $pe + 24
  [System.BitConverter]::GetBytes([uint16]0x020B).CopyTo($buf, $opt)       # Magic PE32+
  [System.BitConverter]::GetBytes([uint32]16).CopyTo($buf, $opt + 108)     # NumberOfRvaAndSizes = 16
  $impDirRva = [uint32]0x2000
  $impDirSize = [uint32](($ImportDllNames.Count + 1) * 20)
  [System.BitConverter]::GetBytes($impDirRva).CopyTo($buf, $opt + 112 + 8)   # DataDirectory[1].RVA
  [System.BitConverter]::GetBytes($impDirSize).CopyTo($buf, $opt + 112 + 12) # DataDirectory[1].Size

  # Section header ".rdata" at 0x188
  $sec = $opt + 0xF0
  [System.Text.Encoding]::ASCII.GetBytes(".rdata").CopyTo($buf, $sec)
  [System.BitConverter]::GetBytes([uint32]0x600).CopyTo($buf, $sec + 8)   # VirtualSize
  [System.BitConverter]::GetBytes([uint32]0x2000).CopyTo($buf, $sec + 12) # VirtualAddress
  [System.BitConverter]::GetBytes([uint32]0x600).CopyTo($buf, $sec + 16)  # SizeOfRawData
  [System.BitConverter]::GetBytes([uint32]0x200).CopyTo($buf, $sec + 20)  # PointerToRawData

  # Import descriptors at file offset 0x200 (RVA 0x2000); DLL strings start at offset 0x400 (RVA 0x2200)
  $descPos = 0x200
  $strPos = 0x400
  foreach ($dll in $ImportDllNames) {
    $nameRva = [uint32](0x2000 + ($strPos - 0x200))
    [System.BitConverter]::GetBytes([uint32]0x2100).CopyTo($buf, $descPos)      # OriginalFirstThunk
    [System.BitConverter]::GetBytes($nameRva).CopyTo($buf, $descPos + 12)       # Name RVA
    [System.BitConverter]::GetBytes([uint32]0x2180).CopyTo($buf, $descPos + 16) # FirstThunk
    $ascii = [System.Text.Encoding]::ASCII.GetBytes($dll)
    $ascii.CopyTo($buf, $strPos)
    $buf[$strPos + $ascii.Length] = 0
    $strPos += ($ascii.Length + 1)
    $descPos += 20
  }
  # Null-terminator descriptor is already zeroed
  [System.IO.File]::WriteAllBytes($OutPath, $buf)
}

function Format-ChildArgument([string]$Value) {
  if ($null -eq $Value) { return '""' }
  if ($Value -match '[\s"]') {
    $escaped = $Value -replace '(\\*)"', '$1$1\"'
    $escaped = $escaped -replace '(\\+)$', '$1$1'
    return '"' + $escaped + '"'
  }
  return $Value
}

function Invoke-ValidatorCli([string[]]$CliArgs) {
  $allArgs = @("-NoProfile", "-NonInteractive", "-File", $validatorScript) + @($CliArgs)
  $psi = [System.Diagnostics.ProcessStartInfo]::new()
  $psi.FileName = $pwshExe
  $psi.Arguments = (@($allArgs | ForEach-Object { Format-ChildArgument -Value $_ }) -join " ")
  $psi.UseShellExecute = $false
  $psi.RedirectStandardOutput = $true
  $psi.RedirectStandardError = $true
  $psi.CreateNoWindow = $true
  $proc = [System.Diagnostics.Process]::Start($psi)
  try {
    $stdoutTask = $proc.StandardOutput.ReadToEndAsync()
    $stderrTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $raw = $stdoutTask.GetAwaiter().GetResult().Trim()
    $errRaw = $stderrTask.GetAwaiter().GetResult().Trim()
    $code = $proc.ExitCode
  } finally {
    $proc.Dispose()
  }
  $parsed = $null
  if (-not [string]::IsNullOrWhiteSpace($raw)) {
    try { $parsed = $raw | ConvertFrom-Json } catch { $parsed = $null }
  }
  return [pscustomobject]@{ ExitCode = $code; Raw = $raw; Stderr = $errRaw; Json = $parsed }
}

$results = [System.Collections.Generic.List[object]]::new()
function Assert-Case([string]$Name, [scriptblock]$Body) {
  try {
    & $Body
    $results.Add([pscustomobject][ordered]@{ name = $Name; passed = $true; detail = "PASS" }) | Out-Null
  } catch {
    $results.Add([pscustomobject][ordered]@{ name = $Name; passed = $false; detail = $_.Exception.Message }) | Out-Null
  }
}

function Assert-True([bool]$Cond, [string]$Msg) {
  if (-not $Cond) { throw "ASSERTION_FAILED: $Msg" }
}

$tmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veyonix-pe-tests-" + [guid]::NewGuid().ToString("N"))
New-Item -ItemType Directory -Force -Path $tmpDir | Out-Null

try {
  Assert-Case "rejects_forbidden_vcruntime140_import" {
    $exe = Join-Path $tmpDir "bad-vcruntime.exe"
    New-SyntheticPe32Plus -OutPath $exe -ImportDllNames @("kernel32.dll", "advapi32.dll", "VCRUNTIME140.dll", "api-ms-win-crt-runtime-l1-1-0.dll")
    $r = Invoke-ValidatorCli -CliArgs @("-ExecutablePath", $exe)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit code for VCRUNTIME140.dll import, got $($r.ExitCode)"
    Assert-True ($null -ne $r.Json -and (-not $r.Json.passed)) "Expected passed=false JSON"
    Assert-True (@($r.Json.forbiddenImports | Where-Object { $_.dll -eq "VCRUNTIME140.dll" }).Count -eq 1) "Expected VCRUNTIME140.dll listed in forbiddenImports"
  }

  Assert-Case "rejects_msvcp140_concrt140_and_debug_ucrt" {
    $exe = Join-Path $tmpDir "bad-multi-crt.exe"
    New-SyntheticPe32Plus -OutPath $exe -ImportDllNames @("kernel32.dll", "MSVCP140.dll", "CONCRT140.dll", "ucrtbased.dll")
    $r = Invoke-ValidatorCli -CliArgs @("-ExecutablePath", $exe)
    Assert-True ($r.ExitCode -ne 0) "Expected non-zero exit code for MSVCP140/CONCRT140/ucrtbased imports"
    Assert-True (@($r.Json.forbiddenImports).Count -eq 3) "Expected 3 forbidden imports, got $(@($r.Json.forbiddenImports).Count)"
  }

  Assert-Case "accepts_clean_windows_inbox_imports_only" {
    $exe = Join-Path $tmpDir "clean-inbox.exe"
    New-SyntheticPe32Plus -OutPath $exe -ImportDllNames @(
      "kernel32.dll", "advapi32.dll", "ntdll.dll", "crypt32.dll", "bcrypt.dll",
      "bcryptprimitives.dll", "ws2_32.dll", "user32.dll", "shell32.dll",
      "oleaut32.dll", "pdh.dll", "psapi.dll", "powrprof.dll", "wtsapi32.dll",
      "api-ms-win-core-synch-l1-2-0.dll", "api-ms-win-crt-runtime-l1-1-0.dll"
    )
    $r = Invoke-ValidatorCli -CliArgs @("-ExecutablePath", $exe)
    Assert-True ($r.ExitCode -eq 0) "Expected exit code 0 for clean Windows inbox imports, got $($r.ExitCode): $($r.Raw)"
    Assert-True ($null -ne $r.Json -and $r.Json.passed -and $r.Json.verdict -eq "PE_IMPORTS_CLEAN_FOR_CLEAN_WINDOWS_CLIENT") "Expected clean pass verdict"
    Assert-True ($r.Json.importedDllCount -eq 16) "Expected 16 parsed inbox DLLs"
  }

  Assert-Case "fails_closed_on_malformed_truncated_non_pe_and_missing_inputs" {
    # 1. Empty file
    $empty = Join-Path $tmpDir "empty.exe"
    [System.IO.File]::WriteAllBytes($empty, [byte[]]@())
    Assert-True ((Invoke-ValidatorCli -CliArgs @("-ExecutablePath", $empty)).ExitCode -ne 0) "Empty file must fail closed"

    # 2. Non-MZ garbage
    $junk = Join-Path $tmpDir "junk.exe"
    [System.IO.File]::WriteAllText($junk, ("NOT_A_PE_BINARY" * 20))
    Assert-True ((Invoke-ValidatorCli -CliArgs @("-ExecutablePath", $junk)).ExitCode -ne 0) "Non-MZ file must fail closed"

    # 3. Valid MZ but corrupted PE signature
    $badPe = Join-Path $tmpDir "bad-pe-sig.exe"
    New-SyntheticPe32Plus -OutPath $badPe -ImportDllNames @("kernel32.dll")
    [byte[]]$b = [System.IO.File]::ReadAllBytes($badPe)
    $b[0x80] = 0x58 # 'X' instead of 'P'
    [System.IO.File]::WriteAllBytes($badPe, $b)
    Assert-True ((Invoke-ValidatorCli -CliArgs @("-ExecutablePath", $badPe)).ExitCode -ne 0) "Corrupted PE signature must fail closed"

    # 4. Out-of-bounds Import Directory RVA
    $badRva = Join-Path $tmpDir "bad-rva.exe"
    New-SyntheticPe32Plus -OutPath $badRva -ImportDllNames @("kernel32.dll")
    [byte[]]$b2 = [System.IO.File]::ReadAllBytes($badRva)
    [System.BitConverter]::GetBytes([uint32]0x79990000).CopyTo($b2, 0x98 + 112 + 8)
    [System.IO.File]::WriteAllBytes($badRva, $b2)
    Assert-True ((Invoke-ValidatorCli -CliArgs @("-ExecutablePath", $badRva)).ExitCode -ne 0) "Out-of-bounds Import RVA must fail closed"

    # 5. Missing file
    Assert-True ((Invoke-ValidatorCli -CliArgs @("-ExecutablePath", (Join-Path $tmpDir "does-not-exist.exe"))).ExitCode -ne 0) "Missing file must fail closed"
  }

  if (-not [string]::IsNullOrWhiteSpace($MsiPath)) {
    Assert-Case "actual_packaged_msi_extracted_executable_passes_pe_import_gate" {
      $r = Invoke-ValidatorCli -CliArgs @("-MsiPath", $MsiPath)
      Assert-True ($r.ExitCode -eq 0) "Actual packaged MSI failed PE import validation: $($r.Raw)"
      Assert-True ($null -ne $r.Json -and $r.Json.passed -and $r.Json.sourceMode -eq "msi_extracted_executable") "Expected passed MSI extraction validation"
    }
  }
} finally {
  if (Test-Path -LiteralPath $tmpDir) {
    Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
  }
}

$passed = @($results | Where-Object { $_.passed }).Count
$failed = @($results | Where-Object { -not $_.passed }).Count
[ordered]@{
  ok     = ($failed -eq 0)
  total  = $results.Count
  passed = $passed
  failed = $failed
  tests  = @($results.ToArray())
} | ConvertTo-Json -Depth 6
if ($failed -gt 0) { exit 1 }
