<#
.SYNOPSIS
  Fail-closed PE32/PE32+ import-table validator for Veyonix Windows release binaries
  and packaged MSI installers (`DEF-T0M24-001`).

.DESCRIPTION
  Independently parses the PE binary Import Directory without requiring Visual Studio,
  dumpbin.exe, or external Windows SDK tools (runs identically on Windows and Linux pwsh).

  Rejects dynamic imports of non-inbox Visual C++ Redistributable runtime DLLs
  (`VCRUNTIME140*.dll`, `MSVCP140*.dll`, `MSVCR*.dll`, `CONCRT140*.dll`, `VCOMP140*.dll`,
  `VCCORLIB140*.dll`, `MFC140*.dll`, `ucrtbased.dll`) that are absent from clean Windows 10/11
  client installations and cause 0xC0000135 (STATUS_DLL_NOT_FOUND) / MSI Error 1920.

  Legitimate Windows inbox OS API DLLs (`kernel32.dll`, `advapi32.dll`, `ntdll.dll`,
  `crypt32.dll`, `bcrypt.dll`, `ws2_32.dll`, `api-ms-win-*`, `ucrtbase.dll`, etc.) are permitted.

  Fails closed on missing, empty, truncated, non-PE, or malformed inputs.
#>
[CmdletBinding()]
param(
  [Parameter(Mandatory = $false)]
  [string]$ExecutablePath = "",

  [Parameter(Mandatory = $false)]
  [string]$MsiPath = "",

  [Parameter(Mandatory = $false)]
  [string]$ExpectedExecutableName = "veyonix-agent.exe",

  [Parameter(Mandatory = $false)]
  [string]$OutputReportPath = "",

  [Parameter(Mandatory = $false)]
  [switch]$LibraryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$Script:ForbiddenRuntimeDllPatterns = @(
  '^vcruntime\d+(_\d+)?d?\.dll$',
  '^msvcp\d+(_\d+)?(_[a-z0-9_]+)?d?\.dll$',
  '^msvcr\d+d?\.dll$',
  '^concrt\d+d?\.dll$',
  '^vcomp\d+d?\.dll$',
  '^vccorlib\d+d?\.dll$',
  '^mfc\d+u?d?\.dll$',
  '^ucrtbased\.dll$'
)

function Read-UInt16LE([byte[]]$Bytes, [int]$Offset) {
  if ($Offset -lt 0 -or ($Offset + 2) -gt $Bytes.Length) {
    throw "PE_TRUNCATED: Cannot read UInt16 at offset $Offset (length=$($Bytes.Length))."
  }
  return [System.BitConverter]::ToUInt16($Bytes, $Offset)
}

function Read-UInt32LE([byte[]]$Bytes, [int]$Offset) {
  if ($Offset -lt 0 -or ($Offset + 4) -gt $Bytes.Length) {
    throw "PE_TRUNCATED: Cannot read UInt32 at offset $Offset (length=$($Bytes.Length))."
  }
  return [System.BitConverter]::ToUInt32($Bytes, $Offset)
}

function Get-PeImportedDlls([string]$FilePath) {
  if ([string]::IsNullOrWhiteSpace($FilePath) -or -not (Test-Path -LiteralPath $FilePath -PathType Leaf)) {
    throw "PE_NOT_FOUND: Target executable '$FilePath' does not exist."
  }

  [byte[]]$bytes = [System.IO.File]::ReadAllBytes($FilePath)
  if ($bytes.Length -lt 64) {
    throw "PE_MALFORMED: File '$FilePath' is too small ($($bytes.Length) bytes) to be a valid PE image."
  }

  # DOS MZ signature
  $mz = Read-UInt16LE -Bytes $bytes -Offset 0
  if ($mz -ne 0x5A4D) {
    throw ("PE_MALFORMED: Missing DOS MZ header (got 0x{0:X4})." -f $mz)
  }

  $peOffsetU32 = Read-UInt32LE -Bytes $bytes -Offset 0x3C
  if ($peOffsetU32 -gt [uint32]([int]::MaxValue) -or ([int]$peOffsetU32 + 24) -gt $bytes.Length) {
    throw "PE_MALFORMED: e_lfanew ($peOffsetU32) points outside file bounds ($($bytes.Length) bytes)."
  }
  $peOff = [int]$peOffsetU32

  # PE\0\0 signature
  $peSig = Read-UInt32LE -Bytes $bytes -Offset $peOff
  if ($peSig -ne 0x00004550) {
    throw ("PE_MALFORMED: Missing PE signature at offset $peOff (got 0x{0:X8})." -f $peSig)
  }

  $machine = Read-UInt16LE -Bytes $bytes -Offset ($peOff + 4)
  $numSections = Read-UInt16LE -Bytes $bytes -Offset ($peOff + 6)
  $optHeaderSize = Read-UInt16LE -Bytes $bytes -Offset ($peOff + 20)

  if ($numSections -eq 0 -or $numSections -gt 96) {
    throw "PE_MALFORMED: Implausible section count ($numSections)."
  }
  if ($optHeaderSize -lt 96) {
    throw "PE_MALFORMED: Optional header too small ($optHeaderSize bytes)."
  }

  $optOff = $peOff + 24
  if (($optOff + $optHeaderSize) -gt $bytes.Length) {
    throw "PE_MALFORMED: Optional header extends beyond EOF."
  }

  $magic = Read-UInt16LE -Bytes $bytes -Offset $optOff
  $peFormat = ""
  $dataDirOffsetInOpt = 0
  $numRvaOffsetInOpt = 0
  if ($magic -eq 0x010B) {
    $peFormat = "PE32"
    $numRvaOffsetInOpt = 92
    $dataDirOffsetInOpt = 96
  } elseif ($magic -eq 0x020B) {
    $peFormat = "PE32+"
    $numRvaOffsetInOpt = 108
    $dataDirOffsetInOpt = 112
  } else {
    throw ("PE_MALFORMED: Unsupported Optional Header magic 0x{0:X4} (expected 0x010B or 0x020B)." -f $magic)
  }

  if (($dataDirOffsetInOpt + 16) -gt $optHeaderSize) {
    throw "PE_MALFORMED: Optional header does not contain Import Directory entry."
  }

  $numRvaAndSizes = Read-UInt32LE -Bytes $bytes -Offset ($optOff + $numRvaOffsetInOpt)
  if ($numRvaAndSizes -lt 2) {
    throw "PE_MALFORMED: NumberOfRvaAndSizes ($numRvaAndSizes) < 2."
  }

  # DataDirectory[1] = Import Table (8 bytes after DataDirectory[0])
  $importRva = Read-UInt32LE -Bytes $bytes -Offset ($optOff + $dataDirOffsetInOpt + 8)
  $importSize = Read-UInt32LE -Bytes $bytes -Offset ($optOff + $dataDirOffsetInOpt + 12)

  $secTableOff = $optOff + $optHeaderSize
  $secTableEnd = $secTableOff + ([int]$numSections * 40)
  if ($secTableEnd -gt $bytes.Length) {
    throw "PE_MALFORMED: Section header table extends beyond EOF."
  }

  $sections = [System.Collections.Generic.List[object]]::new()
  for ($i = 0; $i -lt $numSections; $i++) {
    $sOff = $secTableOff + ($i * 40)
    $vSize = Read-UInt32LE -Bytes $bytes -Offset ($sOff + 8)
    $vAddr = Read-UInt32LE -Bytes $bytes -Offset ($sOff + 12)
    $rawSize = Read-UInt32LE -Bytes $bytes -Offset ($sOff + 16)
    $rawPtr = Read-UInt32LE -Bytes $bytes -Offset ($sOff + 20)
    $span = if ($vSize -gt $rawSize) { $vSize } else { $rawSize }
    $sections.Add([pscustomobject]@{
      VirtualAddress   = [uint64]$vAddr
      Span             = [uint64]$span
      SizeOfRawData    = [uint64]$rawSize
      PointerToRawData = [uint64]$rawPtr
    }) | Out-Null
  }

  function Convert-RvaToFileOffset([uint64]$Rva) {
    foreach ($sec in $sections) {
      if ($Rva -ge $sec.VirtualAddress -and $Rva -lt ($sec.VirtualAddress + $sec.Span)) {
        $delta = $Rva - $sec.VirtualAddress
        if ($delta -ge $sec.SizeOfRawData) {
          throw ("PE_MALFORMED: RVA 0x{0:X} falls outside initialized raw data of section." -f $Rva)
        }
        $filePos = $sec.PointerToRawData + $delta
        if ($filePos -ge [uint64]$bytes.Length) {
          throw ("PE_MALFORMED: Mapped file offset {0} for RVA 0x{1:X} exceeds EOF ({2})." -f $filePos, $Rva, $bytes.Length)
        }
        return [int]$filePos
      }
    }
    throw ("PE_MALFORMED: RVA 0x{0:X} does not map to any PE section." -f $Rva)
  }

  $dllList = [System.Collections.Generic.List[string]]::new()
  if ($importRva -ne 0 -and $importSize -ne 0) {
    $descOff = Convert-RvaToFileOffset -Rva ([uint64]$importRva)
    $maxDescriptors = 2048
    $count = 0
    while ($true) {
      if ($count -ge $maxDescriptors) {
        throw "PE_MALFORMED: Import descriptor table exceeded safety bound ($maxDescriptors entries)."
      }
      if (($descOff + 20) -gt $bytes.Length) {
        throw "PE_TRUNCATED: Import descriptor at offset $descOff extends beyond EOF."
      }
      $origFirstThunk = Read-UInt32LE -Bytes $bytes -Offset $descOff
      $timeDateStamp  = Read-UInt32LE -Bytes $bytes -Offset ($descOff + 4)
      $forwarderChain = Read-UInt32LE -Bytes $bytes -Offset ($descOff + 8)
      $nameRva        = Read-UInt32LE -Bytes $bytes -Offset ($descOff + 12)
      $firstThunk     = Read-UInt32LE -Bytes $bytes -Offset ($descOff + 16)

      if ($origFirstThunk -eq 0 -and $timeDateStamp -eq 0 -and $forwarderChain -eq 0 -and $nameRva -eq 0 -and $firstThunk -eq 0) {
        break
      }
      if ($nameRva -eq 0) {
        throw "PE_MALFORMED: Non-null import descriptor at offset $descOff has NameRVA=0."
      }

      $nameOff = Convert-RvaToFileOffset -Rva ([uint64]$nameRva)
      $endOff = $nameOff
      $maxNameLen = 260
      while ($endOff -lt $bytes.Length -and $bytes[$endOff] -ne 0 -and ($endOff - $nameOff) -lt $maxNameLen) {
        $b = $bytes[$endOff]
        if ($b -lt 0x20 -or $b -gt 0x7E) {
          throw ("PE_MALFORMED: Non-printable ASCII byte 0x{0:X2} in import DLL name at offset {1}." -f $b, $endOff)
        }
        $endOff++
      }
      if ($endOff -ge $bytes.Length -or $bytes[$endOff] -ne 0 -or $endOff -eq $nameOff) {
        throw "PE_MALFORMED: Unterminated or empty import DLL name at offset $nameOff."
      }
      $dllName = [System.Text.Encoding]::ASCII.GetString($bytes, $nameOff, ($endOff - $nameOff))
      $dllList.Add($dllName) | Out-Null

      $descOff += 20
      $count++
    }
  }

  return [pscustomobject][ordered]@{
    peFormat    = $peFormat
    machineHex  = ("0x{0:X4}" -f $machine)
    fileBytes   = $bytes.Length
    importRva   = ("0x{0:X}" -f $importRva)
    importSize  = [int]$importSize
    importedDlls = @($dllList.ToArray())
  }
}

function Test-ForbiddenRuntimeImport([string]$DllName) {
  $norm = $DllName.Trim().ToLowerInvariant()
  foreach ($pattern in $Script:ForbiddenRuntimeDllPatterns) {
    if ($norm -match $pattern) {
      return $pattern
    }
  }
  return $null
}

function Extract-ExecutableFromMsi([string]$TargetMsiPath, [string]$ExeName, [string]$ExtractDir) {
  if ([string]::IsNullOrWhiteSpace($TargetMsiPath) -or -not (Test-Path -LiteralPath $TargetMsiPath -PathType Leaf)) {
    throw "MSI_NOT_FOUND: Target MSI '$TargetMsiPath' does not exist."
  }
  $resolvedMsi = (Resolve-Path -LiteralPath $TargetMsiPath).Path
  New-Item -ItemType Directory -Force -Path $ExtractDir | Out-Null

  $isWin = ($env:OS -eq "Windows_NT") -or ([bool](Get-Variable -Name IsWindows -ValueOnly -ErrorAction SilentlyContinue))
  if ($isWin) {
    $msiLog = Join-Path $ExtractDir "msi-admin-extract.log"
    $argString = "/a `"$resolvedMsi`" /qn TARGETDIR=`"$ExtractDir`" /l*v `"$msiLog`""
    $proc = Start-Process -FilePath "msiexec.exe" -ArgumentList $argString -Wait -PassThru
    if ($proc.ExitCode -ne 0) {
      $logTail = ""
      if (Test-Path -LiteralPath $msiLog) {
        $logTail = (Get-Content -LiteralPath $msiLog -Tail 15 -ErrorAction SilentlyContinue) -join " | "
      }
      throw "MSI_EXTRACT_FAILED: msiexec /a failed with exit code $($proc.ExitCode) for '$resolvedMsi'. Tail: $logTail"
    }
    $found = @(Get-ChildItem -Path $ExtractDir -Recurse -File | Where-Object { $_.Name -ieq $ExeName })
    if ($found.Count -eq 0) {
      throw "MSI_EXECUTABLE_MISSING: '$ExeName' not found after msiexec /a extraction of '$resolvedMsi'."
    }
    return $found[0].FullName
  }

  # Cross-platform Linux/macOS path via 7z (extracts MSI + embedded MSCF cabinet)
  $sevenZ = Get-Command "7z" -ErrorAction SilentlyContinue
  if ($null -eq $sevenZ) {
    throw "TOOL_MISSING: '7z' is required on non-Windows hosts to extract packaged executables from MSI."
  }
  $stage1 = Join-Path $ExtractDir "msi"
  $stage2 = Join-Path $ExtractDir "cab"
  New-Item -ItemType Directory -Force -Path $stage1, $stage2 | Out-Null
  & $sevenZ.Source x -y "-o$stage1" $resolvedMsi *> $null
  if ($LASTEXITCODE -ne 0) {
    throw "MSI_EXTRACT_FAILED: 7z failed extracting MSI '$resolvedMsi' (exit=$LASTEXITCODE)."
  }
  foreach ($f in @(Get-ChildItem -Path $stage1 -File)) {
    [byte[]]$hdr = New-Object byte[] 4
    $fs = [System.IO.File]::OpenRead($f.FullName)
    try {
      $read = $fs.Read($hdr, 0, 4)
    } finally {
      $fs.Dispose()
    }
    if ($read -eq 4 -and $hdr[0] -eq 0x4D -and $hdr[1] -eq 0x53 -and $hdr[2] -eq 0x43 -and $hdr[3] -eq 0x46) {
      & $sevenZ.Source x -y "-o$stage2" $f.FullName *> $null
      if ($LASTEXITCODE -ne 0) {
        throw "CAB_EXTRACT_FAILED: 7z failed extracting embedded CAB '$($f.Name)' (exit=$LASTEXITCODE)."
      }
    }
  }
  # Match either exact filename or WiX file ID (e.g., VeyonixAgentExe) that starts with MZ
  $candidates = @(Get-ChildItem -Path $ExtractDir -Recurse -File | Where-Object {
    ($_.Name -ieq $ExeName) -or ($_.Name -ieq "VeyonixAgentExe")
  })
  foreach ($cand in $candidates) {
    [byte[]]$mzCheck = New-Object byte[] 2
    $fs2 = [System.IO.File]::OpenRead($cand.FullName)
    try { $r2 = $fs2.Read($mzCheck, 0, 2) } finally { $fs2.Dispose() }
    if ($r2 -eq 2 -and $mzCheck[0] -eq 0x4D -and $mzCheck[1] -eq 0x5A) {
      return $cand.FullName
    }
  }
  throw "MSI_EXECUTABLE_MISSING: Packaged PE executable '$ExeName' not found inside '$resolvedMsi'."
}

function Invoke-PeRuntimeImportValidation(
  [string]$ExePath = "",
  [string]$PackageMsiPath = "",
  [string]$ExeNameInMsi = "veyonix-agent.exe"
) {
  $hasExe = -not [string]::IsNullOrWhiteSpace($ExePath)
  $hasMsi = -not [string]::IsNullOrWhiteSpace($PackageMsiPath)
  if ($hasExe -eq $hasMsi) {
    throw "INVALID_ARGS: Specify exactly ONE of -ExecutablePath or -MsiPath."
  }

  $tempDir = $null
  $targetExe = $ExePath
  $sourceMode = "executable"
  $msiSha256 = $null
  try {
    if ($hasMsi) {
      $sourceMode = "msi_extracted_executable"
      $resolvedMsi = (Resolve-Path -LiteralPath $PackageMsiPath).Path
      $msiSha256 = (Get-FileHash -LiteralPath $resolvedMsi -Algorithm SHA256).Hash.ToLowerInvariant()
      $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ("veyonix-pe-check-" + [guid]::NewGuid().ToString("N"))
      $targetExe = Extract-ExecutableFromMsi -TargetMsiPath $resolvedMsi -ExeName $ExeNameInMsi -ExtractDir $tempDir
    }

    $resolvedExe = (Resolve-Path -LiteralPath $targetExe).Path
    $exeSha256 = (Get-FileHash -LiteralPath $resolvedExe -Algorithm SHA256).Hash.ToLowerInvariant()
    $pe = Get-PeImportedDlls -FilePath $resolvedExe

    $forbidden = [System.Collections.Generic.List[object]]::new()
    foreach ($dll in $pe.importedDlls) {
      $pat = Test-ForbiddenRuntimeImport -DllName $dll
      if ($null -ne $pat) {
        $forbidden.Add([pscustomobject][ordered]@{
          dll            = $dll
          matchedPattern = $pat
        }) | Out-Null
      }
    }

    $passed = ($forbidden.Count -eq 0)
    return [pscustomobject][ordered]@{
      schemaVersion    = "1.0.0"
      gate             = "DEF-T0M24-001-PE-RUNTIME-IMPORTS"
      validatedAtUtc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
      sourceMode       = $sourceMode
      msiPath          = if ($hasMsi) { $PackageMsiPath } else { $null }
      msiSha256        = $msiSha256
      executableName   = [System.IO.Path]::GetFileName($resolvedExe)
      executableSha256 = $exeSha256
      peFormat         = $pe.peFormat
      machineHex       = $pe.machineHex
      fileBytes        = $pe.fileBytes
      importedDllCount = @($pe.importedDlls).Count
      importedDlls     = @($pe.importedDlls)
      forbiddenImports = @($forbidden.ToArray())
      passed           = $passed
      verdict          = if ($passed) { "PE_IMPORTS_CLEAN_FOR_CLEAN_WINDOWS_CLIENT" } else { "PE_IMPORTS_FORBIDDEN_RUNTIME_DEPENDENCY" }
    }
  } finally {
    if ($null -ne $tempDir -and (Test-Path -LiteralPath $tempDir)) {
      Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
  }
}

if (-not $LibraryOnly) {
  try {
    $report = Invoke-PeRuntimeImportValidation `
      -ExePath $ExecutablePath `
      -PackageMsiPath $MsiPath `
      -ExeNameInMsi $ExpectedExecutableName
    $json = $report | ConvertTo-Json -Depth 6
    if (-not [string]::IsNullOrWhiteSpace($OutputReportPath)) {
      $parent = Split-Path -Parent $OutputReportPath
      if (-not [string]::IsNullOrWhiteSpace($parent)) {
        New-Item -ItemType Directory -Force -Path $parent | Out-Null
      }
      Set-Content -LiteralPath $OutputReportPath -Value $json -Encoding UTF8
    }
    Write-Output $json
    if (-not $report.passed) {
      exit 1
    }
    exit 0
  } catch {
    $errReport = [ordered]@{
      schemaVersion  = "1.0.0"
      gate           = "DEF-T0M24-001-PE-RUNTIME-IMPORTS"
      validatedAtUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
      passed         = $false
      verdict        = "PE_VALIDATION_ERROR_FAIL_CLOSED"
      error          = $_.Exception.Message
    }
    $errJson = $errReport | ConvertTo-Json -Depth 4
    if (-not [string]::IsNullOrWhiteSpace($OutputReportPath)) {
      Set-Content -LiteralPath $OutputReportPath -Value $errJson -Encoding UTF8
    }
    Write-Output $errJson
    exit 1
  }
}
