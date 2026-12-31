<#
.SYNOPSIS
  Shared helper module for Veyonix Windows runtime qualification harness and
  cross-platform RG-09 verifier (`DEF-T0M24-002` / `DEF-T0M24-003`).

.DESCRIPTION
  Isolates OS support assessment, Windows SoftwareLicensingProduct resolution,
  and shared RG-09 constants in a PowerShell script module so importing helpers
  can NEVER overwrite a caller script's `$LibraryOnly` switch or execute the
  qualification runner.
#>
Set-StrictMode -Version Latest

$Script:VeyonixWindowsOsApplicationId = "55c92734-d682-4d71-983e-d6ec3f16059f"
$Script:VeyonixExpectedUpgradeCode = "{9A6D4E2B-7F18-4C3B-B091-8D2E5E4F1201}"
$Script:VeyonixDefaultQualificationMissionId = "VEYONIX-WINDOWS-QUALIFICATION"
$Script:VeyonixMandatoryCheckIds = @(
  "Q01","Q02","Q03","Q04","Q05","Q06","Q07","Q08","Q09","Q10","Q11",
  "Q12","Q13","Q14","Q15","Q16","Q17","Q18","Q19","Q20","Q21","Q22"
)

function Get-VeyonixWindowsOsApplicationId {
  return $Script:VeyonixWindowsOsApplicationId
}

function Get-VeyonixExpectedUpgradeCode {
  return $Script:VeyonixExpectedUpgradeCode
}

function Get-VeyonixDefaultQualificationMissionId {
  return $Script:VeyonixDefaultQualificationMissionId
}

function Resolve-QualificationMissionId {
  <#
  .SYNOPSIS
    Validates and resolves the qualification mission identifier written to generated reports.

  .DESCRIPTION
    - When omitted (`-WasExplicitlySpecified $false` and empty value), returns the generic
      default `"VEYONIX-WINDOWS-QUALIFICATION"`.
    - When explicitly supplied, rejects null, empty, whitespace-only, out-of-range, or
      disallowed characters fail-closed (`INVALID_MISSION_ID`).
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $false)]
    [AllowNull()]
    [AllowEmptyString()]
    [string]$MissionId = "",

    [Parameter(Mandatory = $false)]
    [bool]$WasExplicitlySpecified = $false
  )

  if (-not $WasExplicitlySpecified -and [string]::IsNullOrEmpty($MissionId)) {
    return $Script:VeyonixDefaultQualificationMissionId
  }

  if ($null -eq $MissionId -or [string]::IsNullOrWhiteSpace($MissionId)) {
    throw "INVALID_MISSION_ID: -MissionId must be a non-empty identifier (got null, empty, or whitespace)."
  }

  # Reject control characters (including CR/LF/TAB) before trimming so newline-padded inputs never slip through
  if ($MissionId -match '[\x00-\x1F\x7F]') {
    throw "INVALID_MISSION_ID: -MissionId must not contain control or newline characters."
  }

  $trimmed = $MissionId.Trim()
  if ($trimmed -ne $MissionId) {
    throw "INVALID_MISSION_ID: -MissionId must not contain leading or trailing whitespace."
  }
  if ($trimmed.Length -lt 2 -or $trimmed.Length -gt 64) {
    throw "INVALID_MISSION_ID: -MissionId length must be between 2 and 64 characters (got $($trimmed.Length))."
  }
  if ($trimmed -notmatch '^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$') {
    throw "INVALID_MISSION_ID: -MissionId '$trimmed' contains disallowed characters (expected ^[A-Za-z0-9][A-Za-z0-9._-]{1,63}$)."
  }

  return $trimmed
}

function Get-VeyonixMandatoryCheckIds {
  return @($Script:VeyonixMandatoryCheckIds)
}

function Convert-LicenseStatusCodeToName([int]$Code) {
  $statusMap = @{
    0 = "Unlicensed"
    1 = "Licensed"
    2 = "OOBGrace"
    3 = "OOTGrace"
    4 = "NonGenuineGrace"
    5 = "Notification"
    6 = "ExtendedGrace"
  }
  if ($statusMap.ContainsKey($Code)) {
    return $statusMap[$Code]
  }
  return "StatusCode_$Code"
}

function Resolve-WindowsOsLicensingStatus {
  <#
  .SYNOPSIS
    Deterministically resolves Windows operating-system licensing status and
    Windows 10 ESU add-on status from SoftwareLicensingProduct records (DEF-T0M24-002).

  .DESCRIPTION
    Fail-closed invariants:
    - Query failure ALWAYS returns `LicensingStatus = "QueryFailed"`, `EsuAddonLicensed = $false`.
    - Only records matching Microsoft's official Windows OS ApplicationID
      (`55c92734-d682-4d71-983e-d6ec3f16059f`) are considered.
    - Reports `Licensed` ONLY when an unambiguous base Windows OS entry with a
      non-null `PartialProductKey` (`HasPartialProductKey == $true`) confirms `LicenseStatus == 1`.
    - Never reads, stores, or emits raw product keys or partial key strings.
    - Detects and fails closed on ambiguous/conflicting keyed Windows OS records or
      unrecognized/missing product names (`Ambiguous`).
  #>
  [CmdletBinding()]
  param(
    [Parameter(Mandatory = $false)]
    [object[]]$Records = @(),

    [Parameter(Mandatory = $false)]
    [bool]$QueryFailed = $false
  )

  if ($QueryFailed) {
    return [pscustomobject][ordered]@{
      LicensingStatus  = "QueryFailed"
      EsuAddonLicensed = $false
      Detail           = "SoftwareLicensingProduct CIM query threw an exception (fail-closed)."
    }
  }

  $allRecords = @($Records | Where-Object { $null -ne $_ })
  if ($allRecords.Count -eq 0) {
    return [pscustomobject][ordered]@{
      LicensingStatus  = "Unknown"
      EsuAddonLicensed = $false
      Detail           = "SoftwareLicensingProduct returned zero records."
    }
  }

  $winAppId = $Script:VeyonixWindowsOsApplicationId
  $winBaseKeyed = [System.Collections.Generic.List[object]]::new()
  $winBaseUnkeyed = [System.Collections.Generic.List[object]]::new()
  $esuKeyedLicensed = $false
  $ambiguousWinAppCount = 0

  foreach ($rec in $allRecords) {
    $appId = ""
    if ($rec.PSObject.Properties.Match("ApplicationID").Count -gt 0 -and $null -ne $rec.ApplicationID) {
      $appId = ([string]$rec.ApplicationID).Trim().ToLowerInvariant()
    }
    if ($appId -ne $winAppId) {
      continue
    }

    $name = ""
    if ($rec.PSObject.Properties.Match("Name").Count -gt 0 -and $null -ne $rec.Name) {
      $name = ([string]$rec.Name).Trim()
    }

    $hasStatus = ($rec.PSObject.Properties.Match("LicenseStatus").Count -gt 0 -and $null -ne $rec.LicenseStatus)
    $statusInt = -1
    if ($hasStatus) {
      $parsed = 0
      if ([int]::TryParse([string]$rec.LicenseStatus, [ref]$parsed)) {
        $statusInt = $parsed
      }
    }

    $hasKey = $false
    if ($rec.PSObject.Properties.Match("HasPartialProductKey").Count -gt 0 -and $null -ne $rec.HasPartialProductKey) {
      $hasKey = [bool]$rec.HasPartialProductKey
    } elseif ($rec.PSObject.Properties.Match("PartialProductKey").Count -gt 0 -and $null -ne $rec.PartialProductKey) {
      $hasKey = -not [string]::IsNullOrWhiteSpace([string]$rec.PartialProductKey)
    }

    if ([string]::IsNullOrWhiteSpace($name) -or $statusInt -lt 0) {
      $ambiguousWinAppCount++
      continue
    }

    if ($name -match "Extended Security Updates|\bESU\b") {
      if ($hasKey -and $statusInt -eq 1) {
        $esuKeyedLicensed = $true
      }
      continue
    }

    # Base Windows OS product identity must unambiguously begin with Windows (e.g. "Windows(R), EnterpriseEval edition")
    if ($name -notmatch "^Windows(\(R\))?[,\s]") {
      $ambiguousWinAppCount++
      continue
    }

    $normalized = [pscustomobject][ordered]@{
      Name          = $name
      LicenseStatus = $statusInt
      HasKey        = $hasKey
    }
    if ($hasKey) {
      $winBaseKeyed.Add($normalized) | Out-Null
    } else {
      $winBaseUnkeyed.Add($normalized) | Out-Null
    }
  }

  # Evaluate keyed base Windows OS entries first (authoritative installed SKU)
  if ($winBaseKeyed.Count -gt 0) {
    $distinctStatuses = @($winBaseKeyed | ForEach-Object { $_.LicenseStatus } | Select-Object -Unique)
    if ($distinctStatuses.Count -gt 1) {
      return [pscustomobject][ordered]@{
        LicensingStatus  = "Ambiguous"
        EsuAddonLicensed = $esuKeyedLicensed
        Detail           = "Multiple keyed Windows OS licensing records reported conflicting statuses: [$($distinctStatuses -join ',')]."
      }
    }
    $code = [int]$distinctStatuses[0]
    $statusName = Convert-LicenseStatusCodeToName -Code $code
    return [pscustomobject][ordered]@{
      LicensingStatus  = $statusName
      EsuAddonLicensed = $esuKeyedLicensed
      Detail           = "Resolved from $($winBaseKeyed.Count) keyed Windows OS licensing record(s): $statusName."
    }
  }

  # No keyed base OS entries; check unkeyed entries (NEVER grant Licensed without PartialProductKey!)
  if ($winBaseUnkeyed.Count -gt 0) {
    $nonZeroGrace = @($winBaseUnkeyed | Where-Object { $_.LicenseStatus -ge 2 -and $_.LicenseStatus -le 6 } | ForEach-Object { $_.LicenseStatus } | Select-Object -Unique)
    if ($nonZeroGrace.Count -eq 1) {
      $statusName = Convert-LicenseStatusCodeToName -Code ([int]$nonZeroGrace[0])
      return [pscustomobject][ordered]@{
        LicensingStatus  = $statusName
        EsuAddonLicensed = $esuKeyedLicensed
        Detail           = "Unkeyed Windows OS licensing record reported $statusName."
      }
    }
    return [pscustomobject][ordered]@{
      LicensingStatus  = "Unlicensed"
      EsuAddonLicensed = $esuKeyedLicensed
      Detail           = "No Windows OS record with a non-null PartialProductKey was found (unlicensed)."
    }
  }

  if ($ambiguousWinAppCount -gt 0) {
    return [pscustomobject][ordered]@{
      LicensingStatus  = "Ambiguous"
      EsuAddonLicensed = $esuKeyedLicensed
      Detail           = "Windows ApplicationID returned $ambiguousWinAppCount record(s) with missing or ambiguous product identity/status."
    }
  }

  return [pscustomobject][ordered]@{
    LicensingStatus  = "Unknown"
    EsuAddonLicensed = $false
    Detail           = "No Windows OS ApplicationID records found in SoftwareLicensingProduct result."
  }
}

function Get-WindowsClientSupportAssessment {
  param(
    [int]$ProductType,
    [string]$Caption,
    [int]$BuildNumber,
    [string]$DisplayVersion = "",
    [string]$EditionId = "",
    [string]$LicensingStatus = "Unknown",
    [bool]$EsuAddonLicensed = $false,
    [bool]$AvdOrWindows365Entitled = $false
  )

  $isClientOs = ($ProductType -eq 1)
  $edNorm = if ([string]::IsNullOrWhiteSpace($EditionId)) { "" } else { $EditionId.Trim() }
  $dvNorm = if ([string]::IsNullOrWhiteSpace($DisplayVersion)) { "" } else { $DisplayVersion.Trim().ToUpperInvariant() }
  $licNorm = if ([string]::IsNullOrWhiteSpace($LicensingStatus)) { "Unknown" } else { $LicensingStatus.Trim() }

  if (-not $isClientOs) {
    return [pscustomobject][ordered]@{
      IsClientOs            = $false
      QualificationCategory = "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"
      SupportedClientSku    = $false
      EsuVerified           = $false
      SupportReason         = "Non-client OS (ProductType=$ProductType); Windows Server never satisfies RG-09."
    }
  }

  $isWin11 = ($BuildNumber -ge 22000) -or ($Caption -match "Windows 11")
  $isWin10 = (-not $isWin11) -and (($BuildNumber -ge 10240 -and $BuildNumber -lt 22000) -or ($Caption -match "Windows 10"))
  $isLicensed = ($licNorm -eq "Licensed")
  $isEntOrEdu = ($edNorm -match "^(Enterprise|Education|IoTEnterprise)")
  $isCommercialEligible = $isEntOrEdu -or ($edNorm -match "^Professional")

  if ($isWin11) {
    if (-not $isLicensed) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $false
        SupportReason         = "Windows 11 client is not actively licensed (licensingStatus='$licNorm')."
      }
    }
    if ($BuildNumber -ge 26300) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $true
        EsuVerified           = $false
        SupportReason         = "Supported Windows 11 26H2+ client (build $BuildNumber, edition '$edNorm', EOS 2028-10-10 Home/Pro or 2029-10-09 Ent/Edu)."
      }
    }
    if ($BuildNumber -ge 26200) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $true
        EsuVerified           = $false
        SupportReason         = "Supported Windows 11 25H2 client (build $BuildNumber, edition '$edNorm', EOS 2027-10-12 Home/Pro or 2028-10-10 Ent/Edu)."
      }
    }
    if ($BuildNumber -ge 26100) {
      if ($isEntOrEdu) {
        return [pscustomobject][ordered]@{
          IsClientOs            = $true
          QualificationCategory = "WINDOWS_11_CLIENT"
          SupportedClientSku    = $true
          EsuVerified           = $false
          SupportReason         = "Supported Windows 11 24H2 Enterprise/Education/LTSC client (build $BuildNumber, edition '$edNorm', EOS 2027-10-12 or LTSC 2029-10-09)."
        }
      }
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_11_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $false
        SupportReason         = "Unsupported Windows 11 24H2 (build $BuildNumber) edition '$edNorm': Home/Pro reached End of Updates on 2026-10-13; only Enterprise/Education/LTSC remain supported."
      }
    }
    return [pscustomobject][ordered]@{
      IsClientOs            = $true
      QualificationCategory = "WINDOWS_11_CLIENT"
      SupportedClientSku    = $false
      EsuVerified           = $false
      SupportReason         = "Unsupported or out-of-servicing Windows 11 build ($BuildNumber)."
    }
  }

  if ($isWin10) {
    $esuVerified = ($EsuAddonLicensed -or $AvdOrWindows365Entitled)
    if ($BuildNumber -ne 19045 -or ($dvNorm -ne "" -and $dvNorm -ne "22H2")) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $esuVerified
        SupportReason         = "Unsupported Windows 10 build/version (build=$BuildNumber, displayVersion='$dvNorm'; required 22H2 build 19045)."
      }
    }
    if (-not $isCommercialEligible) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $esuVerified
        SupportReason         = "Windows 10 edition '$edNorm' is not an eligible commercial ESU edition (Enterprise, Education, or managed Pro required)."
      }
    }
    if (-not $isLicensed) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $esuVerified
        SupportReason         = "Windows 10 22H2 client is not actively licensed (licensingStatus='$licNorm')."
      }
    }
    if (-not $esuVerified) {
      return [pscustomobject][ordered]@{
        IsClientOs            = $true
        QualificationCategory = "WINDOWS_10_CLIENT"
        SupportedClientSku    = $false
        EsuVerified           = $false
        SupportReason         = "Windows 10 mainstream support ended 2025-10-14; active commercial ESU add-on license or verified AVD/Windows 365 ESU entitlement is required (installed KB alone is insufficient)."
      }
    }
    $esuMode = if ($EsuAddonLicensed) { "Licensed ESU Add-On" } else { "AVD/Windows 365 ESU Entitlement" }
    return [pscustomobject][ordered]@{
      IsClientOs            = $true
      QualificationCategory = "WINDOWS_10_CLIENT"
      SupportedClientSku    = $true
      EsuVerified           = $true
      SupportReason         = "Supported Windows 10 22H2 (build 19045, edition '$edNorm') with active ESU coverage ($esuMode)."
    }
  }

  return [pscustomobject][ordered]@{
    IsClientOs            = $true
    QualificationCategory = "WINDOWS_SERVER_CI_NOT_CLIENT_QUALIFICATION"
    SupportedClientSku    = $false
    EsuVerified           = $false
    SupportReason         = "Unrecognized Windows client version (caption='$Caption', build=$BuildNumber)."
  }
}

function Get-HostOsAuditMetadata {
  param(
    [object]$OsCim
  )

  $cvPath = "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"
  $displayVersion = ""
  $editionId = ""
  $ubr = $null
  try {
    $cv = Get-ItemProperty -Path $cvPath -ErrorAction Stop
    if ($cv.PSObject.Properties.Match("DisplayVersion").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$cv.DisplayVersion)) {
      $displayVersion = [string]$cv.DisplayVersion
    } elseif ($cv.PSObject.Properties.Match("ReleaseId").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$cv.ReleaseId)) {
      $displayVersion = [string]$cv.ReleaseId
    }
    if ($cv.PSObject.Properties.Match("EditionID").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$cv.EditionID)) {
      $editionId = [string]$cv.EditionID
    }
    if ($cv.PSObject.Properties.Match("UBR").Count -gt 0 -and $null -ne $cv.UBR) {
      $ubr = [int]$cv.UBR
    }
  } catch {
    $null = $_
  }

  # DEF-T0M24-002: Query official Windows OS ApplicationID (55c92734-d682-4d71-983e-d6ec3f16059f)
  # prioritizing active keyed entries (PartialProductKey IS NOT NULL) and converting ONLY to
  # non-secret boolean HasPartialProductKey (NEVER emit or persist PartialProductKey / ProductKeyID).
  $winAppId = $Script:VeyonixWindowsOsApplicationId
  $rawRecords = [System.Collections.Generic.List[object]]::new()
  $queryFailed = $false
  try {
    $keyedItems = @(Get-CimInstance -ClassName SoftwareLicensingProduct `
      -Filter "ApplicationID='$winAppId' AND PartialProductKey IS NOT NULL" `
      -ErrorAction Stop)
    if ($keyedItems.Count -gt 0) {
      foreach ($item in $keyedItems) {
        $rawRecords.Add([pscustomobject][ordered]@{
          ApplicationID        = [string]$item.ApplicationID
          Name                 = [string]$item.Name
          LicenseStatus        = $item.LicenseStatus
          HasPartialProductKey = (-not [string]::IsNullOrWhiteSpace([string]$item.PartialProductKey))
        }) | Out-Null
      }
    } else {
      $fallbackItems = @(Get-CimInstance -ClassName SoftwareLicensingProduct `
        -Filter "ApplicationID='$winAppId'" `
        -ErrorAction Stop)
      foreach ($item in $fallbackItems) {
        $hasKey = ($item.PSObject.Properties.Match("PartialProductKey").Count -gt 0 -and -not [string]::IsNullOrWhiteSpace([string]$item.PartialProductKey))
        $rawRecords.Add([pscustomobject][ordered]@{
          ApplicationID        = [string]$item.ApplicationID
          Name                 = [string]$item.Name
          LicenseStatus        = $item.LicenseStatus
          HasPartialProductKey = $hasKey
        }) | Out-Null
      }
    }
  } catch {
    $queryFailed = $true
  }

  $licResolution = Resolve-WindowsOsLicensingStatus -Records @($rawRecords.ToArray()) -QueryFailed $queryFailed
  $licensingStatus = [string]$licResolution.LicensingStatus
  $esuAddonLicensed = [bool]$licResolution.EsuAddonLicensed

  $buildInt = 0
  [void][int]::TryParse([string]$OsCim.BuildNumber, [ref]$buildInt)
  $fullBuild = if ($null -ne $ubr) { "$($OsCim.Version).$ubr" } else { [string]$OsCim.Version }
  $assessment = Get-WindowsClientSupportAssessment `
    -ProductType ([int]$OsCim.ProductType) `
    -Caption ([string]$OsCim.Caption) `
    -BuildNumber $buildInt `
    -DisplayVersion $displayVersion `
    -EditionId $editionId `
    -LicensingStatus $licensingStatus `
    -EsuAddonLicensed $esuAddonLicensed `
    -AvdOrWindows365Entitled $false

  return [pscustomobject][ordered]@{
    Caption               = [string]$OsCim.Caption
    Version               = [string]$OsCim.Version
    BuildNumber           = [string]$OsCim.BuildNumber
    Ubr                   = $ubr
    FullBuild             = $fullBuild
    DisplayVersion        = $displayVersion
    EditionId             = $editionId
    ProductType           = [int]$OsCim.ProductType
    OsArchitecture        = [string]$OsCim.OSArchitecture
    LicensingStatus       = $licensingStatus
    EsuAddonLicensed      = $esuAddonLicensed
    QualificationCategory = $assessment.QualificationCategory
    SupportedClientSku    = [bool]$assessment.SupportedClientSku
    SupportAssessment     = $assessment.SupportReason
  }
}

Export-ModuleMember -Function @(
  "Get-VeyonixWindowsOsApplicationId",
  "Get-VeyonixExpectedUpgradeCode",
  "Get-VeyonixDefaultQualificationMissionId",
  "Resolve-QualificationMissionId",
  "Get-VeyonixMandatoryCheckIds",
  "Convert-LicenseStatusCodeToName",
  "Resolve-WindowsOsLicensingStatus",
  "Get-WindowsClientSupportAssessment",
  "Get-HostOsAuditMetadata"
)
