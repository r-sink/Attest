#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$OutputRoot,

    [ValidatePattern('^[A-Za-z0-9._-]+$')]
    [string]$EngagementRef = "REVIEW-$([DateTime]::UtcNow.Year)",

    [string[]]$Controls = @('AD_ACCESS', 'LOCAL_HOST', 'SECURITY_EVENTS'),

    [DateTimeOffset]$PeriodStartUtc = [DateTimeOffset]::UtcNow.AddDays(-90),

    [DateTimeOffset]$PeriodEndUtc = [DateTimeOffset]::UtcNow,

    [ValidateRange(1, 3650)]
    [int]$DaysBack,

    [string]$DomainName = '',

    [string]$SearchBaseDn = '',

    [string[]]$AdditionalPrivilegedGroups = @(),

    [ValidateRange(1, 500000)]
    [int]$MaxSecurityEvents = 25000,

    [switch]$ExactLastLogon,

    [switch]$SummaryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# Relaunch in 64-bit if started from 32-bit PS (SysWOW64 breaks auditpol and System32 paths).
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $ps64 = Join-Path $env:WINDIR 'Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $ps64 -PathType Leaf) {
        $cliArgs = @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File', $PSCommandPath)
        foreach ($kvp in $PSBoundParameters.GetEnumerator()) {
            $val = $kvp.Value
            if ($val -is [switch]) {
                if ($val.IsPresent) { $cliArgs += "-$($kvp.Key)" }
            }
            elseif ($val -is [DateTimeOffset]) {
                $cliArgs += "-$($kvp.Key)", $val.ToUniversalTime().ToString('o', [System.Globalization.CultureInfo]::InvariantCulture)
            }
            elseif ($val -is [array]) {
                if ($val.Length -gt 0) { $cliArgs += "-$($kvp.Key)", ($val -join ',') }
            }
            else {
                $cliArgs += "-$($kvp.Key)", [string]$val
            }
        }
        & $ps64 @cliArgs
        exit $LASTEXITCODE
    }
}

trap {
    if (-not $SummaryOnly) { break }
    $msg = ($_.Exception.Message -replace "[\r\n]+", ' ').Trim()
    if ($msg.Length -gt 750) { $msg = $msg.Substring(0, 747) + '...' }
    [ordered]@{
        verdict  = 'ERROR'
        exitCode = 3
        host     = $env:COMPUTERNAME
        error    = $msg
    } | ConvertTo-Json -Compress
    exit 3
}

if ($SummaryOnly) {
    $ProgressPreference = 'SilentlyContinue'
}

# Split comma-joined values so -File relaunches and RMM args work with array params.
$allowedControls = @('AD_ACCESS', 'LOCAL_HOST', 'SECURITY_EVENTS')
$Controls = @($Controls | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ } | Select-Object -Unique)
if ($Controls.Count -eq 0) {
    throw 'At least one control must be specified.'
}
foreach ($ctrl in $Controls) {
    if ($ctrl -notin $allowedControls) {
        throw "Invalid control '$ctrl'. Allowed values: $($allowedControls -join ', ')."
    }
}

if ($AdditionalPrivilegedGroups.Count -gt 0) {
    $AdditionalPrivilegedGroups = @($AdditionalPrivilegedGroups | ForEach-Object { $_ -split ',' } | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Unique)
}

if ($PSBoundParameters.ContainsKey('DaysBack')) {
    if ($PSBoundParameters.ContainsKey('PeriodStartUtc')) {
        throw 'Specify either -DaysBack or -PeriodStartUtc, not both.'
    }
    $PeriodStartUtc = $PeriodEndUtc.AddDays(-$DaysBack)
}

if ($PeriodEndUtc -le $PeriodStartUtc) {
    throw "PeriodEndUtc ($($PeriodEndUtc.ToString('yyyy-MM-dd'))) must be later than PeriodStartUtc ($($PeriodStartUtc.ToString('yyyy-MM-dd')))."
}

$kitRoot = $PSScriptRoot
$corePath = Join-Path -Path $kitRoot -ChildPath 'src\Core.psm1'
$collectorsPath = Join-Path -Path $kitRoot -ChildPath 'src\Collectors.ps1'

Import-Module -Name $corePath -Force
. $collectorsPath

$startUtc = [DateTimeOffset]::UtcNow
$bundleId = "{0}_{1}_{2}" -f $EngagementRef, $env:COMPUTERNAME, $startUtc.ToString('yyyyMMddTHHmmssZ', [System.Globalization.CultureInfo]::InvariantCulture)
$bundleRoot = Join-Path -Path ([System.IO.Path]::GetFullPath($OutputRoot)) -ChildPath $bundleId
$artifactsDir = Join-Path -Path $bundleRoot -ChildPath 'artifacts'

if (Test-Path -LiteralPath $bundleRoot) {
    throw "Bundle directory already exists: $bundleRoot"
}

[void][System.IO.Directory]::CreateDirectory($artifactsDir)

$auditLogPath = Join-Path -Path $bundleRoot -ChildPath 'audit-trail.jsonl'
$session = New-AuditTrailSession -LogPath $auditLogPath

$identity = [System.Security.Principal.WindowsIdentity]::GetCurrent()
$principal = [System.Security.Principal.WindowsPrincipal]::new($identity)
$isElevated = $principal.IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)

# Record hashes of the scripts that produced this bundle.
$scriptHashes = [ordered]@{}
foreach ($sf in @($PSCommandPath, $corePath, $collectorsPath)) {
    $relScript = Get-RelativeBundlePath -BundleRoot $kitRoot -FullPath $sf
    $scriptHashes[$relScript] = Get-Sha256HexFromFile -LiteralPath $sf
}

$periodStartStr = $PeriodStartUtc.ToUniversalTime().ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)
$periodEndStr = $PeriodEndUtc.ToUniversalTime().ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)

[void](Write-AuditTrailEntry -Session $session -EventType 'SESSION_START' -Status 'OK' `
    -Detail ("Bundle={0}; Engagement={1}; Elevated={2}; Arch64={3}; Period={4} to {5}" -f `
        $bundleId, $EngagementRef, $isElevated, [Environment]::Is64BitProcess, $periodStartStr, $periodEndStr))

$manifestArtifacts = [System.Collections.Generic.List[object]]::new()
$controlStatuses = [ordered]@{}

function Register-Artifact {
    param(
        [string]$ControlId,
        [string]$FileName,
        [string[]]$Columns,
        [AllowEmptyCollection()][object[]]$Rows,
        [string]$CollectionStatus = 'COLLECTED',
        [string]$Reason = ''
    )

    $destPath = Join-Path -Path $artifactsDir -ChildPath $FileName
    $exported = Export-DeterministicCsv -LiteralPath $destPath -Columns $Columns -Rows $Rows
    $relPath = Get-RelativeBundlePath -BundleRoot $bundleRoot -FullPath $exported.Path
    $recordedUtc = Get-UtcTimestamp

    $reasonSuffix = if (-not [string]::IsNullOrWhiteSpace($Reason)) { "; Reason=$Reason" } else { '' }
    [void](Write-AuditTrailEntry -Session $session -EventType 'ARTIFACT_RECORDED' -Status $CollectionStatus -ControlId $ControlId `
        -Detail ("Path={0}; Rows={1}; Bytes={2}; Sha256={3}{4}" -f $relPath, $exported.RowCount, $exported.SizeBytes, $exported.Sha256, $reasonSuffix))

    $manifestArtifacts.Add([ordered]@{
        control_id       = $ControlId
        path             = $relPath
        status           = $CollectionStatus
        reason           = $Reason
        sha256           = $exported.Sha256
        size_bytes       = $exported.SizeBytes
        row_count        = $exported.RowCount
        collected_at_utc = $recordedUtc
    })
}

if ($Controls -contains 'AD_ACCESS') {
    $adStartDetail = if ($ExactLastLogon) { 'Querying Active Directory (with ExactLastLogon across DCs)' } else { 'Querying Active Directory' }
    [void](Write-AuditTrailEntry -Session $session -EventType 'CONTROL_START' -Status 'RUNNING' -ControlId 'AD_ACCESS' -Detail $adStartDetail)

    $defaultPrivGroups = @(
        'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
        'Account Operators', 'Backup Operators', 'Server Operators',
        'DnsAdmins', 'Group Policy Creator Owners'
    )
    $allPrivGroups = @($defaultPrivGroups + $AdditionalPrivilegedGroups | Select-Object -Unique)

    $adEvidence = Get-AdAccountEvidence -DomainName $DomainName -SearchBaseDn $SearchBaseDn -PrivilegedGroupNames $allPrivGroups -ExactLastLogon:$ExactLastLogon
    $adControlMeta = [ordered]@{
        status = $adEvidence.Status
        reason = $adEvidence.Reason
        detail = $adEvidence.Detail
    }
    if ($ExactLastLogon) {
        $adControlMeta['exact_last_logon'] = $true
        $adControlMeta['dcs_queried'] = @($adEvidence.DcsQueried)
        $adControlMeta['dcs_unreachable'] = @($adEvidence.DcsUnreachable)
    }
    $controlStatuses['AD_ACCESS'] = $adControlMeta

    [void](Write-AuditTrailEntry -Session $session -EventType 'CONTROL_END' -Status $adEvidence.Status -ControlId 'AD_ACCESS' -Detail $adEvidence.Detail)

    Register-Artifact -ControlId 'AD_ACCESS' -FileName 'ad-users.csv' -Rows $adEvidence.Users `
        -CollectionStatus $adEvidence.Status -Reason $adEvidence.Reason -Columns @(
        'Domain', 'SamAccountName', 'UserPrincipalName', 'DisplayName', 'EmployeeId',
        'Mail', 'Department', 'Title', 'ObjectSid', 'IsEnabled',
        'PasswordNeverExpires', 'PasswordNotRequired', 'ReversibleEncryption',
        'SmartCardRequired', 'TrustedForDelegation', 'DoesNotRequirePreAuth',
        'UacRaw', 'AdminCount', 'HasSpn', 'WhenCreatedUtc', 'WhenChangedUtc',
        'PasswordLastSetUtc', 'LastLogonTimestampUtc', 'ExactLastLogonUtc', 'LastLogonSource',
        'AccountExpiresUtc', 'DistinguishedName'
    )

    Register-Artifact -ControlId 'AD_ACCESS' -FileName 'ad-privileged-members.csv' -Rows $adEvidence.PrivilegedMembers `
        -CollectionStatus $adEvidence.Status -Reason $adEvidence.Reason -Columns @(
        'Domain', 'PrivilegedGroup', 'MemberSamAccountName', 'MemberObjectClass', 'MemberSid',
        'IsEnabled', 'IsDirectMember', 'IsForeignSecurityPrincipal', 'MemberDistinguishedName'
    )

    Register-Artifact -ControlId 'AD_ACCESS' -FileName 'ad-password-policy.csv' -Rows $adEvidence.DomainPasswordPolicy `
        -CollectionStatus $adEvidence.Status -Reason $adEvidence.Reason -Columns @(
        'Domain', 'PolicyType', 'PolicyName', 'Precedence', 'MinPasswordLength',
        'PasswordHistoryCount', 'MaxPasswordAgeMinutes', 'MinPasswordAgeMinutes',
        'LockoutThreshold', 'LockoutDurationMinutes', 'LockoutObservationMinutes',
        'ComplexityEnabled', 'ReversibleEncryptionStored', 'AppliesTo'
    )
}

if ($Controls -contains 'LOCAL_HOST') {
    [void](Write-AuditTrailEntry -Session $session -EventType 'CONTROL_START' -Status 'RUNNING' -ControlId 'LOCAL_HOST' -Detail 'Querying local host accounts and policies')

    $localEvidence = Get-LocalHostAccessEvidence
    $controlStatuses['LOCAL_HOST'] = [ordered]@{
        status              = $localEvidence.Status
        audit_policy_status = $localEvidence.AuditPolicyStatus
        audit_policy_reason = $localEvidence.AuditPolicyReason
        detail              = $localEvidence.Detail
    }

    [void](Write-AuditTrailEntry -Session $session -EventType 'CONTROL_END' -Status $localEvidence.Status -ControlId 'LOCAL_HOST' -Detail $localEvidence.Detail)

    Register-Artifact -ControlId 'LOCAL_HOST' -FileName 'local-users.csv' -Rows $localEvidence.LocalUsers -Columns @(
        'HostName', 'AccountName', 'Sid', 'IsEnabled', 'PasswordRequired',
        'UserMayChangePwd', 'PasswordLastSetUtc', 'PasswordExpiresUtc',
        'LastLogonUtc', 'AccountExpiresUtc', 'PrincipalSource', 'Description'
    )

    Register-Artifact -ControlId 'LOCAL_HOST' -FileName 'local-administrators.csv' -Rows $localEvidence.LocalAdmins -Columns @(
        'HostName', 'GroupName', 'GroupSid', 'PrincipalName', 'PrincipalSid',
        'MemberClass', 'IsOrphanedSid', 'IsBuiltInAdmin', 'AdsiPath'
    )

    Register-Artifact -ControlId 'LOCAL_HOST' -FileName 'local-password-policy.csv' -Rows $localEvidence.LocalPasswordPolicy -Columns @(
        'HostName', 'MinPasswordLength', 'PasswordHistoryCount', 'MaxPasswordAgeDays',
        'MinPasswordAgeDays', 'ForceLogoffMinutes', 'LockoutThreshold',
        'LockoutDurationMinutes', 'LockoutObservationMinutes'
    )

    Register-Artifact -ControlId 'LOCAL_HOST' -FileName 'local-audit-policy.csv' -Rows $localEvidence.AuditPolicy `
        -CollectionStatus $localEvidence.AuditPolicyStatus -Reason $localEvidence.AuditPolicyReason -Columns @(
        'HostName', 'PolicyTarget', 'Subcategory', 'SubcategoryGuid',
        'InclusionSetting', 'ExclusionSetting'
    )
}

if ($Controls -contains 'SECURITY_EVENTS') {
    [void](Write-AuditTrailEntry -Session $session -EventType 'CONTROL_START' -Status 'RUNNING' -ControlId 'SECURITY_EVENTS' `
        -Detail "Querying Security log ($periodStartStr to $periodEndStr)")

    $secEvents = Get-SecurityChangeEvents -PeriodStartUtc $PeriodStartUtc -PeriodEndUtc $PeriodEndUtc -MaxEvents $MaxSecurityEvents
    $controlStatuses['SECURITY_EVENTS'] = [ordered]@{
        status                     = $secEvents.Status
        reason                     = $secEvents.Reason
        oldest_available_event_utc = $secEvents.OldestAvailableEventUtc
        covers_full_period         = $secEvents.CoversFullPeriod
        truncated                  = $secEvents.Truncated
        detail                     = $secEvents.Detail
    }

    [void](Write-AuditTrailEntry -Session $session -EventType 'CONTROL_END' -Status $secEvents.Status -ControlId 'SECURITY_EVENTS' -Detail $secEvents.Detail)

    Register-Artifact -ControlId 'SECURITY_EVENTS' -FileName 'security-change-events.csv' -Rows $secEvents.Events `
        -CollectionStatus $secEvents.Status -Reason $secEvents.Reason -Columns @(
        'EventTimeUtc', 'RecordId', 'HostName', 'EventId', 'Action',
        'ActorAccount', 'ActorSid', 'TargetAccount', 'TargetSid', 'MemberName', 'MemberSid'
    )
}

$endUtc = [DateTimeOffset]::UtcNow
[void](Write-AuditTrailEntry -Session $session -EventType 'SESSION_END' -Status 'OK' `
    -Detail ("Artifacts={0}; ElapsedSec={1}" -f $manifestArtifacts.Count, [math]::Round(($endUtc - $startUtc).TotalSeconds, 3)))

$auditLogFileInfo = [System.IO.FileInfo]::new($auditLogPath)
$auditLogSha256 = Get-Sha256HexFromFile -LiteralPath $auditLogPath

$manifest = [ordered]@{
    schema_version         = '1.1'
    bundle_id              = $bundleId
    engagement_ref         = $EngagementRef
    read_only_mode         = $true
    collected_at_utc_start = $startUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [System.Globalization.CultureInfo]::InvariantCulture)
    collected_at_utc_end   = $endUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [System.Globalization.CultureInfo]::InvariantCulture)
    period_start_utc       = $PeriodStartUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    period_end_utc         = $PeriodEndUtc.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    collector_host         = $session.HostName
    collector_user         = $session.Operator
    collector_elevated     = $isElevated
    collector_arch64       = [Environment]::Is64BitProcess
    ps_version             = $PSVersionTable.PSVersion.ToString()
    script_sha256          = $scriptHashes
    controls               = $controlStatuses
    audit_log              = [ordered]@{
        path            = 'audit-trail.jsonl'
        sha256          = $auditLogSha256
        size_bytes      = $auditLogFileInfo.Length
        entry_count     = $session.Sequence
        chain_head_hash = $session.ChainHash
    }
    artifacts              = @($manifestArtifacts)
}

$manifestPath = Join-Path -Path $bundleRoot -ChildPath 'manifest.json'
$manifestJson = ($manifest | ConvertTo-Json -Depth 8) -replace "`r`n", "`n"
Write-Utf8NoBom -LiteralPath $manifestPath -Content ($manifestJson + "`n")
$manifestSha256 = Get-Sha256HexFromFile -LiteralPath $manifestPath

$sumEntries = [System.Collections.Generic.List[object]]::new()
foreach ($art in $manifestArtifacts) {
    $sumEntries.Add([PSCustomObject]@{ Path = $art.path; Sha256 = $art.sha256 })
}
$sumEntries.Add([PSCustomObject]@{ Path = 'audit-trail.jsonl'; Sha256 = $auditLogSha256 })
$sumEntries.Add([PSCustomObject]@{ Path = 'manifest.json'; Sha256 = $manifestSha256 })

$sumsLines = foreach ($entry in ($sumEntries | Sort-Object -Property Path)) {
    "{0}  {1}" -f $entry.Sha256, $entry.Path
}
$sumsPath = Join-Path -Path $bundleRoot -ChildPath 'SHA256SUMS.txt'
Write-Utf8NoBom -LiteralPath $sumsPath -Content (($sumsLines -join "`n") + "`n")
$sumsSha256 = Get-Sha256HexFromFile -LiteralPath $sumsPath

if ($SummaryOnly) {
    $counts = @{ High = 0; Medium = 0; Low = 0 }
    $findings = @(Get-BundleExceptions -BundlePath $bundleRoot)
    foreach ($f in $findings) { $counts[$f.Severity]++ }

    $gaps = @(foreach ($k in $controlStatuses.Keys) {
        $st = [string]$controlStatuses[$k]['status']
        if ($st -notin @('COLLECTED', 'NO_EVENTS_IN_WINDOW')) { "${k}:${st}" }
    })

    $partial = ($gaps.Count -gt 0)
    $exitCode = if ($partial) { 2 } elseif ($findings.Count -gt 0) { 1 } else { 0 }
    $verdict = if ($partial) { 'PARTIAL' } elseif ($findings.Count -gt 0) { 'FINDINGS' } else { 'PASS' }

    $summary = [ordered]@{
        verdict        = $verdict
        exitCode       = $exitCode
        findings       = [ordered]@{ high = $counts.High; medium = $counts.Medium; low = $counts.Low; total = $findings.Count }
        gaps           = $gaps
        partial        = $partial
        host           = $session.HostName
        manifestSha256 = $manifestSha256
        bundlePath     = $bundleRoot
    }

    # Keep stdout under 1,000 chars so RMM/Intune output caps don't truncate the JSON.
    $line = $summary | ConvertTo-Json -Compress -Depth 4
    if ($line.Length -gt 999) {
        $summary.manifestSha256 = $manifestSha256.Substring(0, 16)
        $line = $summary | ConvertTo-Json -Compress -Depth 4
    }
    if ($line.Length -gt 999) {
        $trim = $line.Length - 999 + 3
        $summary.bundlePath = if ($bundleRoot.Length -gt $trim) { '...' + $bundleRoot.Substring($trim) } else { $bundleId }
        $line = $summary | ConvertTo-Json -Compress -Depth 4
    }

    Write-Output $line
    exit $exitCode
}

return [PSCustomObject]@{
    BundleId       = $bundleId
    BundlePath     = $bundleRoot
    ArtifactCount  = $manifestArtifacts.Count
    AuditEntries   = $session.Sequence
    ChainHeadHash  = $session.ChainHash
    ManifestSha256 = $manifestSha256
    SumsFileSha256 = $sumsSha256
    Controls       = [PSCustomObject]$controlStatuses
}
