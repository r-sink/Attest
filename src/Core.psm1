#Requires -Version 5.1
Set-StrictMode -Version Latest

$script:Utf8NoBom = New-Object System.Text.UTF8Encoding($false)
$script:GenesisChainHash = '0' * 64

function Get-UtcTimestamp {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    return [DateTimeOffset]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

function Get-Sha256HexFromBytes {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [AllowEmptyCollection()]
        [byte[]]$Bytes
    )

    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $hasher.ComputeHash($Bytes)
    }
    finally {
        $hasher.Dispose()
    }

    return [System.BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant()
}

function Get-Sha256HexFromFile {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)]
        [ValidateNotNullOrEmpty()]
        [string]$LiteralPath
    )

    $stream = [System.IO.File]::Open(
        $LiteralPath,
        [System.IO.FileMode]::Open,
        [System.IO.FileAccess]::Read,
        [System.IO.FileShare]::ReadWrite
    )
    $hasher = [System.Security.Cryptography.SHA256]::Create()
    try {
        $digest = $hasher.ComputeHash($stream)
    }
    finally {
        $hasher.Dispose()
        $stream.Dispose()
    }

    return [System.BitConverter]::ToString($digest).Replace('-', '').ToLowerInvariant()
}

function Get-CanonicalChainHash {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][int]$Sequence,
        [Parameter(Mandatory)][string]$TimestampUtc,
        [Parameter(Mandatory)][string]$EventType,
        [Parameter(Mandatory)][AllowEmptyString()][string]$ControlId,
        [Parameter(Mandatory)][string]$Status,
        [Parameter(Mandatory)][string]$HostName,
        [Parameter(Mandatory)][string]$Operator,
        [Parameter(Mandatory)][int]$ProcessId,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Detail,
        [Parameter(Mandatory)][string]$PreviousHash
    )

    # LF-delimited fields keep hashes identical across PS 5.1 and PS 7 regardless of JSON escaping differences.
    $normalizedDetail = $Detail -replace "[\r\n]+", ' '
    $canonical = @(
        $Sequence.ToString([System.Globalization.CultureInfo]::InvariantCulture)
        $TimestampUtc
        $EventType
        $ControlId
        $Status
        $HostName
        $Operator
        $ProcessId.ToString([System.Globalization.CultureInfo]::InvariantCulture)
        $normalizedDetail
        $PreviousHash
    ) -join "`n"

    return Get-Sha256HexFromBytes -Bytes $script:Utf8NoBom.GetBytes($canonical)
}

function Write-Utf8NoBom {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LiteralPath,
        [Parameter(Mandatory)][AllowEmptyString()][string]$Content,
        [switch]$Append
    )

    $parentDir = Split-Path -Path $LiteralPath -Parent
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        [void][System.IO.Directory]::CreateDirectory($parentDir)
    }

    if ($Append) {
        [System.IO.File]::AppendAllText($LiteralPath, $Content, $script:Utf8NoBom)
    }
    else {
        [System.IO.File]::WriteAllText($LiteralPath, $Content, $script:Utf8NoBom)
    }
}

function New-AuditTrailSession {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LogPath,
        [string]$HostName = $env:COMPUTERNAME,
        [string]$Operator = $(if ($env:USERDOMAIN) { "$($env:USERDOMAIN)\$($env:USERNAME)" } else { $env:USERNAME })
    )

    if (Test-Path -LiteralPath $LogPath) {
        throw "Audit log path already exists; refusing to overwrite existing chain: $LogPath"
    }

    $parentDir = Split-Path -Path $LogPath -Parent
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        [void][System.IO.Directory]::CreateDirectory($parentDir)
    }

    return [PSCustomObject]@{
        LogPath      = $LogPath
        HostName     = $HostName
        Operator     = $Operator
        ProcessId    = $PID
        Sequence     = 0
        ChainHash    = $script:GenesisChainHash
        LastUtcTicks = [long]0
    }
}

function Write-AuditTrailEntry {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][PSCustomObject]$Session,
        [Parameter(Mandatory)][string]$EventType,
        [Parameter(Mandatory)][string]$Status,
        [string]$ControlId = '',
        [string]$Detail = ''
    )

    $nowUtc = [DateTimeOffset]::UtcNow
    if ($nowUtc.UtcTicks -lt $Session.LastUtcTicks) {
        $nowUtc = [DateTimeOffset]::new($Session.LastUtcTicks, [TimeSpan]::Zero)
    }
    $timestampUtc = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', [System.Globalization.CultureInfo]::InvariantCulture)

    $nextSeq = $Session.Sequence + 1
    $prevHash = $Session.ChainHash
    $cleanDetail = if ($null -eq $Detail) { '' } else { $Detail -replace "[\r\n]+", ' ' }

    $entryHash = Get-CanonicalChainHash `
        -Sequence $nextSeq `
        -TimestampUtc $timestampUtc `
        -EventType $EventType `
        -ControlId $ControlId `
        -Status $Status `
        -HostName $Session.HostName `
        -Operator $Session.Operator `
        -ProcessId $Session.ProcessId `
        -Detail $cleanDetail `
        -PreviousHash $prevHash

    $entry = [ordered]@{
        seq           = $nextSeq
        timestamp_utc = $timestampUtc
        event         = $EventType
        control_id    = $ControlId
        status        = $Status
        host          = $Session.HostName
        operator      = $Session.Operator
        pid           = $Session.ProcessId
        detail        = $cleanDetail
        prev_hash     = $prevHash
        entry_hash    = $entryHash
    }

    $jsonLine = ($entry | ConvertTo-Json -Compress -Depth 4) + "`n"
    Write-Utf8NoBom -LiteralPath $Session.LogPath -Content $jsonLine -Append

    $Session.Sequence = $nextSeq
    $Session.ChainHash = $entryHash
    $Session.LastUtcTicks = $nowUtc.UtcTicks

    return [PSCustomObject]$entry
}

function Format-CsvField {
    param([object]$FieldValue)

    if ($null -eq $FieldValue) {
        return ''
    }

    if ($FieldValue -is [bool]) {
        return $FieldValue.ToString().ToLowerInvariant()
    }

    if ($FieldValue -is [DateTime]) {
        return $FieldValue.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    }

    if ($FieldValue -is [DateTimeOffset]) {
        return $FieldValue.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
    }

    $text = [Convert]::ToString($FieldValue, [System.Globalization.CultureInfo]::InvariantCulture)
    if ($text.IndexOfAny([char[]]@(',', '"', "`r", "`n")) -ge 0) {
        return '"' + $text.Replace('"', '""') + '"'
    }

    return $text
}

function Export-DeterministicCsv {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$LiteralPath,
        [Parameter(Mandatory)][string[]]$Columns,
        [AllowNull()][AllowEmptyCollection()][object[]]$Rows = @(),
        [switch]$Overwrite
    )

    $parentDir = Split-Path -Path $LiteralPath -Parent
    if ($parentDir -and -not (Test-Path -LiteralPath $parentDir)) {
        [void][System.IO.Directory]::CreateDirectory($parentDir)
    }

    $fileMode = if ($Overwrite) { [System.IO.FileMode]::Create } else { [System.IO.FileMode]::CreateNew }
    $rowCount = 0
    $stream = [System.IO.File]::Open($LiteralPath, $fileMode, [System.IO.FileAccess]::Write, [System.IO.FileShare]::None)
    $writer = New-Object System.IO.StreamWriter($stream, $script:Utf8NoBom)
    $writer.NewLine = "`n"
    try {
        $writer.WriteLine((($Columns | ForEach-Object { Format-CsvField $_ }) -join ','))

        if ($null -ne $Rows) {
            foreach ($row in $Rows) {
                if ($null -eq $row) { continue }

                $cells = New-Object 'string[]' $Columns.Length
                for ($colIdx = 0; $colIdx -lt $Columns.Length; $colIdx++) {
                    $colName = $Columns[$colIdx]
                    $prop = $row.PSObject.Properties[$colName]
                    $cells[$colIdx] = if ($null -ne $prop) { Format-CsvField $prop.Value } else { '' }
                }
                $writer.WriteLine(($cells -join ','))
                $rowCount++
            }
        }
    }
    finally {
        $writer.Dispose()
        $stream.Dispose()
    }

    $fileInfo = [System.IO.FileInfo]::new($LiteralPath)
    return [PSCustomObject]@{
        Path      = $fileInfo.FullName
        Sha256    = Get-Sha256HexFromFile -LiteralPath $fileInfo.FullName
        SizeBytes = $fileInfo.Length
        RowCount  = $rowCount
    }
}

function ConvertFrom-AdFileTime {
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][object]$FileTime)

    if ($null -eq $FileTime) {
        return $null
    }

    [int64]$rawTicks = 0
    if ($FileTime -is [int64] -or $FileTime -is [int32]) {
        $rawTicks = [int64]$FileTime
    }
    elseif ($FileTime -is [string] -and [int64]::TryParse($FileTime, [ref]$rawTicks)) {
    }
    else {
        # ADSI surfaces 64-bit attributes as IADsLargeInteger COM objects outside SearchResult.
        $highProp = $FileTime.PSObject.Properties['HighPart']
        $lowProp = $FileTime.PSObject.Properties['LowPart']
        if ($null -eq $highProp -or $null -eq $lowProp) {
            return $null
        }
        $high = [int64]$highProp.Value
        $low = [uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$lowProp.Value), 0))
        $rawTicks = ($high -shl 32) -bor [int64]$low
    }

    if ($rawTicks -le 0 -or $rawTicks -eq [int64]::MaxValue) {
        return $null
    }

    return [DateTime]::FromFileTimeUtc($rawTicks).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
}

function ConvertFrom-UacFlags {
    [CmdletBinding()]
    param([Parameter(Mandatory)][int]$UserAccountControl)

    return [PSCustomObject]@{
        UacRaw                = $UserAccountControl
        IsEnabled             = -not [bool]($UserAccountControl -band 0x0002)
        PasswordNotRequired   = [bool]($UserAccountControl -band 0x0020)
        ReversibleEncryption  = [bool]($UserAccountControl -band 0x0080)
        PasswordNeverExpires  = [bool]($UserAccountControl -band 0x10000)
        SmartCardRequired     = [bool]($UserAccountControl -band 0x40000)
        TrustedForDelegation  = [bool]($UserAccountControl -band 0x80000)
        NotDelegated          = [bool]($UserAccountControl -band 0x100000)
        DoesNotRequirePreAuth = [bool]($UserAccountControl -band 0x400000)
        PasswordExpiredFlag   = [bool]($UserAccountControl -band 0x800000)
    }
}

function Get-RelativeBundlePath {
    [CmdletBinding()]
    [OutputType([string])]
    param(
        [Parameter(Mandatory)][string]$BundleRoot,
        [Parameter(Mandatory)][string]$FullPath
    )

    $rootFull = [System.IO.Path]::GetFullPath($BundleRoot).TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    $targetFull = [System.IO.Path]::GetFullPath($FullPath)

    if (-not $targetFull.StartsWith($rootFull, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "Path '$targetFull' is outside bundle root '$rootFull'."
    }

    return $targetFull.Substring($rootFull.Length).Replace('\', '/')
}

function Get-Win32PasswordModals {
    [CmdletBinding()]
    param([string]$ServerName = $null)

    if (-not ('AttestItgc.NativeNetApi' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;

namespace AttestItgc {
    [StructLayout(LayoutKind.Sequential)]
    public struct USER_MODALS_INFO_0 {
        public uint MinPasswdLen;
        public uint MaxPasswdAge;
        public uint MinPasswdAge;
        public uint ForceLogoff;
        public uint PasswordHistLen;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct USER_MODALS_INFO_3 {
        public uint LockoutDuration;
        public uint LockoutObservationWindow;
        public uint LockoutThreshold;
    }

    public static class NativeNetApi {
        public const uint TIMEQ_FOREVER = 0xFFFFFFFF;

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        public static extern int NetUserModalsGet(string servername, int level, out IntPtr bufptr);

        [DllImport("netapi32.dll")]
        public static extern int NetApiBufferFree(IntPtr buffer);
    }
}
'@
    }

    $buf0 = [IntPtr]::Zero
    $buf3 = [IntPtr]::Zero
    try {
        $rc0 = [AttestItgc.NativeNetApi]::NetUserModalsGet($ServerName, 0, [ref]$buf0)
        if ($rc0 -ne 0) {
            throw "NetUserModalsGet(level=0) failed with Win32 error $rc0"
        }
        $info0 = [System.Runtime.InteropServices.Marshal]::PtrToStructure($buf0, [type][AttestItgc.USER_MODALS_INFO_0])

        $rc3 = [AttestItgc.NativeNetApi]::NetUserModalsGet($ServerName, 3, [ref]$buf3)
        if ($rc3 -ne 0) {
            throw "NetUserModalsGet(level=3) failed with Win32 error $rc3"
        }
        $info3 = [System.Runtime.InteropServices.Marshal]::PtrToStructure($buf3, [type][AttestItgc.USER_MODALS_INFO_3])
    }
    finally {
        if ($buf0 -ne [IntPtr]::Zero) { [void][AttestItgc.NativeNetApi]::NetApiBufferFree($buf0) }
        if ($buf3 -ne [IntPtr]::Zero) { [void][AttestItgc.NativeNetApi]::NetApiBufferFree($buf3) }
    }

    $forever = [AttestItgc.NativeNetApi]::TIMEQ_FOREVER

    return [PSCustomObject]@{
        HostName                  = if ([string]::IsNullOrWhiteSpace($ServerName)) { $env:COMPUTERNAME } else { $ServerName }
        MinPasswordLength         = [int]$info0.MinPasswdLen
        PasswordHistoryCount      = [int]$info0.PasswordHistLen
        MaxPasswordAgeDays        = if ($info0.MaxPasswdAge -eq $forever) { $null } else { [math]::Round($info0.MaxPasswdAge / 86400.0, 2) }
        MinPasswordAgeDays        = [math]::Round($info0.MinPasswdAge / 86400.0, 2)
        ForceLogoffMinutes        = if ($info0.ForceLogoff -eq $forever) { $null } else { [math]::Round($info0.ForceLogoff / 60.0, 2) }
        LockoutThreshold          = [int]$info3.LockoutThreshold
        LockoutDurationMinutes    = if ($info3.LockoutDuration -eq $forever) { $null } else { [math]::Round($info3.LockoutDuration / 60.0, 2) }
        LockoutObservationMinutes = [math]::Round($info3.LockoutObservationWindow / 60.0, 2)
    }
}

function Parse-OptionalUtc {
    param([AllowNull()][string]$Text)

    if ([string]::IsNullOrWhiteSpace($Text) -or $Text.Trim() -ieq 'unavailable') {
        return $null
    }

    [DateTimeOffset]$parsed = [DateTimeOffset]::MinValue
    if ([DateTimeOffset]::TryParse($Text.Trim(), [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::AssumeUniversal, [ref]$parsed)) {
        return $parsed.ToUniversalTime()
    }
    return $null
}

function New-ExceptionRecord {
    param(
        [string]$Severity,
        [string]$Source,
        [string]$Rule,
        [string]$Subject,
        [string]$Detail
    )

    return [PSCustomObject]@{
        Severity = $Severity
        Source   = $Source
        Rule     = $Rule
        Subject  = $Subject
        Detail   = $Detail
        Status   = 'Open'
        Owner    = ''
        Notes    = ''
    }
}

function Get-BundleExceptions {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BundlePath,
        [int]$MinPasswordLength = 12,
        [int]$MaxPasswordAgeDays = 90,
        [int]$InactivityDays = 90,
        [string[]]$AllowedLocalAdmins = @('*-500', '*-512')
    )

    $manifestPath = Join-Path -Path $BundlePath -ChildPath 'manifest.json'
    if (-not (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        throw "manifest.json not found in $BundlePath"
    }

    $manifest = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    $asOfUtc = Parse-OptionalUtc -Text ([string]$manifest.collected_at_utc_end)
    if ($null -eq $asOfUtc) { $asOfUtc = [DateTimeOffset]::UtcNow }

    $exceptions = [System.Collections.Generic.List[object]]::new()
    $artDir = Join-Path -Path $BundlePath -ChildPath 'artifacts'

    $localPolicyCsv = Join-Path -Path $artDir -ChildPath 'local-password-policy.csv'
    if (Test-Path -LiteralPath $localPolicyCsv -PathType Leaf) {
        foreach ($pol in (Import-Csv -LiteralPath $localPolicyCsv)) {
            $minLen = [int]$pol.MinPasswordLength
            if ($minLen -lt $MinPasswordLength) {
                $exceptions.Add((New-ExceptionRecord 'High' 'Local password policy' 'Minimum password length' $pol.HostName "Minimum length is $minLen (baseline: $MinPasswordLength)."))
            }
            if ([int]$pol.LockoutThreshold -eq 0) {
                $exceptions.Add((New-ExceptionRecord 'Medium' 'Local password policy' 'Account lockout disabled' $pol.HostName 'Lockout threshold is 0.'))
            }
            if ([string]::IsNullOrWhiteSpace($pol.MaxPasswordAgeDays) -or [double]$pol.MaxPasswordAgeDays -gt $MaxPasswordAgeDays) {
                $ageLabel = if ([string]::IsNullOrWhiteSpace($pol.MaxPasswordAgeDays)) { 'never expires' } else { "$($pol.MaxPasswordAgeDays) days" }
                $exceptions.Add((New-ExceptionRecord 'Low' 'Local password policy' 'Maximum password age' $pol.HostName "Max age is $ageLabel (baseline: $MaxPasswordAgeDays days)."))
            }
        }
    }

    $adPolicyCsv = Join-Path -Path $artDir -ChildPath 'ad-password-policy.csv'
    if (Test-Path -LiteralPath $adPolicyCsv -PathType Leaf) {
        foreach ($pol in (Import-Csv -LiteralPath $adPolicyCsv)) {
            if ([int]$pol.MinPasswordLength -lt $MinPasswordLength) {
                $exceptions.Add((New-ExceptionRecord 'High' 'AD password policy' 'Minimum password length' $pol.PolicyName "Minimum length is $($pol.MinPasswordLength) (baseline: $MinPasswordLength)."))
            }
            if ($pol.ComplexityEnabled -ieq 'false') {
                $exceptions.Add((New-ExceptionRecord 'High' 'AD password policy' 'Password complexity disabled' $pol.PolicyName 'Password complexity requirement is disabled.'))
            }
            if ($pol.ReversibleEncryptionStored -ieq 'true') {
                $exceptions.Add((New-ExceptionRecord 'High' 'AD password policy' 'Reversible encryption enabled' $pol.PolicyName 'Policy allows reversible encryption.'))
            }
            if ([int]$pol.LockoutThreshold -eq 0) {
                $exceptions.Add((New-ExceptionRecord 'Medium' 'AD password policy' 'Account lockout disabled' $pol.PolicyName 'Lockout threshold is 0.'))
            }
        }
    }

    $localUsersCsv = Join-Path -Path $artDir -ChildPath 'local-users.csv'
    $localUsersRows = @(if (Test-Path -LiteralPath $localUsersCsv -PathType Leaf) { Import-Csv -LiteralPath $localUsersCsv })
    $adUsersCsv = Join-Path -Path $artDir -ChildPath 'ad-users.csv'
    $adUsersRows = @(if (Test-Path -LiteralPath $adUsersCsv -PathType Leaf) { Import-Csv -LiteralPath $adUsersCsv })

    # Derive machine and AD domain SID prefixes so *-500 and *-512 cannot be spoofed by another authority.
    $localDomainSidPrefix = ''
    foreach ($lu in $localUsersRows) {
        if ($lu.Sid -match '^(S-1-5-21-\d+-\d+-\d+-)\d+$') {
            $localDomainSidPrefix = $Matches[1]
            break
        }
    }
    $adDomainSidPrefixes = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    foreach ($au in $adUsersRows) {
        if ($au.ObjectSid -match '^(S-1-5-21-\d+-\d+-\d+-)\d+$') {
            [void]$adDomainSidPrefixes.Add($Matches[1])
        }
    }

    $localAdminsCsv = Join-Path -Path $artDir -ChildPath 'local-administrators.csv'
    if (Test-Path -LiteralPath $localAdminsCsv -PathType Leaf) {
        foreach ($adm in (Import-Csv -LiteralPath $localAdminsCsv)) {
            if ($adm.IsOrphanedSid -ieq 'true') {
                $exceptions.Add((New-ExceptionRecord 'High' 'Local administrators' 'Orphaned SID' $adm.PrincipalSid "Unresolved SID in $($adm.HostName)\$($adm.GroupName)."))
                continue
            }

            $pName = [string]$adm.PrincipalName
            $pSid = [string]$adm.PrincipalSid
            $hostPrefix = "$($adm.HostName)\"
            $isLocalPrincipal = $pName.StartsWith($hostPrefix, [System.StringComparison]::OrdinalIgnoreCase)

            $matchedBaseline = $false
            foreach ($rawAllowed in $AllowedLocalAdmins) {
                if ([string]::IsNullOrWhiteSpace($rawAllowed)) { continue }
                $allowed = $rawAllowed.Trim()

                if ($allowed -match '^S-1-') {
                    if ($pSid -ieq $allowed) { $matchedBaseline = $true; break }
                }
                elseif ($allowed -ieq '*-500') {
                    $sidOk = $pSid.EndsWith('-500', [System.StringComparison]::Ordinal) -and
                        (-not $localDomainSidPrefix -or $pSid.StartsWith($localDomainSidPrefix, [System.StringComparison]::OrdinalIgnoreCase))
                    if ($isLocalPrincipal -and $sidOk) { $matchedBaseline = $true; break }
                }
                elseif ($allowed -ieq '*-512') {
                    $sidPrefixOk = ($adDomainSidPrefixes.Count -eq 0) -or (
                        ($pSid -match '^(S-1-5-21-\d+-\d+-\d+-)512$') -and $adDomainSidPrefixes.Contains($Matches[1])
                    )
                    if ((-not $isLocalPrincipal) -and $pSid.EndsWith('-512', [System.StringComparison]::Ordinal) -and ($adm.MemberClass -ine 'User') -and $sidPrefixOk) {
                        $matchedBaseline = $true
                        break
                    }
                }
                elseif ($pName -ieq $allowed) {
                    $matchedBaseline = $true
                    break
                }
            }
            if (-not $matchedBaseline) {
                $exceptions.Add((New-ExceptionRecord 'Medium' 'Local administrators' 'Unexpected administrator' $adm.PrincipalName "Not in allowed baseline for $($adm.HostName)\$($adm.GroupName)."))
            }
        }
    }

    foreach ($usr in $localUsersRows) {
        if ($usr.IsEnabled -ine 'true') { continue }

        if ($usr.PasswordRequired -ieq 'false') {
            $exceptions.Add((New-ExceptionRecord 'High' 'Local users' 'Password not required' "$($usr.HostName)\$($usr.AccountName)" 'Enabled local account does not require a password.'))
        }
        if ([string]::IsNullOrWhiteSpace($usr.PasswordExpiresUtc)) {
            $exceptions.Add((New-ExceptionRecord 'Low' 'Local users' 'Password never expires' "$($usr.HostName)\$($usr.AccountName)" 'Enabled local account has no password expiration date.'))
        }
        $lastLogon = Parse-OptionalUtc -Text $usr.LastLogonUtc
        if ($null -ne $lastLogon) {
            $daysInactive = [math]::Round(($asOfUtc - $lastLogon).TotalDays, 0)
            if ($daysInactive -gt $InactivityDays) {
                $exceptions.Add((New-ExceptionRecord 'Medium' 'Local users' 'Dormant account' "$($usr.HostName)\$($usr.AccountName)" "Last logon was $daysInactive days before snapshot (threshold: $InactivityDays days)."))
            }
        }
        else {
            $createdProp = $usr.PSObject.Properties['WhenCreatedUtc']
            $fallbackDate = if ($null -ne $createdProp) { Parse-OptionalUtc -Text ([string]$createdProp.Value) } else { $null }
            $fallbackLabel = 'created'
            if ($null -eq $fallbackDate) {
                $fallbackDate = Parse-OptionalUtc -Text $usr.PasswordLastSetUtc
                $fallbackLabel = 'password last set'
            }

            if ($null -ne $fallbackDate) {
                $daysAge = [math]::Round(($asOfUtc - $fallbackDate).TotalDays, 0)
                if ($daysAge -gt $InactivityDays) {
                    $exceptions.Add((New-ExceptionRecord 'Medium' 'Local users' 'Dormant account' "$($usr.HostName)\$($usr.AccountName)" "Never logged on; $fallbackLabel $daysAge days before snapshot (threshold: $InactivityDays days)."))
                }
            }
            else {
                $exceptions.Add((New-ExceptionRecord 'Medium' 'Local users' 'Dormant account' "$($usr.HostName)\$($usr.AccountName)" 'Never logged on; no logon or creation timestamp recorded.'))
            }
        }
    }

    foreach ($usr in $adUsersRows) {
        if ($usr.IsEnabled -ine 'true') { continue }

        if ($usr.PasswordNotRequired -ieq 'true') {
            $exceptions.Add((New-ExceptionRecord 'High' 'Active Directory' 'Password not required' $usr.SamAccountName 'PASSWD_NOTREQD flag set on enabled account.'))
        }
        if ($usr.DoesNotRequirePreAuth -ieq 'true') {
            $exceptions.Add((New-ExceptionRecord 'High' 'Active Directory' 'Kerberos pre-auth disabled' $usr.SamAccountName 'Account does not require Kerberos pre-authentication.'))
        }
        if ($usr.TrustedForDelegation -ieq 'true') {
            $exceptions.Add((New-ExceptionRecord 'High' 'Active Directory' 'Unconstrained delegation' $usr.SamAccountName 'TRUSTED_FOR_DELEGATION flag set.'))
        }
        if ($usr.PasswordNeverExpires -ieq 'true' -and ($usr.DistinguishedName -notmatch 'OU=Service Accounts')) {
            $exceptions.Add((New-ExceptionRecord 'Medium' 'Active Directory' 'Password never expires' $usr.SamAccountName 'Non-service account set to non-expiring password.'))
        }
        $logonInfo = Resolve-AdRowLastLogon -Row $usr
        if ($null -ne $logonInfo.Timestamp) {
            $daysInactive = [math]::Round(($asOfUtc - $logonInfo.Timestamp).TotalDays, 0)
            if ($daysInactive -gt $InactivityDays) {
                $label = if ($logonInfo.IsExact) { 'Last logon' } else { 'Last logon timestamp' }
                $exceptions.Add((New-ExceptionRecord 'Medium' 'Active Directory' 'Dormant account' $usr.SamAccountName "$label was $daysInactive days before snapshot."))
            }
        }
        else {
            $fallbackDate = Parse-OptionalUtc -Text $usr.WhenCreatedUtc
            $fallbackLabel = 'created'
            if ($null -eq $fallbackDate) {
                $fallbackDate = Parse-OptionalUtc -Text $usr.PasswordLastSetUtc
                $fallbackLabel = 'password last set'
            }

            if ($null -ne $fallbackDate) {
                $daysAge = [math]::Round(($asOfUtc - $fallbackDate).TotalDays, 0)
                if ($daysAge -gt $InactivityDays) {
                    $exceptions.Add((New-ExceptionRecord 'Medium' 'Active Directory' 'Dormant account' $usr.SamAccountName "Never logged on; $fallbackLabel $daysAge days before snapshot (threshold: $InactivityDays days)."))
                }
            }
            else {
                $exceptions.Add((New-ExceptionRecord 'Medium' 'Active Directory' 'Dormant account' $usr.SamAccountName 'Never logged on; no logon or creation timestamp recorded.'))
            }
        }
    }

    if ($manifest.controls.PSObject.Properties['SECURITY_EVENTS']) {
        $secMeta = $manifest.controls.SECURITY_EVENTS
        if ($secMeta.status -eq 'PARTIAL_LOG_COVERAGE') {
            $exceptions.Add((New-ExceptionRecord 'Medium' 'Security log' 'Incomplete log retention' $manifest.collector_host ([string]$secMeta.detail)))
        }
    }

    $secEventsCsv = Join-Path -Path $artDir -ChildPath 'security-change-events.csv'
    if (Test-Path -LiteralPath $secEventsCsv -PathType Leaf) {
        foreach ($evt in (Import-Csv -LiteralPath $secEventsCsv)) {
            if ([int]$evt.EventId -eq 1102) {
                $exceptions.Add((New-ExceptionRecord 'High' 'Security log' 'Audit log cleared (1102)' $evt.ActorAccount "Security log cleared on $($evt.HostName) at $($evt.EventTimeUtc)."))
            }
        }
    }

    $rank = @{ High = 1; Medium = 2; Low = 3 }
    return @($exceptions | Sort-Object -Property @{ Expression = { $rank[$_.Severity] } }, Source, Subject)
}

function Get-RowField {
    param([object]$Row, [string[]]$CandidateNames)
    foreach ($name in $CandidateNames) {
        $prop = $Row.PSObject.Properties[$name]
        if ($null -ne $prop -and -not [string]::IsNullOrWhiteSpace([string]$prop.Value)) {
            return ([string]$prop.Value).Trim()
        }
    }
    return ''
}

function Resolve-AdRowLastLogon {
    param([object]$Row)

    $exactProp = $Row.PSObject.Properties['ExactLastLogonUtc']
    $srcProp = $Row.PSObject.Properties['LastLogonSource']
    $src = if ($null -ne $srcProp) { [string]$srcProp.Value } else { '' }

    if ($null -ne $exactProp) {
        $exactText = [string]$exactProp.Value
        $exactDt = Parse-OptionalUtc -Text $exactText
        if ($null -ne $exactDt) {
            return [PSCustomObject]@{
                Timestamp = $exactDt
                Text      = $exactText
                IsExact   = ($src -ieq 'lastLogon')
            }
        }
    }

    $repText = if ($Row.PSObject.Properties['LastLogonTimestampUtc']) { [string]$Row.LastLogonTimestampUtc } else { 'unavailable' }
    return [PSCustomObject]@{
        Timestamp = Parse-OptionalUtc -Text $repText
        Text      = $repText
        IsExact   = $false
    }
}

function Test-TerminatedUsers {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BundlePath,
        [Parameter(Mandatory)][string]$TerminationCsvPath,
        [int]$SlaHours = 24
    )

    if (-not (Test-Path -LiteralPath $TerminationCsvPath -PathType Leaf)) {
        throw "Termination list CSV not found: $TerminationCsvPath"
    }

    $manifestPath = Join-Path -Path $BundlePath -ChildPath 'manifest.json'
    $manifest = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8) | ConvertFrom-Json
    $asOfUtc = Parse-OptionalUtc -Text ([string]$manifest.collected_at_utc_end)
    if ($null -eq $asOfUtc) { $asOfUtc = [DateTimeOffset]::UtcNow }

    $departedRows = @(Import-Csv -LiteralPath $TerminationCsvPath)
    $adUsersCsv = Join-Path -Path $BundlePath -ChildPath 'artifacts\ad-users.csv'
    $adUsers = @(if (Test-Path -LiteralPath $adUsersCsv -PathType Leaf) { Import-Csv -LiteralPath $adUsersCsv })
    $localUsersCsv = Join-Path -Path $BundlePath -ChildPath 'artifacts\local-users.csv'
    $localUsers = @(if (Test-Path -LiteralPath $localUsersCsv -PathType Leaf) { Import-Csv -LiteralPath $localUsersCsv })

    $findings = [System.Collections.Generic.List[object]]::new()

    foreach ($rec in $departedRows) {
        $uid = Get-RowField -Row $rec -CandidateNames @('UserId', 'EmployeeId', 'MemberId', 'Id')
        $uidKey = $uid.ToLowerInvariant()
        $fullName = Get-RowField -Row $rec -CandidateNames @('FullName', 'Name', 'DisplayName')
        $email = (Get-RowField -Row $rec -CandidateNames @('Email', 'WorkEmail', 'UserPrincipalName')).ToLowerInvariant()
        $emailPrefix = if ($email -and $email.Contains('@')) { ($email -split '@')[0] } else { '' }
        $acctHint = (Get-RowField -Row $rec -CandidateNames @('AccountName', 'SamAccountName', 'Username')).ToLowerInvariant()
        $depUtc = Parse-OptionalUtc -Text (Get-RowField -Row $rec -CandidateNames @('DepartureDateUtc', 'TerminationDateUtc', 'DepartureDate', 'EndDate'))
        $retUtc = Parse-OptionalUtc -Text (Get-RowField -Row $rec -CandidateNames @('ReturnDateUtc', 'RehireDateUtc', 'ReturnDate'))
        $isReturned = ($null -ne $retUtc -and $null -ne $depUtc -and $retUtc -gt $depUtc)

        $rowMatched = $false
        $matchedAdSams = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

        if ($adUsers.Count -gt 0) {
            $seenSids = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            $adMatches = [System.Collections.Generic.List[object]]::new()

            if ($uidKey) {
                foreach ($u in $adUsers) {
                    if ($u.EmployeeId -and $u.EmployeeId.Trim().ToLowerInvariant() -eq $uidKey) {
                        $key = if ($u.ObjectSid) { $u.ObjectSid } else { $u.SamAccountName }
                        if ($seenSids.Add($key)) { $adMatches.Add($u) }
                    }
                }
            }
            if ($email) {
                foreach ($u in $adUsers) {
                    $mailMatch = ($u.Mail -and $u.Mail.Trim().ToLowerInvariant() -eq $email) -or
                        ($u.UserPrincipalName -and $u.UserPrincipalName.Trim().ToLowerInvariant() -eq $email)
                    if ($mailMatch) {
                        $key = if ($u.ObjectSid) { $u.ObjectSid } else { $u.SamAccountName }
                        if ($seenSids.Add($key)) { $adMatches.Add($u) }
                    }
                }
            }
            if ($acctHint) {
                foreach ($u in $adUsers) {
                    if ($u.SamAccountName -and $u.SamAccountName.Trim().ToLowerInvariant() -eq $acctHint) {
                        $key = if ($u.ObjectSid) { $u.ObjectSid } else { $u.SamAccountName }
                        if ($seenSids.Add($key)) { $adMatches.Add($u) }
                    }
                }
            }

            foreach ($ad in $adMatches) {
                $rowMatched = $true
                if ($ad.SamAccountName) { [void]$matchedAdSams.Add($ad.SamAccountName.Trim()) }
                $enabled = ($ad.IsEnabled -ieq 'true')
                $logonInfo = Resolve-AdRowLastLogon -Row $ad
                $skewDays = if ($logonInfo.IsExact) { 0 } else { 14 }
                $status = if ($isReturned) { 'Rehired (excluded)' }
                          elseif ($null -eq $depUtc) { 'Missing termination date' }
                          elseif ($enabled -and $asOfUtc -gt $depUtc.AddHours($SlaHours)) { 'Active after termination' }
                          elseif ($enabled) { 'Active (within grace period)' }
                          elseif ($null -ne $logonInfo.Timestamp -and $logonInfo.Timestamp -gt $depUtc.AddDays($skewDays)) { 'Post-termination logon' }
                          else { 'Disabled' }

                $findings.Add([PSCustomObject]@{
                    UserId         = $uid
                    FullName       = $fullName
                    Account        = $ad.SamAccountName
                    MatchSource    = 'Directory'
                    TerminationUtc = if ($null -ne $depUtc) { $depUtc.ToString('yyyy-MM-dd') } else { '' }
                    IsEnabled      = $enabled
                    LastLogon      = $logonInfo.Text
                    Result         = $status
                })
            }
        }

        if ($localUsers.Count -gt 0) {
            foreach ($lu in $localUsers) {
                $acctLower = ([string]$lu.AccountName).Trim().ToLowerInvariant()
                if (-not $acctLower) { continue }

                $localMatch = ($emailPrefix -and ($acctLower -eq $emailPrefix -or $acctLower -eq ($emailPrefix -replace '\.', ''))) -or
                    ($acctHint -and $acctLower -eq $acctHint) -or
                    ($uidKey -and $acctLower -eq $uidKey) -or
                    $matchedAdSams.Contains($acctLower)

                if (-not $localMatch) { continue }

                $rowMatched = $true
                $enabled = ($lu.IsEnabled -ieq 'true')
                $lastLogon = Parse-OptionalUtc -Text $lu.LastLogonUtc
                $status = if ($isReturned) { 'Rehired (excluded)' }
                          elseif ($null -eq $depUtc) { 'Missing termination date' }
                          elseif ($enabled -and $asOfUtc -gt $depUtc.AddHours($SlaHours)) { 'Active after termination' }
                          elseif ($enabled) { 'Active (within grace period)' }
                          elseif ($null -ne $lastLogon -and $lastLogon -gt $depUtc) { 'Post-termination logon' }
                          else { 'Disabled' }

                $findings.Add([PSCustomObject]@{
                    UserId         = $uid
                    FullName       = $fullName
                    Account        = "$($lu.HostName)\$($lu.AccountName)"
                    MatchSource    = 'Local user'
                    TerminationUtc = if ($null -ne $depUtc) { $depUtc.ToString('yyyy-MM-dd') } else { '' }
                    IsEnabled      = $enabled
                    LastLogon      = $lu.LastLogonUtc
                    Result         = $status
                })
            }
        }

        if (-not $rowMatched) {
            $findings.Add([PSCustomObject]@{
                UserId         = $uid
                FullName       = $fullName
                Account        = ''
                MatchSource    = 'None'
                TerminationUtc = if ($null -ne $depUtc) { $depUtc.ToString('yyyy-MM-dd') } else { '' }
                IsEnabled      = $null
                LastLogon      = ''
                Result         = 'No match found'
            })
        }
    }

    return @($findings | Sort-Object -Property Result, FullName, Account)
}

function Export-UserAccessReview {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$BundlePath,
        [Parameter(Mandatory)][string]$OutputCsvPath
    )

    $artDir = Join-Path -Path $BundlePath -ChildPath 'artifacts'
    $rows = [System.Collections.Generic.List[object]]::new()

    $adUsersBySid = @{}
    $adUsersCsv = Join-Path -Path $artDir -ChildPath 'ad-users.csv'
    if (Test-Path -LiteralPath $adUsersCsv -PathType Leaf) {
        foreach ($u in (Import-Csv -LiteralPath $adUsersCsv)) {
            if ($u.ObjectSid) { $adUsersBySid[$u.ObjectSid] = $u }
        }
    }

    $adPrivCsv = Join-Path -Path $artDir -ChildPath 'ad-privileged-members.csv'
    if (Test-Path -LiteralPath $adPrivCsv -PathType Leaf) {
        foreach ($pm in (Import-Csv -LiteralPath $adPrivCsv)) {
            $uInfo = if ($pm.MemberSid -and $adUsersBySid.ContainsKey($pm.MemberSid)) { $adUsersBySid[$pm.MemberSid] } else { $null }
            $membership = if ($pm.IsForeignSecurityPrincipal -ieq 'true') { 'Foreign Security Principal' }
                          elseif ($pm.IsDirectMember -ieq 'true') { 'Direct' }
                          else { 'Nested' }

            $rows.Add([PSCustomObject]@{
                Source         = 'Active Directory'
                Scope          = $pm.PrivilegedGroup
                Account        = if ($pm.MemberSamAccountName) { $pm.MemberSamAccountName } else { $pm.MemberSid }
                DisplayName    = if ($uInfo) { $uInfo.DisplayName } else { '' }
                Department     = if ($uInfo) { $uInfo.Department } else { '' }
                IsEnabled      = $pm.IsEnabled
                MembershipType = $membership
                LastLogonUtc   = if ($uInfo) { (Resolve-AdRowLastLogon -Row $uInfo).Text } else { 'unavailable' }
                Reviewer       = ''
                Decision       = ''
                ReviewDate     = ''
                Comments       = ''
            })
        }
    }

    $localUsersBySid = @{}
    $localUsersCsv = Join-Path -Path $artDir -ChildPath 'local-users.csv'
    if (Test-Path -LiteralPath $localUsersCsv -PathType Leaf) {
        foreach ($lu in (Import-Csv -LiteralPath $localUsersCsv)) {
            if ($lu.Sid) { $localUsersBySid[$lu.Sid] = $lu }
        }
    }

    $localAdminsCsv = Join-Path -Path $artDir -ChildPath 'local-administrators.csv'
    if (Test-Path -LiteralPath $localAdminsCsv -PathType Leaf) {
        foreach ($la in (Import-Csv -LiteralPath $localAdminsCsv)) {
            $luInfo = if ($la.PrincipalSid -and $localUsersBySid.ContainsKey($la.PrincipalSid)) { $localUsersBySid[$la.PrincipalSid] } else { $null }
            $membership = if ($la.IsOrphanedSid -ieq 'true') { 'Orphaned SID' } else { 'Direct' }

            $rows.Add([PSCustomObject]@{
                Source         = 'Local host'
                Scope          = "$($la.HostName)\$($la.GroupName)"
                Account        = $la.PrincipalName
                DisplayName    = ''
                Department     = ''
                IsEnabled      = if ($luInfo) { $luInfo.IsEnabled } else { '' }
                MembershipType = $membership
                LastLogonUtc   = if ($luInfo) { $luInfo.LastLogonUtc } else { 'unavailable' }
                Reviewer       = ''
                Decision       = ''
                ReviewDate     = ''
                Comments       = ''
            })
        }
    }

    $columns = @(
        'Source', 'Scope', 'Account', 'DisplayName', 'Department',
        'IsEnabled', 'MembershipType', 'LastLogonUtc',
        'Reviewer', 'Decision', 'ReviewDate', 'Comments'
    )

    return Export-DeterministicCsv -LiteralPath $OutputCsvPath -Columns $columns -Rows $rows.ToArray() -Overwrite
}

Export-ModuleMember -Function @(
    'Get-UtcTimestamp'
    'Get-Sha256HexFromBytes'
    'Get-Sha256HexFromFile'
    'Get-CanonicalChainHash'
    'New-AuditTrailSession'
    'Write-AuditTrailEntry'
    'Write-Utf8NoBom'
    'Export-DeterministicCsv'
    'ConvertFrom-AdFileTime'
    'ConvertFrom-UacFlags'
    'Get-RelativeBundlePath'
    'Get-Win32PasswordModals'
    'Get-BundleExceptions'
    'Test-TerminatedUsers'
    'Export-UserAccessReview'
)
