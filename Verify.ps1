#Requires -Version 5.1
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$BundlePath,

    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$ExpectedManifestSha256,

    [ValidatePattern('^[0-9a-fA-F]{64}$')]
    [string]$ExpectedSumsSha256,

    [string]$ReportPath,

    [switch]$SetExitCode,

    [switch]$SummaryOnly
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

trap {
    if (-not $SummaryOnly) { break }
    $msg = ($_.Exception.Message -replace "[\r\n]+", ' ').Trim()
    if ($msg.Length -gt 750) { $msg = $msg.Substring(0, 747) + '...' }
    [ordered]@{
        verdict    = 'ERROR'
        exitCode   = 2
        bundlePath = $BundlePath
        error      = $msg
    } | ConvertTo-Json -Compress
    exit 2
}

if ($SummaryOnly) {
    $ProgressPreference = 'SilentlyContinue'
}

$corePath = Join-Path -Path $PSScriptRoot -ChildPath 'src\Core.psm1'
Import-Module -Name $corePath -Force

$bundleRoot = [System.IO.Path]::GetFullPath($BundlePath)
if (-not (Test-Path -LiteralPath $bundleRoot -PathType Container)) {
    throw "Evidence bundle directory not found: $bundleRoot"
}

if ($ReportPath) {
    $resolvedReport = [System.IO.Path]::GetFullPath($ReportPath)
    $rootPrefix = $bundleRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if ($resolvedReport.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        throw "ReportPath must be outside the evidence bundle directory to preserve bundle immutability."
    }
}

$findings = [System.Collections.Generic.List[object]]::new()
$fileChecks = [System.Collections.Generic.List[object]]::new()

function Add-Finding {
    param([string]$Category, [string]$Path, [string]$Message)

    $findings.Add([PSCustomObject]@{
        Category = $Category
        Path     = $Path
        Message  = $Message
        Notes    = ''
    })
}

function Resolve-SafeBundleChild {
    param([string]$RelativePath)

    if ([string]::IsNullOrWhiteSpace($RelativePath) -or
        [System.IO.Path]::IsPathRooted($RelativePath) -or
        $RelativePath -match '(^|[\\/])\.\.([\\/]|$)') {
        return $null
    }

    $candidate = [System.IO.Path]::GetFullPath((Join-Path -Path $bundleRoot -ChildPath ($RelativePath -replace '/', '\')))
    $rootPrefix = $bundleRoot.TrimEnd('\', '/') + [System.IO.Path]::DirectorySeparatorChar
    if (-not $candidate.StartsWith($rootPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
        return $null
    }

    return $candidate
}

$manifestPath = Join-Path -Path $bundleRoot -ChildPath 'manifest.json'
$sumsPath = Join-Path -Path $bundleRoot -ChildPath 'SHA256SUMS.txt'
$auditLogPath = Join-Path -Path $bundleRoot -ChildPath 'audit-trail.jsonl'

foreach ($required in @('manifest.json', 'audit-trail.jsonl', 'SHA256SUMS.txt')) {
    $full = Join-Path -Path $bundleRoot -ChildPath $required
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        Add-Finding -Category 'MISSING_CORE_FILE' -Path $required -Message 'Required bundle file is missing.'
    }
}

$manifest = $null
$manifestSha256 = ''
$sumsSha256 = ''
$chainEntriesVerified = 0
$chainHeadVerified = ''
$expectedPaths = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
[void]$expectedPaths.Add('manifest.json')
[void]$expectedPaths.Add('audit-trail.jsonl')
[void]$expectedPaths.Add('SHA256SUMS.txt')

if (Test-Path -LiteralPath $manifestPath -PathType Leaf) {
    $manifestSha256 = Get-Sha256HexFromFile -LiteralPath $manifestPath
    if ($ExpectedManifestSha256 -and ($manifestSha256 -ne $ExpectedManifestSha256.ToLowerInvariant())) {
        Add-Finding -Category 'ROOT_ANCHOR_MISMATCH' -Path 'manifest.json' `
            -Message "Expected manifest SHA-256 '$($ExpectedManifestSha256.ToLowerInvariant())', computed '$manifestSha256'."
    }

    $manifestRaw = [System.IO.File]::ReadAllText($manifestPath, [System.Text.Encoding]::UTF8)
    $manifest = $manifestRaw | ConvertFrom-Json
}

if (Test-Path -LiteralPath $sumsPath -PathType Leaf) {
    $sumsSha256 = Get-Sha256HexFromFile -LiteralPath $sumsPath
    if ($ExpectedSumsSha256 -and ($sumsSha256 -ne $ExpectedSumsSha256.ToLowerInvariant())) {
        Add-Finding -Category 'ROOT_ANCHOR_MISMATCH' -Path 'SHA256SUMS.txt' `
            -Message "Expected SHA256SUMS.txt SHA-256 '$($ExpectedSumsSha256.ToLowerInvariant())', computed '$sumsSha256'."
    }
}

$manifestHashByPath = @{}
if ($null -ne $manifest) {
    foreach ($art in @($manifest.artifacts)) {
        $rel = [string]$art.path
        [void]$expectedPaths.Add($rel)
        $manifestHashByPath[$rel] = ([string]$art.sha256).ToLowerInvariant()

        $fullArtPath = Resolve-SafeBundleChild -RelativePath $rel
        if ($null -eq $fullArtPath) {
            Add-Finding -Category 'PATH_TRAVERSAL' -Path $rel -Message 'Artifact path escapes bundle root or is invalid.'
            continue
        }

        if (-not (Test-Path -LiteralPath $fullArtPath -PathType Leaf)) {
            Add-Finding -Category 'MISSING_ARTIFACT' -Path $rel -Message 'Artifact declared in manifest is missing on disk.'
            $fileChecks.Add([PSCustomObject]@{
                Path           = $rel
                ControlId      = [string]$art.control_id
                Status         = 'MISSING'
                ExpectedSha256 = [string]$art.sha256
                ActualSha256   = ''
                ExpectedBytes  = [int64]$art.size_bytes
                ActualBytes    = [int64]-1
            })
            continue
        }

        $fi = [System.IO.FileInfo]::new($fullArtPath)
        $actualHash = Get-Sha256HexFromFile -LiteralPath $fullArtPath
        $hashMatch = ($actualHash -eq ([string]$art.sha256).ToLowerInvariant())
        $sizeMatch = ($fi.Length -eq [int64]$art.size_bytes)

        if (-not $sizeMatch) {
            Add-Finding -Category 'SIZE_MISMATCH' -Path $rel -Message "Expected $($art.size_bytes) bytes, found $($fi.Length) bytes."
        }
        if (-not $hashMatch) {
            Add-Finding -Category 'SHA256_MISMATCH' -Path $rel -Message "Expected SHA-256 '$($art.sha256)', computed '$actualHash'."
        }

        $fileChecks.Add([PSCustomObject]@{
            Path           = $rel
            ControlId      = [string]$art.control_id
            Status         = if ($hashMatch -and $sizeMatch) { 'VERIFIED' } else { 'TAMPERED' }
            ExpectedSha256 = ([string]$art.sha256).ToLowerInvariant()
            ActualSha256   = $actualHash
            ExpectedBytes  = [int64]$art.size_bytes
            ActualBytes    = $fi.Length
        })
    }

    if (Test-Path -LiteralPath $auditLogPath -PathType Leaf) {
        $logInfo = [System.IO.FileInfo]::new($auditLogPath)
        $actualLogHash = Get-Sha256HexFromFile -LiteralPath $auditLogPath
        $expectedLogHash = ([string]$manifest.audit_log.sha256).ToLowerInvariant()
        $manifestHashByPath['audit-trail.jsonl'] = $expectedLogHash

        if ($logInfo.Length -ne [int64]$manifest.audit_log.size_bytes) {
            Add-Finding -Category 'AUDIT_LOG_SIZE_MISMATCH' -Path 'audit-trail.jsonl' `
                -Message "Expected $($manifest.audit_log.size_bytes) bytes, found $($logInfo.Length) bytes."
        }
        if ($actualLogHash -ne $expectedLogHash) {
            Add-Finding -Category 'AUDIT_LOG_SHA256_MISMATCH' -Path 'audit-trail.jsonl' `
                -Message "Expected SHA-256 '$expectedLogHash', computed '$actualLogHash'."
        }

        $rawLogLines = [System.IO.File]::ReadAllLines($auditLogPath, [System.Text.Encoding]::UTF8)
        $expectedPrevHash = '0' * 64
        $expectedSeq = 1
        $prevUtcTicks = [long]0
        $loggedArtifactHashes = @{}

        foreach ($line in $rawLogLines) {
            if ([string]::IsNullOrWhiteSpace($line)) {
                Add-Finding -Category 'AUDIT_CHAIN_MALFORMED' -Path 'audit-trail.jsonl' -Message "Blank line encountered at sequence $expectedSeq."
                continue
            }

            $entry = $null
            try {
                $entry = $line | ConvertFrom-Json
            }
            catch {
                Add-Finding -Category 'AUDIT_CHAIN_MALFORMED' -Path 'audit-trail.jsonl' -Message "Invalid JSON at sequence $expectedSeq."
                continue
            }

            if ([int]$entry.seq -ne $expectedSeq) {
                Add-Finding -Category 'AUDIT_CHAIN_SEQUENCE' -Path 'audit-trail.jsonl' `
                    -Message "Expected sequence $expectedSeq, found $($entry.seq)."
            }

            if ([string]$entry.prev_hash -ne $expectedPrevHash) {
                Add-Finding -Category 'AUDIT_CHAIN_LINK_BROKEN' -Path 'audit-trail.jsonl' `
                    -Message "Sequence $($entry.seq) prev_hash mismatch; chain continuity broken."
            }

            [DateTimeOffset]$parsedUtc = [DateTimeOffset]::MinValue
            $utcValid = ([string]$entry.timestamp_utc).EndsWith('Z', [System.StringComparison]::Ordinal) -and
                [DateTimeOffset]::TryParse(
                    [string]$entry.timestamp_utc,
                    [System.Globalization.CultureInfo]::InvariantCulture,
                    [System.Globalization.DateTimeStyles]::AssumeUniversal,
                    [ref]$parsedUtc
                )

            if (-not $utcValid) {
                Add-Finding -Category 'AUDIT_TIMESTAMP_INVALID' -Path 'audit-trail.jsonl' `
                    -Message "Sequence $($entry.seq) timestamp '$($entry.timestamp_utc)' is not valid UTC ISO-8601."
            }
            elseif ($parsedUtc.UtcTicks -lt $prevUtcTicks) {
                Add-Finding -Category 'AUDIT_CLOCK_ROLLBACK' -Path 'audit-trail.jsonl' `
                    -Message "Sequence $($entry.seq) timestamp '$($entry.timestamp_utc)' precedes previous entry."
            }
            else {
                $prevUtcTicks = $parsedUtc.UtcTicks
            }

            $recomputed = Get-CanonicalChainHash `
                -Sequence ([int]$entry.seq) `
                -TimestampUtc ([string]$entry.timestamp_utc) `
                -EventType ([string]$entry.event) `
                -ControlId ([string]$entry.control_id) `
                -Status ([string]$entry.status) `
                -HostName ([string]$entry.host) `
                -Operator ([string]$entry.operator) `
                -ProcessId ([int]$entry.pid) `
                -Detail ([string]$entry.detail) `
                -PreviousHash ([string]$entry.prev_hash)

            if ($recomputed -ne ([string]$entry.entry_hash).ToLowerInvariant()) {
                Add-Finding -Category 'AUDIT_CHAIN_HASH_MISMATCH' -Path 'audit-trail.jsonl' `
                    -Message "Sequence $($entry.seq) entry_hash mismatch (expected '$($entry.entry_hash)', recomputed '$recomputed')."
            }

            if ([string]$entry.event -eq 'ARTIFACT_RECORDED' -and ([string]$entry.detail -match 'Path=([^;]+);.*Sha256=([0-9a-fA-F]{64})')) {
                $loggedArtifactHashes[$Matches[1]] = $Matches[2].ToLowerInvariant()
            }

            $expectedPrevHash = ([string]$entry.entry_hash).ToLowerInvariant()
            $chainHeadVerified = $expectedPrevHash
            $chainEntriesVerified++
            $expectedSeq++
        }

        if ($chainEntriesVerified -ne [int]$manifest.audit_log.entry_count) {
            Add-Finding -Category 'AUDIT_CHAIN_COUNT_MISMATCH' -Path 'audit-trail.jsonl' `
                -Message "Manifest declares $($manifest.audit_log.entry_count) entries; file contains $chainEntriesVerified."
        }
        if ($chainHeadVerified -ne ([string]$manifest.audit_log.chain_head_hash).ToLowerInvariant()) {
            Add-Finding -Category 'AUDIT_CHAIN_HEAD_MISMATCH' -Path 'audit-trail.jsonl' `
                -Message "Manifest chain_head_hash '$($manifest.audit_log.chain_head_hash)' does not match log tip '$chainHeadVerified'."
        }

        foreach ($artPath in $loggedArtifactHashes.Keys) {
            if (-not $manifestHashByPath.ContainsKey($artPath)) {
                Add-Finding -Category 'MANIFEST_ARTIFACT_OMITTED' -Path $artPath `
                    -Message 'Artifact recorded in audit-trail.jsonl is absent from manifest.json.'
            }
            elseif ($manifestHashByPath[$artPath] -ne $loggedArtifactHashes[$artPath]) {
                Add-Finding -Category 'AUDIT_MANIFEST_DRIFT' -Path $artPath `
                    -Message 'SHA-256 in audit-trail.jsonl disagrees with manifest.json.'
            }
        }
    }
}

if (Test-Path -LiteralPath $sumsPath -PathType Leaf) {
    $sumsSeen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    $sumsLines = [System.IO.File]::ReadAllLines($sumsPath, [System.Text.Encoding]::UTF8)

    foreach ($line in $sumsLines) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }

        if ($line -notmatch '^([0-9a-fA-F]{64})  (.+)$') {
            Add-Finding -Category 'SHA256SUMS_MALFORMED' -Path 'SHA256SUMS.txt' -Message "Malformed checksum line: $line"
            continue
        }

        $declaredHash = $Matches[1].ToLowerInvariant()
        $relFile = $Matches[2]

        if (-not $sumsSeen.Add($relFile)) {
            Add-Finding -Category 'SHA256SUMS_DUPLICATE' -Path $relFile -Message 'Duplicate entry in SHA256SUMS.txt.'
            continue
        }

        $resolved = Resolve-SafeBundleChild -RelativePath $relFile
        if ($null -eq $resolved -or -not (Test-Path -LiteralPath $resolved -PathType Leaf)) {
            Add-Finding -Category 'SHA256SUMS_MISSING_TARGET' -Path $relFile -Message 'Target in SHA256SUMS.txt does not exist.'
            continue
        }

        $actualSumHash = Get-Sha256HexFromFile -LiteralPath $resolved
        if ($actualSumHash -ne $declaredHash) {
            Add-Finding -Category 'SHA256SUMS_MISMATCH' -Path $relFile `
                -Message "SHA256SUMS.txt declares '$declaredHash', computed '$actualSumHash'."
        }

        if ($relFile -eq 'manifest.json' -and $manifestSha256 -and ($declaredHash -ne $manifestSha256)) {
            Add-Finding -Category 'SHA256SUMS_MANIFEST_DRIFT' -Path 'manifest.json' -Message 'SHA256SUMS.txt disagrees with manifest.json digest.'
        }
        elseif ($manifestHashByPath.ContainsKey($relFile) -and ($declaredHash -ne $manifestHashByPath[$relFile])) {
            Add-Finding -Category 'SHA256SUMS_MANIFEST_DRIFT' -Path $relFile -Message 'SHA256SUMS.txt disagrees with manifest.json.'
        }
    }

    foreach ($expectedRel in $expectedPaths) {
        if ($expectedRel -eq 'SHA256SUMS.txt') { continue }
        if (-not $sumsSeen.Contains($expectedRel)) {
            Add-Finding -Category 'SHA256SUMS_INCOMPLETE' -Path $expectedRel -Message 'Expected bundle file omitted from SHA256SUMS.txt.'
        }
    }
}

foreach ($diskFile in (Get-ChildItem -LiteralPath $bundleRoot -File -Recurse)) {
    $relDisk = Get-RelativeBundlePath -BundleRoot $bundleRoot -FullPath $diskFile.FullName
    if (-not $expectedPaths.Contains($relDisk)) {
        Add-Finding -Category 'UNEXPECTED_FILE' -Path $relDisk `
            -Message "File exists inside evidence bundle but is absent from manifest.json ($($diskFile.Length) bytes)."
    }
}

$isIntact = ($findings.Count -eq 0)
$report = [ordered]@{
    verified_at_utc       = Get-UtcTimestamp
    bundle_path           = $bundleRoot
    bundle_id             = if ($null -ne $manifest) { [string]$manifest.bundle_id } else { '' }
    engagement_ref        = if ($null -ne $manifest) { [string]$manifest.engagement_ref } else { '' }
    integrity_status      = if ($isIntact) { 'VERIFIED' } else { 'FAILED' }
    is_intact             = $isIntact
    manifest_sha256       = $manifestSha256
    sums_file_sha256      = $sumsSha256
    audit_chain_entries   = $chainEntriesVerified
    audit_chain_head_hash = $chainHeadVerified
    artifact_count        = $fileChecks.Count
    finding_count         = $findings.Count
    findings              = @($findings)
    artifacts             = @($fileChecks)
}

if ($ReportPath) {
    $reportJson = ($report | ConvertTo-Json -Depth 6) -replace "`r`n", "`n"
    Write-Utf8NoBom -LiteralPath $ReportPath -Content ($reportJson + "`n")
}

if ($SummaryOnly) {
    $exitCode = if ($isIntact) { 0 } else { 1 }
    $categories = @($findings | Select-Object -ExpandProperty Category -Unique)
    $summary = [ordered]@{
        verdict        = if ($isIntact) { 'VERIFIED' } else { 'FAILED' }
        exitCode       = $exitCode
        findingCount   = $findings.Count
        categories     = $categories
        artifactCount  = $fileChecks.Count
        chainEntries   = $chainEntriesVerified
        manifestSha256 = $manifestSha256
        bundlePath     = $bundleRoot
    }

    # Keep stdout under 1,000 chars so RMM/CI output caps don't truncate the JSON.
    $line = $summary | ConvertTo-Json -Compress -Depth 4
    if ($line.Length -gt 999 -and $manifestSha256.Length -gt 16) {
        $summary.manifestSha256 = $manifestSha256.Substring(0, 16)
        $line = $summary | ConvertTo-Json -Compress -Depth 4
    }
    if ($line.Length -gt 999 -and $categories.Count -gt 3) {
        $summary.categories = @($categories | Select-Object -First 3)
        $line = $summary | ConvertTo-Json -Compress -Depth 4
    }
    if ($line.Length -gt 999) {
        $trim = $line.Length - 999 + 3
        $summary.bundlePath = if ($bundleRoot.Length -gt $trim) { '...' + $bundleRoot.Substring($trim) } else { [System.IO.Path]::GetFileName($bundleRoot) }
        $line = $summary | ConvertTo-Json -Compress -Depth 4
    }

    Write-Output $line
    exit $exitCode
}

$resultObj = [PSCustomObject]$report

if ($SetExitCode) {
    Write-Output $resultObj
    exit $(if ($isIntact) { 0 } else { 1 })
}

return $resultObj
