#Requires -Version 5.1
Set-StrictMode -Version Latest

BeforeAll {
    $script:RepoRoot = Split-Path -Path $PSScriptRoot -Parent
    $script:CorePath = Join-Path -Path $script:RepoRoot -ChildPath 'src\Core.psm1'
    $script:CollectorsPath = Join-Path -Path $script:RepoRoot -ChildPath 'src\Collectors.ps1'
    $script:CollectScript = Join-Path -Path $script:RepoRoot -ChildPath 'Attest.ps1'
    $script:VerifyScript = Join-Path -Path $script:RepoRoot -ChildPath 'Verify.ps1'

    Import-Module -Name $script:CorePath -Force
}

Describe 'Core Cryptography & Parsing' {
    It 'matches FIPS 180-4 SHA-256 test vectors' {
        $utf8 = New-Object System.Text.UTF8Encoding($false)
        (Get-Sha256HexFromBytes -Bytes ([byte[]]@())) | Should -Be 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855'
        (Get-Sha256HexFromBytes -Bytes $utf8.GetBytes('abc')) | Should -Be 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad'
        (Get-Sha256HexFromBytes -Bytes $utf8.GetBytes('abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq')) | Should -Be '248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1'
    }

    It 'converts AD FILETIME edge cases including COM IADsLargeInteger with negative LowPart' {
        (ConvertFrom-AdFileTime -FileTime $null) | Should -BeNullOrEmpty
        (ConvertFrom-AdFileTime -FileTime 0) | Should -BeNullOrEmpty
        (ConvertFrom-AdFileTime -FileTime ([int64]::MaxValue)) | Should -BeNullOrEmpty

        $knownUtc = [DateTime]::new(2026, 6, 15, 12, 30, 0, [DateTimeKind]::Utc)
        $ft = $knownUtc.ToFileTimeUtc()
        (ConvertFrom-AdFileTime -FileTime $ft) | Should -Be '2026-06-15T12:30:00Z'

        $hi = [int32]($ft -shr 32)
        $loBytes = [BitConverter]::GetBytes([uint32]($ft -band 0xffffffffL))
        $signedLo = [BitConverter]::ToInt32($loBytes, 0)
        $fakeCom = [PSCustomObject]@{ HighPart = $hi; LowPart = $signedLo }
        (ConvertFrom-AdFileTime -FileTime $fakeCom) | Should -Be '2026-06-15T12:30:00Z'
    }

    It 'decodes userAccountControl bitmasks accurately' {
        $normalEnabled = ConvertFrom-UacFlags -UserAccountControl 512
        $normalEnabled.IsEnabled | Should -Be $true
        $normalEnabled.PasswordNeverExpires | Should -Be $false

        $disabled = ConvertFrom-UacFlags -UserAccountControl 514
        $disabled.IsEnabled | Should -Be $false

        $risky = ConvertFrom-UacFlags -UserAccountControl (0x0200 -bor 0x0020 -bor 0x10000 -bor 0x400000)
        $risky.IsEnabled | Should -Be $true
        $risky.PasswordNotRequired | Should -Be $true
        $risky.PasswordNeverExpires | Should -Be $true
        $risky.DoesNotRequirePreAuth | Should -Be $true
    }

    It 'exports deterministic UTF-8 no-BOM LF CSVs including header-only empty sets' {
        $tmpDir = Join-Path $env:TEMP ('attest_csv_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][System.IO.Directory]::CreateDirectory($tmpDir)
        try {
            $emptyCsv = Join-Path $tmpDir 'empty.csv'
            $emptyMeta = Export-DeterministicCsv -LiteralPath $emptyCsv -Columns @('ColA', 'ColB') -Rows @()
            $emptyMeta.RowCount | Should -Be 0
            $rawBytes = [System.IO.File]::ReadAllBytes($emptyCsv)
            ($rawBytes[0] -eq 0xEF -and $rawBytes[1] -eq 0xBB -and $rawBytes[2] -eq 0xBF) | Should -Be $false
            [System.Text.Encoding]::UTF8.GetString($rawBytes) | Should -Be "ColA,ColB`n"

            $quotedCsv = Join-Path $tmpDir 'quoted.csv'
            $rows = @([PSCustomObject]@{ Name = 'CN=Admin,OU="Tier 0",DC=corp'; Active = $true })
            $qMeta = Export-DeterministicCsv -LiteralPath $quotedCsv -Columns @('Name', 'Active') -Rows $rows
            $qMeta.RowCount | Should -Be 1
            [System.IO.File]::ReadAllText($quotedCsv, [System.Text.Encoding]::UTF8) | Should -Be "Name,Active`n`"CN=Admin,OU=`"`"Tier 0`"`",DC=corp`",true`n"
        }
        finally {
            Remove-Item -LiteralPath $tmpDir -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

Describe 'Bundle Integrity & Tamper Detection' {
    BeforeAll {
        $script:SandboxRoot = Join-Path $env:TEMP ('attest_e2e_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][System.IO.Directory]::CreateDirectory($script:SandboxRoot)
        $script:Collection = & $script:CollectScript -OutputRoot $script:SandboxRoot -EngagementRef 'PESTER-E2E' -Controls @('LOCAL_HOST')

        function script:Copy-BundleToTemp {
            $dest = Join-Path $script:SandboxRoot ('clone_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
            Copy-Item -LiteralPath $script:Collection.BundlePath -Destination $dest -Recurse -Force
            return $dest
        }
    }

    AfterAll {
        if ($script:SandboxRoot -and (Test-Path -LiteralPath $script:SandboxRoot)) {
            Remove-Item -LiteralPath $script:SandboxRoot -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'verifies an untouched bundle with zero findings and matching root anchors' {
        $reportOut = Join-Path $script:SandboxRoot 'clean-report.json'
        $res = & $script:VerifyScript `
            -BundlePath $script:Collection.BundlePath `
            -ExpectedManifestSha256 $script:Collection.ManifestSha256 `
            -ExpectedSumsSha256 $script:Collection.SumsFileSha256 `
            -ReportPath $reportOut

        $res.is_intact | Should -Be $true
        $res.integrity_status | Should -Be 'VERIFIED'
        $res.finding_count | Should -Be 0
        (Test-Path -LiteralPath $reportOut) | Should -Be $true
    }

    It 'detects a single-byte modification to an evidence artifact' {
        $clone = Copy-BundleToTemp
        $targetCsv = Join-Path $clone 'artifacts\local-administrators.csv'
        $bytes = [System.IO.File]::ReadAllBytes($targetCsv)
        $bytes[$bytes.Length - 2] = $bytes[$bytes.Length - 2] -bxor 0x01
        [System.IO.File]::WriteAllBytes($targetCsv, $bytes)

        $res = & $script:VerifyScript -BundlePath $clone
        $res.is_intact | Should -Be $false
        $categories = @($res.findings | ForEach-Object { $_.Category })
        ($categories -contains 'SHA256_MISMATCH') | Should -Be $true
        ($categories -contains 'SHA256SUMS_MISMATCH') | Should -Be $true
    }

    It 'detects unexpected files planted inside the bundle' {
        $clone = Copy-BundleToTemp
        [System.IO.File]::WriteAllText((Join-Path $clone 'artifacts\injected.csv'), "Col`nVal`n")

        $res = & $script:VerifyScript -BundlePath $clone
        $res.is_intact | Should -Be $false
        (@($res.findings | ForEach-Object { $_.Category }) -contains 'UNEXPECTED_FILE') | Should -Be $true
    }

    It 'detects tampering with an entry inside audit-trail.jsonl' {
        $clone = Copy-BundleToTemp
        $logFile = Join-Path $clone 'audit-trail.jsonl'
        $lines = [System.IO.File]::ReadAllLines($logFile, [System.Text.Encoding]::UTF8)
        $lines[0] = $lines[0].Replace('PESTER-E2E', 'PESTER-ALT')
        Write-Utf8NoBom -LiteralPath $logFile -Content (($lines -join "`n") + "`n")

        $res = & $script:VerifyScript -BundlePath $clone
        $res.is_intact | Should -Be $false
        $categories = @($res.findings | ForEach-Object { $_.Category })
        ($categories -contains 'AUDIT_CHAIN_HASH_MISMATCH') | Should -Be $true
        ($categories -contains 'AUDIT_LOG_SHA256_MISMATCH') | Should -Be $true
    }

    It 'detects deletion of an intermediate audit log entry' {
        $clone = Copy-BundleToTemp
        $logFile = Join-Path $clone 'audit-trail.jsonl'
        $lines = [System.IO.File]::ReadAllLines($logFile, [System.Text.Encoding]::UTF8)
        $truncated = @($lines[0]) + @($lines[2..($lines.Length - 1)])
        Write-Utf8NoBom -LiteralPath $logFile -Content (($truncated -join "`n") + "`n")

        $res = & $script:VerifyScript -BundlePath $clone
        $res.is_intact | Should -Be $false
        $categories = @($res.findings | ForEach-Object { $_.Category })
        ($categories -contains 'AUDIT_CHAIN_SEQUENCE') | Should -Be $true
        ($categories -contains 'AUDIT_CHAIN_LINK_BROKEN') | Should -Be $true
    }

    It 'detects UTC clock rollback in audit-trail.jsonl' {
        $clone = Copy-BundleToTemp
        $logFile = Join-Path $clone 'audit-trail.jsonl'
        $lines = [System.IO.File]::ReadAllLines($logFile, [System.Text.Encoding]::UTF8)
        $second = $lines[1] | ConvertFrom-Json
        $second.timestamp_utc = '2020-01-01T00:00:00.0000000Z'
        $lines[1] = ($second | ConvertTo-Json -Compress -Depth 4)
        Write-Utf8NoBom -LiteralPath $logFile -Content (($lines -join "`n") + "`n")

        $res = & $script:VerifyScript -BundlePath $clone
        $res.is_intact | Should -Be $false
        (@($res.findings | ForEach-Object { $_.Category }) -contains 'AUDIT_CLOCK_ROLLBACK') | Should -Be $true
    }

    It 'detects root anchor mismatch when ExpectedManifestSha256 differs' {
        $res = & $script:VerifyScript -BundlePath $script:Collection.BundlePath -ExpectedManifestSha256 ('a' * 64)
        $res.is_intact | Should -Be $false
        (@($res.findings | ForEach-Object { $_.Category }) -contains 'ROOT_ANCHOR_MISMATCH') | Should -Be $true
    }

    It 'refuses to write a verification report inside the bundle directory' {
        $badReport = Join-Path $script:Collection.BundlePath 'report.json'
        { & $script:VerifyScript -BundlePath $script:Collection.BundlePath -ReportPath $badReport } | Should -Throw
    }
}

Describe 'Scope Accuracy, Findings, and UAR Export' {
    BeforeAll {
        $script:ReviewSandbox = Join-Path $env:TEMP ('attest_rev_' + [guid]::NewGuid().ToString('N').Substring(0, 8))
        [void][System.IO.Directory]::CreateDirectory($script:ReviewSandbox)
        $script:ReviewCol = & $script:CollectScript -OutputRoot $script:ReviewSandbox -EngagementRef 'REV-TEST' -Controls @('LOCAL_HOST', 'SECURITY_EVENTS')
    }

    AfterAll {
        if ($script:ReviewSandbox -and (Test-Path -LiteralPath $script:ReviewSandbox)) {
            Remove-Item -LiteralPath $script:ReviewSandbox -Recurse -Force -ErrorAction SilentlyContinue
        }
    }

    It 'marks Security log NOT_COLLECTED rather than No events when not elevated' {
        $id = [System.Security.Principal.WindowsIdentity]::GetCurrent()
        $isAdmin = [System.Security.Principal.WindowsPrincipal]::new($id).IsInRole([System.Security.Principal.WindowsBuiltInRole]::Administrator)
        if (-not $isAdmin) {
            $script:ReviewCol.Controls.SECURITY_EVENTS['status'] | Should -Be 'NOT_COLLECTED'
            $script:ReviewCol.Controls.LOCAL_HOST['status'] | Should -Be 'PARTIAL'
            $manifest = Get-Content (Join-Path $script:ReviewCol.BundlePath 'manifest.json') -Raw | ConvertFrom-Json
            $secArt = $manifest.artifacts | Where-Object { $_.path -eq 'artifacts/security-change-events.csv' }
            $secArt.status | Should -Be 'NOT_COLLECTED'
            $secArt.reason | Should -Not -BeNullOrEmpty
        }
    }

    It 'flags baseline findings with editable columns and exports UAR CSV with blank sign-off columns' {
        $ex = @(Get-BundleExceptions -BundlePath $script:ReviewCol.BundlePath -MinPasswordLength 14 -AllowedLocalAdmins @('*-500'))
        $ex.Count | Should -BeGreaterThan 0
        $ex[0].Status | Should -Be 'Open'
        $ex[0].PSObject.Properties.Name | Should -Contain 'Owner'
        $ex[0].PSObject.Properties.Name | Should -Contain 'Notes'

        $uarPath = Join-Path $script:ReviewSandbox 'uar.csv'
        $uarMeta = Export-UserAccessReview -BundlePath $script:ReviewCol.BundlePath -OutputCsvPath $uarPath
        $uarMeta.RowCount | Should -BeGreaterThan 0
        $uarRows = @(Import-Csv -LiteralPath $uarPath)
        $uarRows[0].PSObject.Properties.Name | Should -Contain 'Reviewer'
        $uarRows[0].PSObject.Properties.Name | Should -Contain 'Decision'
        $uarRows[0].PSObject.Properties.Name | Should -Contain 'ReviewDate'
        $uarRows[0].Reviewer | Should -Be ''
    }

    It 'reconciles AD and local terminated users together and keeps unmatched rows visible' {
        $synthBundle = Join-Path $script:ReviewSandbox 'synth-bundle'
        $synthArt = Join-Path $synthBundle 'artifacts'
        [void][System.IO.Directory]::CreateDirectory($synthArt)

        Write-Utf8NoBom -LiteralPath (Join-Path $synthBundle 'manifest.json') -Content '{"collected_at_utc_end":"2026-12-20T00:00:00Z","controls":{}}'
        $adCsv = @(
            'Domain,SamAccountName,UserPrincipalName,DisplayName,EmployeeId,Mail,Department,Title,ObjectSid,IsEnabled,PasswordNeverExpires,PasswordNotRequired,ReversibleEncryption,SmartCardRequired,TrustedForDelegation,DoesNotRequirePreAuth,UacRaw,AdminCount,HasSpn,WhenCreatedUtc,WhenChangedUtc,PasswordLastSetUtc,LastLogonTimestampUtc,AccountExpiresUtc,DistinguishedName'
            'example.local,tuser02-adm,tuser02-adm@example.local,Test User 02 Admin,10002,test.user02@example.local,IT,Admin,S-1-5-21-1-2-3-1002,true,false,false,false,false,false,false,512,,false,2025-01-01T00:00:00Z,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,unavailable,,CN=tuser02-adm,DC=example,DC=local'
            'example.local,tuser03,tuser03@example.local,Test User 03,10003,test.user03@example.local,Operations,Staff,S-1-5-21-1-2-3-1003,true,false,false,false,false,false,false,512,,false,2025-01-01T00:00:00Z,2026-11-10T00:00:00Z,2026-11-10T00:00:00Z,2026-12-15T00:00:00Z,,CN=tuser03,DC=example,DC=local'
            'example.local,newuser01,newuser01@example.local,New User 01,10099,new.user01@example.local,IT,Staff,S-1-5-21-1-2-3-1099,true,false,false,false,false,false,false,512,,false,2026-12-15T00:00:00Z,2026-12-15T00:00:00Z,2026-12-15T00:00:00Z,unavailable,,CN=newuser01,DC=example,DC=local'
        ) -join "`n"
        Write-Utf8NoBom -LiteralPath (Join-Path $synthArt 'ad-users.csv') -Content ($adCsv + "`n")

        $localUsersCsv = @(
            'HostName,AccountName,Sid,IsEnabled,PasswordRequired,UserMayChangePwd,PasswordLastSetUtc,PasswordExpiresUtc,LastLogonUtc,AccountExpiresUtc,PrincipalSource,Description'
            'HOST01,Administrator,S-1-5-21-100-200-300-500,true,true,true,2026-12-01T00:00:00Z,2027-03-01T00:00:00Z,2026-12-19T00:00:00Z,,Local,'
            'HOST01,test.user01,S-1-5-21-100-200-300-1001,true,true,true,2025-05-01T00:00:00Z,2027-03-01T00:00:00Z,unavailable,,Local,'
        ) -join "`n"
        Write-Utf8NoBom -LiteralPath (Join-Path $synthArt 'local-users.csv') -Content ($localUsersCsv + "`n")

        $localAdminsCsv = @(
            'HostName,GroupName,GroupSid,PrincipalName,PrincipalSid,MemberClass,IsOrphanedSid,IsBuiltInAdmin,AdsiPath'
            'HOST01,Administrators,S-1-5-32-544,HOST01\Administrator,S-1-5-21-100-200-300-500,User,false,true,WinNT://HOST01/Administrator'
            'HOST01,Administrators,S-1-5-32-544,EVILCORP\Administrator,S-1-5-21-999-888-777-500,User,false,false,WinNT://EVILCORP/Administrator'
            'HOST01,Administrators,S-1-5-32-544,HOST01\Domain Admins,S-1-5-21-100-200-300-1005,User,false,false,WinNT://HOST01/Domain Admins'
            'HOST01,Administrators,S-1-5-32-544,CORP\Domain Admins,S-1-5-21-1-2-3-512,Group,false,false,WinNT://CORP/Domain Admins'
            'HOST01,Administrators,S-1-5-32-544,CORP\Workstation-Admins,S-1-5-21-1-2-3-2100,Group,false,false,WinNT://CORP/Workstation-Admins'
            'HOST01,Administrators,S-1-5-32-544,EVILCORP\Workstation-Admins,S-1-5-21-999-888-777-2100,Group,false,false,WinNT://EVILCORP/Workstation-Admins'
        ) -join "`n"
        Write-Utf8NoBom -LiteralPath (Join-Path $synthArt 'local-administrators.csv') -Content ($localAdminsCsv + "`n")

        $depSample = Join-Path $script:RepoRoot 'samples\terminations.sample.csv'
        $termResults = @(Test-TerminatedUsers -BundlePath $synthBundle -TerminationCsvPath $depSample)
        # All 4 sample leavers must appear: 1 local-only match, 1 AD match, 1 rehired, 1 unmatched.
        $termResults.Count | Should -Be 4
        ($termResults | Where-Object { $_.UserId -eq '10001' }).Account | Should -Be 'HOST01\test.user01'
        ($termResults | Where-Object { $_.UserId -eq '10001' }).Result | Should -Be 'Active after termination'
        ($termResults | Where-Object { $_.Account -eq 'tuser02-adm' }).Result | Should -Be 'Active after termination'
        ($termResults | Where-Object { $_.Account -eq 'tuser03' }).Result | Should -Be 'Rehired (excluded)'
        ($termResults | Where-Object { $_.FullName -eq 'Test Member 01' }).Result | Should -Be 'No match found'
        ($termResults | Where-Object { $_.FullName -eq 'Test Member 01' }).MatchSource | Should -Be 'None'

        # Never-logged-on accounts fall back to creation/password-set date for dormancy; new accounts stay clear.
        $ex = @(Get-BundleExceptions -BundlePath $synthBundle -InactivityDays 90 -AllowedLocalAdmins @('*-500', '*-512', 'CORP\Workstation-Admins'))
        $dormantSubjects = @($ex | Where-Object { $_.Rule -eq 'Dormant account' } | Select-Object -ExpandProperty Subject)
        $dormantSubjects | Should -Contain 'tuser02-adm'
        $dormantSubjects | Should -Contain 'HOST01\test.user01'
        $dormantSubjects | Should -Not -Contain 'newuser01'

        # Admin baseline compares SIDs or full names, rejecting spoofed short names.
        $unexpectedAdmins = @($ex | Where-Object { $_.Rule -eq 'Unexpected administrator' } | Select-Object -ExpandProperty Subject)
        $unexpectedAdmins | Should -Contain 'EVILCORP\Administrator'
        $unexpectedAdmins | Should -Contain 'HOST01\Domain Admins'
        $unexpectedAdmins | Should -Contain 'EVILCORP\Workstation-Admins'
        $unexpectedAdmins | Should -Not -Contain 'HOST01\Administrator'
        $unexpectedAdmins | Should -Not -Contain 'CORP\Domain Admins'
        $unexpectedAdmins | Should -Not -Contain 'CORP\Workstation-Admins'
    }

    It 'handles workgroup bundles where ad-users.csv is missing or header-only under strict mode' {
        $depSample = Join-Path $script:RepoRoot 'samples\terminations.sample.csv'

        # Case 1: ad-users.csv completely missing (LOCAL_HOST-only collection)
        $wgResults = @(Test-TerminatedUsers -BundlePath $script:ReviewCol.BundlePath -TerminationCsvPath $depSample)
        $wgResults.Count | Should -Be 4
        @($wgResults | Where-Object { $_.Result -eq 'No match found' }).Count | Should -Be 4

        # Case 2: ad-users.csv present with header row only (0 data rows, typical workgroup full run)
        $emptyAdBundle = Join-Path $script:ReviewSandbox 'empty-ad-bundle'
        $emptyAdArt = Join-Path $emptyAdBundle 'artifacts'
        [void][System.IO.Directory]::CreateDirectory($emptyAdArt)
        Write-Utf8NoBom -LiteralPath (Join-Path $emptyAdBundle 'manifest.json') -Content '{"collected_at_utc_end":"2026-12-20T00:00:00Z","controls":{}}'
        Write-Utf8NoBom -LiteralPath (Join-Path $emptyAdArt 'ad-users.csv') -Content "Domain,SamAccountName,UserPrincipalName,DisplayName,EmployeeId,Mail,Department,Title,ObjectSid,IsEnabled,PasswordNeverExpires,PasswordNotRequired,ReversibleEncryption,SmartCardRequired,TrustedForDelegation,DoesNotRequirePreAuth,UacRaw,AdminCount,HasSpn,WhenCreatedUtc,WhenChangedUtc,PasswordLastSetUtc,LastLogonTimestampUtc,AccountExpiresUtc,DistinguishedName`n"
        Write-Utf8NoBom -LiteralPath (Join-Path $emptyAdArt 'local-users.csv') -Content "HostName,AccountName,Sid,IsEnabled,PasswordRequired,UserMayChangePwd,PasswordLastSetUtc,PasswordExpiresUtc,LastLogonUtc,AccountExpiresUtc,PrincipalSource,Description`nHOST01,test.user01,S-1-5-21-100-200-300-1001,true,true,true,2025-05-01T00:00:00Z,2027-03-01T00:00:00Z,unavailable,,Local,`n"

        $emptyAdResults = @(Test-TerminatedUsers -BundlePath $emptyAdBundle -TerminationCsvPath $depSample)
        $emptyAdResults.Count | Should -Be 4
        ($emptyAdResults | Where-Object { $_.UserId -eq '10001' }).Result | Should -Be 'Active after termination'
        @($emptyAdResults | Where-Object { $_.Result -eq 'No match found' }).Count | Should -Be 3
    }

    It 'merges exact lastLogon across multiple DCs and uses exact timestamps in dormancy and termination checks' {
        . $script:CollectorsPath
        $tOld = ([DateTime]::new(2026, 8, 1, 10, 0, 0, [DateTimeKind]::Utc)).ToFileTimeUtc()
        $tMid = ([DateTime]::new(2026, 11, 3, 12, 0, 0, [DateTimeKind]::Utc)).ToFileTimeUtc()
        $tNew = ([DateTime]::new(2026, 12, 18, 9, 30, 0, [DateTimeKind]::Utc)).ToFileTimeUtc()

        $merged = Merge-AdLastLogonTicks -DcSnapshots @(
            @{ 'S-1-5-21-1-2-3-1001' = $tOld; 'S-1-5-21-1-2-3-1002' = $tMid },
            @{ 'S-1-5-21-1-2-3-1001' = $tNew }
        )
        $merged['S-1-5-21-1-2-3-1001'] | Should -Be $tNew
        $merged['S-1-5-21-1-2-3-1002'] | Should -Be $tMid

        # Exact tick wins when >= replicated; replicated wins if an unreachable DC had a fresher logon.
        $resExact = Resolve-AdEffectiveLastLogon -ExactTicks $tNew -ReplicatedTicks $tOld -ExactQueried $true
        $resExact.ExactLastLogonUtc | Should -Be '2026-12-18T09:30:00Z'
        $resExact.LastLogonSource | Should -Be 'lastLogon'

        $resFallback = Resolve-AdEffectiveLastLogon -ExactTicks $tOld -ReplicatedTicks $tNew -ExactQueried $true
        $resFallback.ExactLastLogonUtc | Should -Be '2026-12-18T09:30:00Z'
        $resFallback.LastLogonSource | Should -Be 'lastLogonTimestamp'

        $resNotQueried = Resolve-AdEffectiveLastLogon -ExactTicks 0 -ReplicatedTicks $tOld -ExactQueried $false
        $resNotQueried.ExactLastLogonUtc | Should -Be ''
        $resNotQueried.LastLogonSource | Should -Be 'lastLogonTimestamp'

        # Verify Review and Termination checks prefer ExactLastLogonUtc (0-day skew for exact lastLogon).
        $exactBundle = Join-Path $script:ReviewSandbox 'exact-logon-bundle'
        $exactArt = Join-Path $exactBundle 'artifacts'
        [void][System.IO.Directory]::CreateDirectory($exactArt)
        Write-Utf8NoBom -LiteralPath (Join-Path $exactBundle 'manifest.json') -Content '{"collected_at_utc_end":"2026-12-20T00:00:00Z","controls":{}}'
        $exactAdCsv = @(
            'Domain,SamAccountName,UserPrincipalName,DisplayName,EmployeeId,Mail,Department,Title,ObjectSid,IsEnabled,PasswordNeverExpires,PasswordNotRequired,ReversibleEncryption,SmartCardRequired,TrustedForDelegation,DoesNotRequirePreAuth,UacRaw,AdminCount,HasSpn,WhenCreatedUtc,WhenChangedUtc,PasswordLastSetUtc,LastLogonTimestampUtc,ExactLastLogonUtc,LastLogonSource,AccountExpiresUtc,DistinguishedName'
            'example.local,active-user,active@example.local,Active User,20001,active@example.local,IT,Eng,S-1-5-21-1-2-3-2001,true,false,false,false,false,false,false,512,,false,2025-01-01T00:00:00Z,2026-01-01T00:00:00Z,2026-01-01T00:00:00Z,2026-08-01T10:00:00Z,2026-12-18T09:30:00Z,lastLogon,,CN=active-user,DC=example,DC=local'
            'example.local,tuser02,test.user02@example.local,Test User 02,10002,test.user02@example.local,IT,Admin,S-1-5-21-1-2-3-2002,false,false,false,false,false,false,false,514,,false,2025-01-01T00:00:00Z,2026-11-02T18:00:00Z,2026-01-01T00:00:00Z,2026-11-03T12:00:00Z,2026-11-03T12:00:00Z,lastLogon,,CN=tuser02,DC=example,DC=local'
        ) -join "`n"
        Write-Utf8NoBom -LiteralPath (Join-Path $exactArt 'ad-users.csv') -Content ($exactAdCsv + "`n")

        # active-user has stale LastLogonTimestampUtc (141d) but fresh ExactLastLogonUtc (2d) -> NOT dormant.
        $ex = @(Get-BundleExceptions -BundlePath $exactBundle -InactivityDays 90)
        @($ex | Where-Object { $_.Rule -eq 'Dormant account' -and $_.Subject -eq 'active-user' }).Count | Should -Be 0

        # tuser02 is disabled and logged on 1 day after termination (2026-11-02T17:30Z -> 2026-11-03T12:00Z);
        # exact lastLogon removes the 14-day skew buffer and catches it as Post-termination logon.
        $depSample = Join-Path $script:RepoRoot 'samples\terminations.sample.csv'
        $termResults = @(Test-TerminatedUsers -BundlePath $exactBundle -TerminationCsvPath $depSample)
        ($termResults | Where-Object { $_.Account -eq 'tuser02' }).Result | Should -Be 'Post-termination logon'
    }

    It 'aligns TerminatedUsers.pq column aliases with samples/terminations.sample.csv' {
        $sampleHeader = (Get-Content -LiteralPath (Join-Path $script:RepoRoot 'samples\terminations.sample.csv') -TotalCount 1) -split ','
        $pqText = Get-Content -LiteralPath (Join-Path $script:RepoRoot 'powerquery\TerminatedUsers.pq') -Raw
        foreach ($col in @('UserId', 'Email', 'DepartureDateUtc', 'ReturnDateUtc')) {
            $sampleHeader | Should -Contain $col
            $pqText | Should -Match ([regex]::Escape('"' + $col + '"'))
        }
        $pqText | Should -Match 'NO_MATCH_FOUND'
        $pqText | Should -Match 'local-users\.csv'
    }

    It 'emits a single-line JSON summary under 1,000 chars with matching exit code for -SummaryOnly' {
        $ps64 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $outLines = @(& $ps64 -NoProfile -ExecutionPolicy Bypass -File $script:CollectScript -OutputRoot $script:ReviewSandbox -EngagementRef 'SUM64' -Controls 'LOCAL_HOST' -DaysBack 14 -SummaryOnly)
        $rc = $LASTEXITCODE
        $outLines.Count | Should -Be 1
        $outLines[0].Length | Should -BeLessOrEqual 999
        $parsed = $outLines[0] | ConvertFrom-Json
        $parsed.exitCode | Should -Be $rc
        $parsed.host | Should -Be $env:COMPUTERNAME
        (Test-Path -LiteralPath $parsed.bundlePath -PathType Container) | Should -Be $true

        $manifest = Get-Content (Join-Path $parsed.bundlePath 'manifest.json') -Raw | ConvertFrom-Json
        $spanDays = ([DateTimeOffset]::Parse($manifest.period_end_utc) - [DateTimeOffset]::Parse($manifest.period_start_utc)).TotalDays
        [Math]::Round($spanDays) | Should -Be 14
    }

    It 'rejects combining -DaysBack with -PeriodStartUtc' {
        { & $script:CollectScript -OutputRoot $script:ReviewSandbox -Controls 'LOCAL_HOST' -DaysBack 7 -PeriodStartUtc ([DateTimeOffset]::UtcNow.AddDays(-14)) } | Should -Throw '*either -DaysBack or -PeriodStartUtc*'
    }

    It 'emits a compact single-line JSON summary from Verify.ps1 -SummaryOnly' {
        $ps64 = Join-Path $env:WINDIR 'System32\WindowsPowerShell\v1.0\powershell.exe'
        $okLines = @(& $ps64 -NoProfile -ExecutionPolicy Bypass -File $script:VerifyScript -BundlePath $script:ReviewCol.BundlePath -ExpectedManifestSha256 $script:ReviewCol.ManifestSha256 -SummaryOnly)
        $LASTEXITCODE | Should -Be 0
        $okLines.Count | Should -Be 1
        $okLines[0].Length | Should -BeLessOrEqual 999
        $okObj = $okLines[0] | ConvertFrom-Json
        $okObj.verdict | Should -Be 'VERIFIED'
        $okObj.findingCount | Should -Be 0

        $badLines = @(& $ps64 -NoProfile -ExecutionPolicy Bypass -File $script:VerifyScript -BundlePath $script:ReviewCol.BundlePath -ExpectedManifestSha256 ('0' * 64) -SummaryOnly)
        $LASTEXITCODE | Should -Be 1
        $badLines.Count | Should -Be 1
        $badObj = $badLines[0] | ConvertFrom-Json
        $badObj.verdict | Should -Be 'FAILED'
        $badObj.categories | Should -Contain 'ROOT_ANCHOR_MISMATCH'
    }

    It 'relaunches automatically in 64-bit PowerShell when invoked from 32-bit SysWOW64' {
        $ps32 = Join-Path $env:WINDIR 'SysWOW64\WindowsPowerShell\v1.0\powershell.exe'
        if ([Environment]::Is64BitOperatingSystem -and (Test-Path -LiteralPath $ps32 -PathType Leaf)) {
            $outLines = @(& $ps32 -NoProfile -ExecutionPolicy Bypass -File $script:CollectScript -OutputRoot $script:ReviewSandbox -EngagementRef 'WOW64' -Controls 'LOCAL_HOST,SECURITY_EVENTS' -SummaryOnly)
            $outLines.Count | Should -Be 1
            $parsed = $outLines[0] | ConvertFrom-Json
            $manifest = Get-Content (Join-Path $parsed.bundlePath 'manifest.json') -Raw | ConvertFrom-Json
            $manifest.collector_arch64 | Should -Be $true
            @($manifest.controls.PSObject.Properties.Name) | Should -Contain 'LOCAL_HOST'
            @($manifest.controls.PSObject.Properties.Name) | Should -Contain 'SECURITY_EVENTS'
        }
    }
}

Describe 'Static AST Syntax & Read-Only Check' {
    BeforeAll {
        $script:AllPsFiles = @(
            Get-ChildItem -LiteralPath $script:RepoRoot -Recurse -File |
                Where-Object { $_.Extension -in @('.ps1', '.psm1') -and $_.FullName -notlike "$PSScriptRoot\*" }
        )
        $script:ForbiddenCollectorVerbs = @(
            'Add', 'Clear', 'Copy', 'Disable', 'Enable', 'Grant', 'Install',
            'Move', 'New', 'Out', 'Register', 'Remove', 'Rename', 'Reset',
            'Restart', 'Revoke', 'Set', 'Start', 'Stop', 'Uninstall',
            'Unlock', 'Unregister', 'Update', 'Write'
        )
        $script:ForbiddenMutatingMembers = @(
            'SetInfo', 'CommitChanges', 'DeleteTree', 'SetValue',
            'DeleteValue', 'DeleteSubKey', 'DeleteSubKeyTree', 'CreateSubKey'
        )
    }

    It 'parses every PowerShell script and module with zero syntax errors' {
        $script:AllPsFiles.Count | Should -BeGreaterThan 0
        foreach ($file in $script:AllPsFiles) {
            $tokens = $null; $errors = $null
            [void][System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)
            $errors.Count | Should -Be 0
        }
    }

    It 'never invokes Invoke-Expression or mutating ADSI/Registry methods' {
        foreach ($file in $script:AllPsFiles) {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseFile($file.FullName, [ref]$tokens, [ref]$errors)

            $iexCalls = $ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.CommandAst] -and ($node.GetCommandName() -in @('Invoke-Expression', 'iex'))
            }, $true)
            $iexCalls.Count | Should -Be 0

            $mutatingCalls = $ast.FindAll({
                param($node)
                $node -is [System.Management.Automation.Language.InvokeMemberExpressionAst] -and ($node.Member.Extent.Text -in $script:ForbiddenMutatingMembers)
            }, $true)
            $mutatingCalls.Count | Should -Be 0
        }
    }

    It 'uses zero mutating PowerShell verbs in src/Collectors.ps1' {
        $tokens = $null; $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($script:CollectorsPath, [ref]$tokens, [ref]$errors)
        $violations = @()

        foreach ($cmd in $ast.FindAll({ param($n) $n -is [System.Management.Automation.Language.CommandAst] }, $true)) {
            $cmdName = $cmd.GetCommandName()
            if ([string]::IsNullOrWhiteSpace($cmdName) -or $cmdName -eq 'Set-StrictMode') { continue }

            if ($cmdName -match '^([A-Za-z]+)-') {
                if ($Matches[1] -in $script:ForbiddenCollectorVerbs) { $violations += $cmdName }
            }
            elseif ($cmdName -ieq 'auditpol.exe' -or $cmdName -ieq 'auditpol') {
                $extent = $cmd.Extent.Text
                if ($extent -notmatch '/get\b' -or $extent -match '/(set|clear|remove|restore)\b') { $violations += $extent }
            }
            else {
                $violations += "unapproved command '$cmdName'"
            }
        }

        ($violations -join '; ') | Should -Be ''
    }
}
