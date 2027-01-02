#Requires -Version 5.1
Set-StrictMode -Version Latest

function Get-LdapScalar {
    param(
        [System.DirectoryServices.ResultPropertyCollection]$Properties,
        [string]$AttributeName
    )

    if (-not $Properties.Contains($AttributeName)) { return $null }
    $values = $Properties[$AttributeName]
    if ($null -eq $values -or $values.Count -eq 0) { return $null }
    return $values[0]
}

function ConvertFrom-AdDurationMinutes {
    param([AllowNull()][object]$RawTicks)

    if ($null -eq $RawTicks) { return $null }
    [int64]$ticks = 0
    if ($RawTicks -is [int64] -or $RawTicks -is [int32]) {
        $ticks = [int64]$RawTicks
    }
    elseif (-not [int64]::TryParse([string]$RawTicks, [ref]$ticks)) {
        return $null
    }

    if ($ticks -eq 0 -or $ticks -eq [int64]::MinValue) { return $null }
    return [math]::Round([math]::Abs($ticks) / 600000000.0, 2)
}

function Escape-LdapFilterValue {
    param([string]$InputText)

    $escaped = $InputText.Replace('\', '\5c')
    $escaped = $escaped.Replace('*', '\2a')
    $escaped = $escaped.Replace('(', '\28')
    $escaped = $escaped.Replace(')', '\29')
    $escaped = $escaped.Replace([char]0, '\00')
    return $escaped
}

function ConvertFrom-AdFileTimeTicks {
    param([AllowNull()][object]$FileTime)

    if ($null -eq $FileTime) { return [int64]0 }
    [int64]$raw = 0
    if ($FileTime -is [int64] -or $FileTime -is [int32]) {
        $raw = [int64]$FileTime
    }
    elseif ($FileTime -is [string] -and [int64]::TryParse($FileTime, [ref]$raw)) {
    }
    else {
        $highProp = $FileTime.PSObject.Properties['HighPart']
        $lowProp = $FileTime.PSObject.Properties['LowPart']
        if ($null -eq $highProp -or $null -eq $lowProp) { return [int64]0 }
        $high = [int64]$highProp.Value
        $low = [uint32]([BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$lowProp.Value), 0))
        $raw = ($high -shl 32) -bor [int64]$low
    }

    if ($raw -le 0 -or $raw -eq [int64]::MaxValue) { return [int64]0 }
    return $raw
}

function Merge-AdLastLogonTicks {
    param(
        [AllowEmptyCollection()][hashtable[]]$DcSnapshots = @()
    )

    $maxBySid = @{}
    foreach ($snap in $DcSnapshots) {
        if ($null -eq $snap) { continue }
        foreach ($sid in $snap.Keys) {
            $ticks = [int64]$snap[$sid]
            if ($ticks -le 0) { continue }
            if (-not $maxBySid.ContainsKey($sid) -or $ticks -gt [int64]$maxBySid[$sid]) {
                $maxBySid[$sid] = $ticks
            }
        }
    }
    return $maxBySid
}

function Resolve-AdEffectiveLastLogon {
    param(
        [int64]$ExactTicks = 0,
        [int64]$ReplicatedTicks = 0,
        [bool]$ExactQueried = $false
    )

    if (-not $ExactQueried) {
        return [PSCustomObject]@{
            ExactLastLogonUtc = ''
            LastLogonSource   = if ($ReplicatedTicks -gt 0) { 'lastLogonTimestamp' } else { 'unavailable' }
        }
    }

    if ($ExactTicks -gt 0 -and $ExactTicks -ge $ReplicatedTicks) {
        return [PSCustomObject]@{
            ExactLastLogonUtc = [DateTime]::FromFileTimeUtc($ExactTicks).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            LastLogonSource   = 'lastLogon'
        }
    }

    if ($ReplicatedTicks -gt 0) {
        return [PSCustomObject]@{
            ExactLastLogonUtc = [DateTime]::FromFileTimeUtc($ReplicatedTicks).ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture)
            LastLogonSource   = 'lastLogonTimestamp'
        }
    }

    return [PSCustomObject]@{
        ExactLastLogonUtc = 'unavailable'
        LastLogonSource   = 'unavailable'
    }
}

function Get-AdDomainControllerLastLogons {
    param(
        [string[]]$DcNames,
        [string]$SearchBaseDn
    )

    $snapshots = [System.Collections.Generic.List[hashtable]]::new()
    $queried = [System.Collections.Generic.List[string]]::new()
    $unreachable = [System.Collections.Generic.List[string]]::new()

    foreach ($dcName in $DcNames) {
        if ([string]::IsNullOrWhiteSpace($dcName)) { continue }
        $dcEntry = $null
        $dcSearcher = $null
        $dcResults = $null
        try {
            $dcEntry = [System.DirectoryServices.DirectoryEntry]::new("LDAP://$dcName/$SearchBaseDn")
            $dcSearcher = [System.DirectoryServices.DirectorySearcher]::new($dcEntry)
            $dcSearcher.Filter = '(&(objectCategory=person)(objectClass=user))'
            $dcSearcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
            $dcSearcher.PageSize = 1000
            $dcSearcher.CacheResults = $false
            [void]$dcSearcher.PropertiesToLoad.Add('objectsid')
            [void]$dcSearcher.PropertiesToLoad.Add('lastlogon')

            $dcResults = $dcSearcher.FindAll()
            $dcMap = @{}
            foreach ($sr in $dcResults) {
                $p = $sr.Properties
                $sidBytes = Get-LdapScalar -Properties $p -AttributeName 'objectsid'
                if (-not ($sidBytes -is [byte[]])) { continue }
                $sidStr = [System.Security.Principal.SecurityIdentifier]::new($sidBytes, 0).Value
                $ticks = ConvertFrom-AdFileTimeTicks -FileTime (Get-LdapScalar -Properties $p -AttributeName 'lastlogon')
                if ($ticks -gt 0) { $dcMap[$sidStr] = $ticks }
            }
            $snapshots.Add($dcMap)
            $queried.Add($dcName)
        }
        catch {
            $unreachable.Add($dcName)
        }
        finally {
            if ($null -ne $dcResults) { $dcResults.Dispose() }
            if ($null -ne $dcSearcher) { $dcSearcher.Dispose() }
            if ($null -ne $dcEntry) { $dcEntry.Dispose() }
        }
    }

    return [PSCustomObject]@{
        MaxTicksBySid  = Merge-AdLastLogonTicks -DcSnapshots $snapshots.ToArray()
        QueriedDcs     = $queried.ToArray()
        UnreachableDcs = $unreachable.ToArray()
    }
}

function Get-AdAccountEvidence {
    [CmdletBinding()]
    param(
        [string]$DomainName,
        [string]$SearchBaseDn,
        [string[]]$PrivilegedGroupNames = @(
            'Domain Admins', 'Enterprise Admins', 'Schema Admins', 'Administrators',
            'Account Operators', 'Backup Operators', 'Server Operators',
            'DnsAdmins', 'Group Policy Creator Owners'
        ),
        [switch]$ExactLastLogon
    )

    $rootDn = $SearchBaseDn
    $resolvedDomain = $DomainName
    $adDomain = $null

    if ([string]::IsNullOrWhiteSpace($rootDn) -or $ExactLastLogon) {
        try {
            $adDomain = if ([string]::IsNullOrWhiteSpace($DomainName)) {
                [System.DirectoryServices.ActiveDirectory.Domain]::GetComputerDomain()
            }
            else {
                $ctx = [System.DirectoryServices.ActiveDirectory.DirectoryContext]::new(
                    [System.DirectoryServices.ActiveDirectory.DirectoryContextType]::Domain,
                    $DomainName
                )
                [System.DirectoryServices.ActiveDirectory.Domain]::GetDomain($ctx)
            }
            if ([string]::IsNullOrWhiteSpace($resolvedDomain)) { $resolvedDomain = $adDomain.Name }
            if ([string]::IsNullOrWhiteSpace($rootDn)) {
                $domEntry = $adDomain.GetDirectoryEntry()
                try {
                    $rootDn = $domEntry.Properties['distinguishedName'].Value
                }
                finally {
                    if ($null -ne $domEntry) { $domEntry.Dispose() }
                }
            }
        }
        catch [System.DirectoryServices.ActiveDirectory.ActiveDirectoryObjectNotFoundException] {
            if ([string]::IsNullOrWhiteSpace($rootDn)) {
                return [PSCustomObject]@{
                    Status               = 'NOT_COLLECTED'
                    Reason               = 'Computer is not joined to an Active Directory domain'
                    Detail               = 'Skipped (computer is not domain-joined).'
                    Domain               = ''
                    ExactLastLogon       = [bool]$ExactLastLogon
                    DcsQueried           = @()
                    DcsUnreachable       = @()
                    Users                = @()
                    PrivilegedMembers    = @()
                    DomainPasswordPolicy = @()
                }
            }
        }
        catch [System.DirectoryServices.ActiveDirectory.ActiveDirectoryOperationException] {
            if ([string]::IsNullOrWhiteSpace($rootDn)) {
                return [PSCustomObject]@{
                    Status               = 'NOT_COLLECTED'
                    Reason               = 'Domain could not be contacted'
                    Detail               = "Skipped (domain '$DomainName' unreachable)."
                    Domain               = $DomainName
                    ExactLastLogon       = [bool]$ExactLastLogon
                    DcsQueried           = @()
                    DcsUnreachable       = @()
                    Users                = @()
                    PrivilegedMembers    = @()
                    DomainPasswordPolicy = @()
                }
            }
        }
    }

    $exactTicksBySid = @{}
    $dcsQueried = @()
    $dcsUnreachable = @()
    $exactQueried = $false

    $dcNames = @()
    if ($null -ne $adDomain) {
        try {
            if ($ExactLastLogon) {
                $dcNames = @($adDomain.DomainControllers | ForEach-Object { $_.Name } | Sort-Object -Unique)
            }
        }
        finally {
            $adDomain.Dispose()
        }
    }

    if ($ExactLastLogon -and $dcNames.Count -gt 0) {
        $dcSweep = Get-AdDomainControllerLastLogons -DcNames $dcNames -SearchBaseDn $rootDn
        $exactTicksBySid = $dcSweep.MaxTicksBySid
        $dcsQueried = @($dcSweep.QueriedDcs)
        $dcsUnreachable = @($dcSweep.UnreachableDcs)
        $exactQueried = ($dcsQueried.Count -gt 0)
    }

    $ldapRootPath = if ([string]::IsNullOrWhiteSpace($resolvedDomain)) { "LDAP://$rootDn" } else { "LDAP://$resolvedDomain/$rootDn" }
    $users = [System.Collections.Generic.List[object]]::new()
    $privMembers = [System.Collections.Generic.List[object]]::new()
    $policies = [System.Collections.Generic.List[object]]::new()

    $rootEntry = [System.DirectoryServices.DirectoryEntry]::new($ldapRootPath)
    try {
        # PageSize avoids silent truncation at AD's default 1000-object MaxPageSize limit.
        $userSearcher = [System.DirectoryServices.DirectorySearcher]::new($rootEntry)
        $userSearcher.Filter = '(&(objectCategory=person)(objectClass=user))'
        $userSearcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
        $userSearcher.PageSize = 1000
        $userSearcher.CacheResults = $false

        foreach ($attr in @(
            'samaccountname', 'userprincipalname', 'displayname', 'employeeid',
            'mail', 'department', 'title', 'distinguishedname', 'objectsid',
            'useraccountcontrol', 'whencreated', 'whenchanged', 'pwdlastset',
            'lastlogontimestamp', 'accountexpires', 'admincount', 'serviceprincipalname'
        )) {
            [void]$userSearcher.PropertiesToLoad.Add($attr)
        }

        $userResults = $userSearcher.FindAll()
        try {
            foreach ($sr in $userResults) {
                $props = $sr.Properties
                $sidBytes = Get-LdapScalar -Properties $props -AttributeName 'objectsid'
                $sidString = if ($sidBytes -is [byte[]]) { [System.Security.Principal.SecurityIdentifier]::new($sidBytes, 0).Value } else { '' }
                $uac = ConvertFrom-UacFlags -UserAccountControl ([int](Get-LdapScalar -Properties $props -AttributeName 'useraccountcontrol'))
                $whenCreated = Get-LdapScalar -Properties $props -AttributeName 'whencreated'
                $whenChanged = Get-LdapScalar -Properties $props -AttributeName 'whenchanged'
                $spnCount = if ($props.Contains('serviceprincipalname')) { $props['serviceprincipalname'].Count } else { 0 }
                $replicatedRaw = Get-LdapScalar -Properties $props -AttributeName 'lastlogontimestamp'
                $replicatedTicks = ConvertFrom-AdFileTimeTicks -FileTime $replicatedRaw
                $lastLogonIso = ConvertFrom-AdFileTime -FileTime $replicatedRaw
                $exactTicks = if ($sidString -and $exactTicksBySid.ContainsKey($sidString)) { [int64]$exactTicksBySid[$sidString] } else { [int64]0 }
                $resolvedLogon = Resolve-AdEffectiveLastLogon -ExactTicks $exactTicks -ReplicatedTicks $replicatedTicks -ExactQueried $exactQueried

                $users.Add([PSCustomObject]@{
                    Domain                = $resolvedDomain
                    SamAccountName        = [string](Get-LdapScalar -Properties $props -AttributeName 'samaccountname')
                    UserPrincipalName     = [string](Get-LdapScalar -Properties $props -AttributeName 'userprincipalname')
                    DisplayName           = [string](Get-LdapScalar -Properties $props -AttributeName 'displayname')
                    EmployeeId            = [string](Get-LdapScalar -Properties $props -AttributeName 'employeeid')
                    Mail                  = [string](Get-LdapScalar -Properties $props -AttributeName 'mail')
                    Department            = [string](Get-LdapScalar -Properties $props -AttributeName 'department')
                    Title                 = [string](Get-LdapScalar -Properties $props -AttributeName 'title')
                    ObjectSid             = $sidString
                    IsEnabled             = $uac.IsEnabled
                    PasswordNeverExpires  = $uac.PasswordNeverExpires
                    PasswordNotRequired   = $uac.PasswordNotRequired
                    ReversibleEncryption  = $uac.ReversibleEncryption
                    SmartCardRequired     = $uac.SmartCardRequired
                    TrustedForDelegation  = $uac.TrustedForDelegation
                    DoesNotRequirePreAuth = $uac.DoesNotRequirePreAuth
                    UacRaw                = $uac.UacRaw
                    AdminCount            = Get-LdapScalar -Properties $props -AttributeName 'admincount'
                    HasSpn                = ($spnCount -gt 0)
                    WhenCreatedUtc        = if ($whenCreated -is [DateTime]) { $whenCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null }
                    WhenChangedUtc        = if ($whenChanged -is [DateTime]) { $whenChanged.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null }
                    PasswordLastSetUtc    = ConvertFrom-AdFileTime -FileTime (Get-LdapScalar -Properties $props -AttributeName 'pwdlastset')
                    # lastLogonTimestamp lags 9-14 days by design; use -ExactLastLogon for per-DC lastLogon.
                    LastLogonTimestampUtc = if ($null -ne $lastLogonIso) { $lastLogonIso } else { 'unavailable' }
                    ExactLastLogonUtc     = $resolvedLogon.ExactLastLogonUtc
                    LastLogonSource       = $resolvedLogon.LastLogonSource
                    AccountExpiresUtc     = ConvertFrom-AdFileTime -FileTime (Get-LdapScalar -Properties $props -AttributeName 'accountexpires')
                    DistinguishedName     = [string](Get-LdapScalar -Properties $props -AttributeName 'distinguishedname')
                })
            }
        }
        finally {
            $userResults.Dispose()
            $userSearcher.Dispose()
        }

        foreach ($groupName in $PrivilegedGroupNames) {
            $groupSearcher = [System.DirectoryServices.DirectorySearcher]::new($rootEntry)
            $groupSearcher.Filter = "(&(objectCategory=group)(samAccountName=$(Escape-LdapFilterValue $groupName)))"
            $groupSearcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
            foreach ($attr in @('distinguishedname', 'objectsid', 'member')) { [void]$groupSearcher.PropertiesToLoad.Add($attr) }

            $groupHit = $groupSearcher.FindOne()
            $groupSearcher.Dispose()
            if ($null -eq $groupHit) { continue }

            $groupDn = [string](Get-LdapScalar -Properties $groupHit.Properties -AttributeName 'distinguishedname')
            $directDns = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)

            if ($groupHit.Properties.Contains('member')) {
                foreach ($memberDn in $groupHit.Properties['member']) {
                    $dnStr = [string]$memberDn
                    [void]$directDns.Add($dnStr)

                    # Cross-forest ForeignSecurityPrincipals are skipped by LDAP_MATCHING_RULE_IN_CHAIN.
                    if ($dnStr -match 'CN=ForeignSecurityPrincipals,') {
                        $fspSid = if ($dnStr -match '^CN=(S-1-[0-9-]+),') { $Matches[1] } else { '' }
                        $privMembers.Add([PSCustomObject]@{
                            Domain                     = $resolvedDomain
                            PrivilegedGroup            = $groupName
                            MemberSamAccountName       = ''
                            MemberObjectClass          = 'foreignSecurityPrincipal'
                            MemberSid                  = $fspSid
                            IsEnabled                  = $null
                            IsDirectMember             = $true
                            IsForeignSecurityPrincipal = $true
                            MemberDistinguishedName    = $dnStr
                        })
                    }
                }
            }

            $chainSearcher = [System.DirectoryServices.DirectorySearcher]::new($rootEntry)
            $chainSearcher.Filter = "(&(|(objectCategory=person)(objectCategory=computer))(memberOf:1.2.840.113556.1.4.1941:=$(Escape-LdapFilterValue $groupDn)))"
            $chainSearcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
            $chainSearcher.PageSize = 1000
            $chainSearcher.CacheResults = $false
            foreach ($attr in @('samaccountname', 'objectclass', 'objectsid', 'useraccountcontrol', 'distinguishedname')) {
                [void]$chainSearcher.PropertiesToLoad.Add($attr)
            }

            $chainResults = $chainSearcher.FindAll()
            try {
                foreach ($memberHit in $chainResults) {
                    $mProps = $memberHit.Properties
                    $mDn = [string](Get-LdapScalar -Properties $mProps -AttributeName 'distinguishedname')
                    $mSidBytes = Get-LdapScalar -Properties $mProps -AttributeName 'objectsid'
                    $mSid = if ($mSidBytes -is [byte[]]) { [System.Security.Principal.SecurityIdentifier]::new($mSidBytes, 0).Value } else { '' }
                    $mUacRaw = Get-LdapScalar -Properties $mProps -AttributeName 'useraccountcontrol'
                    $mEnabled = if ($null -ne $mUacRaw) { -not [bool]([int]$mUacRaw -band 0x0002) } else { $null }
                    $mClass = if ($mProps.Contains('objectclass') -and $mProps['objectclass'].Count -gt 0) {
                        [string]$mProps['objectclass'][$mProps['objectclass'].Count - 1]
                    } else { '' }

                    $privMembers.Add([PSCustomObject]@{
                        Domain                     = $resolvedDomain
                        PrivilegedGroup            = $groupName
                        MemberSamAccountName       = [string](Get-LdapScalar -Properties $mProps -AttributeName 'samaccountname')
                        MemberObjectClass          = $mClass
                        MemberSid                  = $mSid
                        IsEnabled                  = $mEnabled
                        IsDirectMember             = $directDns.Contains($mDn)
                        IsForeignSecurityPrincipal = $false
                        MemberDistinguishedName    = $mDn
                    })
                }
            }
            finally {
                $chainResults.Dispose()
                $chainSearcher.Dispose()
            }
        }

        $policySearcher = [System.DirectoryServices.DirectorySearcher]::new($rootEntry)
        $policySearcher.Filter = '(objectClass=domainDNS)'
        $policySearcher.SearchScope = [System.DirectoryServices.SearchScope]::Base
        foreach ($attr in @('minpwdlength', 'pwdhistorylength', 'maxpwdage', 'minpwdage', 'lockoutthreshold', 'lockoutduration', 'lockoutobservationwindow', 'pwdproperties', 'distinguishedname')) {
            [void]$policySearcher.PropertiesToLoad.Add($attr)
        }
        $domainPolicyHit = $policySearcher.FindOne()
        $policySearcher.Dispose()

        if ($null -ne $domainPolicyHit) {
            $dp = $domainPolicyHit.Properties
            $pwdProps = [int](Get-LdapScalar -Properties $dp -AttributeName 'pwdproperties')
            $policies.Add([PSCustomObject]@{
                Domain                     = $resolvedDomain
                PolicyType                 = 'DefaultDomainPolicy'
                PolicyName                 = $resolvedDomain
                Precedence                 = $null
                MinPasswordLength          = Get-LdapScalar -Properties $dp -AttributeName 'minpwdlength'
                PasswordHistoryCount       = Get-LdapScalar -Properties $dp -AttributeName 'pwdhistorylength'
                MaxPasswordAgeMinutes      = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $dp -AttributeName 'maxpwdage')
                MinPasswordAgeMinutes      = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $dp -AttributeName 'minpwdage')
                LockoutThreshold           = Get-LdapScalar -Properties $dp -AttributeName 'lockoutthreshold'
                LockoutDurationMinutes     = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $dp -AttributeName 'lockoutduration')
                LockoutObservationMinutes  = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $dp -AttributeName 'lockoutobservationwindow')
                ComplexityEnabled          = [bool]($pwdProps -band 0x01)
                ReversibleEncryptionStored = [bool]($pwdProps -band 0x10)
                AppliesTo                  = $rootDn
            })
        }

        $psoSearcher = [System.DirectoryServices.DirectorySearcher]::new($rootEntry)
        $psoSearcher.Filter = '(objectClass=msDS-PasswordSettings)'
        $psoSearcher.SearchScope = [System.DirectoryServices.SearchScope]::Subtree
        foreach ($attr in @('cn', 'msds-passwordsettingsprecedence', 'msds-minimumpasswordlength', 'msds-passwordhistorylength', 'msds-maximumpasswordage', 'msds-minimumpasswordage', 'msds-lockoutthreshold', 'msds-lockoutduration', 'msds-lockoutobservationwindow', 'msds-passwordcomplexityenabled', 'msds-passwordreversibleencryptionenabled', 'msds-psoappliesto')) {
            [void]$psoSearcher.PropertiesToLoad.Add($attr)
        }

        $psoResults = $psoSearcher.FindAll()
        try {
            foreach ($psoHit in $psoResults) {
                $pp = $psoHit.Properties
                $applies = if ($pp.Contains('msds-psoappliesto')) { (@($pp['msds-psoappliesto']) -join '; ') } else { '' }
                $policies.Add([PSCustomObject]@{
                    Domain                     = $resolvedDomain
                    PolicyType                 = 'FineGrainedPSO'
                    PolicyName                 = [string](Get-LdapScalar -Properties $pp -AttributeName 'cn')
                    Precedence                 = Get-LdapScalar -Properties $pp -AttributeName 'msds-passwordsettingsprecedence'
                    MinPasswordLength          = Get-LdapScalar -Properties $pp -AttributeName 'msds-minimumpasswordlength'
                    PasswordHistoryCount       = Get-LdapScalar -Properties $pp -AttributeName 'msds-passwordhistorylength'
                    MaxPasswordAgeMinutes      = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $pp -AttributeName 'msds-maximumpasswordage')
                    MinPasswordAgeMinutes      = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $pp -AttributeName 'msds-minimumpasswordage')
                    LockoutThreshold           = Get-LdapScalar -Properties $pp -AttributeName 'msds-lockoutthreshold'
                    LockoutDurationMinutes     = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $pp -AttributeName 'msds-lockoutduration')
                    LockoutObservationMinutes  = ConvertFrom-AdDurationMinutes (Get-LdapScalar -Properties $pp -AttributeName 'msds-lockoutobservationwindow')
                    ComplexityEnabled          = [bool](Get-LdapScalar -Properties $pp -AttributeName 'msds-passwordcomplexityenabled')
                    ReversibleEncryptionStored = [bool](Get-LdapScalar -Properties $pp -AttributeName 'msds-passwordreversibleencryptionenabled')
                    AppliesTo                  = $applies
                })
            }
        }
        finally {
            $psoResults.Dispose()
            $psoSearcher.Dispose()
        }
    }
    finally {
        $rootEntry.Dispose()
    }

    $adStatus = 'COLLECTED'
    $adReason = ''
    $dcNote = ''
    if ($ExactLastLogon) {
        $totalDcs = $dcsQueried.Count + $dcsUnreachable.Count
        if ($dcsQueried.Count -eq 0) {
            $adStatus = 'PARTIAL'
            $adReason = 'No domain controllers responded to ExactLastLogon queries; used lastLogonTimestamp.'
            $dcNote = "; exact lastLogon unavailable (0/$totalDcs DCs)"
        }
        elseif ($dcsUnreachable.Count -gt 0) {
            $adStatus = 'PARTIAL'
            $adReason = "ExactLastLogon could not reach: $($dcsUnreachable -join ', ')"
            $dcNote = "; exact lastLogon from $($dcsQueried.Count)/$totalDcs DCs"
        }
        else {
            $dcNote = "; exact lastLogon from $($dcsQueried.Count)/$totalDcs DCs"
        }
    }

    return [PSCustomObject]@{
        Status               = $adStatus
        Reason               = $adReason
        Detail               = "$($users.Count) users, $($privMembers.Count) privileged memberships, $($policies.Count) password policies ($resolvedDomain$dcNote)."
        Domain               = $resolvedDomain
        ExactLastLogon       = [bool]$ExactLastLogon
        DcsQueried           = $dcsQueried
        DcsUnreachable       = $dcsUnreachable
        Users                = @($users | Sort-Object -Property SamAccountName, ObjectSid)
        PrivilegedMembers    = @($privMembers | Sort-Object -Property PrivilegedGroup, MemberSamAccountName, MemberSid)
        DomainPasswordPolicy = @($policies | Sort-Object -Property PolicyType, Precedence, PolicyName)
    }
}

function Get-ComProperty {
    param([object]$ComObject, [string]$PropertyName)

    return $ComObject.GetType().InvokeMember(
        $PropertyName,
        [System.Reflection.BindingFlags]::GetProperty,
        $null,
        $ComObject,
        $null
    )
}

function Get-LocalHostAccessEvidence {
    [CmdletBinding()]
    param()

    $hostName = $env:COMPUTERNAME
    $localUsers = [System.Collections.Generic.List[object]]::new()
    $localAdmins = [System.Collections.Generic.List[object]]::new()
    $auditPolicies = [System.Collections.Generic.List[object]]::new()

    if (Get-Command -Name 'Get-LocalUser' -ErrorAction SilentlyContinue) {
        foreach ($acct in (Get-LocalUser)) {
            $localUsers.Add([PSCustomObject]@{
                HostName           = $hostName
                AccountName        = $acct.Name
                Sid                = $acct.SID.Value
                IsEnabled          = [bool]$acct.Enabled
                PasswordRequired   = [bool]$acct.PasswordRequired
                UserMayChangePwd   = [bool]$acct.UserMayChangePassword
                PasswordLastSetUtc = if ($acct.PasswordLastSet) { $acct.PasswordLastSet.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null }
                PasswordExpiresUtc = if ($acct.PasswordExpires) { $acct.PasswordExpires.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null }
                LastLogonUtc       = if ($acct.LastLogon) { $acct.LastLogon.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } else { 'unavailable' }
                AccountExpiresUtc  = if ($acct.AccountExpires) { $acct.AccountExpires.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null }
                PrincipalSource    = [string]$acct.PrincipalSource
                Description        = [string]$acct.Description
            })
        }
    }
    else {
        foreach ($acct in (Get-CimInstance -ClassName 'Win32_UserAccount' -Filter 'LocalAccount = TRUE')) {
            $localUsers.Add([PSCustomObject]@{
                HostName           = $hostName
                AccountName        = [string]$acct.Name
                Sid                = [string]$acct.SID
                IsEnabled          = -not [bool]$acct.Disabled
                PasswordRequired   = [bool]$acct.PasswordRequired
                UserMayChangePwd   = [bool]$acct.PasswordChangeable
                PasswordLastSetUtc = $null
                PasswordExpiresUtc = $null
                LastLogonUtc       = 'unavailable'
                AccountExpiresUtc  = $null
                PrincipalSource    = 'Local'
                Description        = [string]$acct.Description
            })
        }
    }

    # Resolve Administrators via S-1-5-32-544 and WinNT ADSI so localized group names work and
    # orphaned SIDs are reported instead of triggering Get-LocalGroupMember's comparison crash.
    $adminSid = [System.Security.Principal.SecurityIdentifier]::new('S-1-5-32-544')
    $adminGroupLeaf = ($adminSid.Translate([System.Security.Principal.NTAccount]).Value -split '\\')[-1]

    $adsiGroup = [ADSI]"WinNT://./$adminGroupLeaf,group"
    foreach ($rawMember in $adsiGroup.Invoke('Members')) {
        $sidBytes = Get-ComProperty -ComObject $rawMember -PropertyName 'objectSid'
        $memberClass = [string](Get-ComProperty -ComObject $rawMember -PropertyName 'Class')
        $adsPath = [string](Get-ComProperty -ComObject $rawMember -PropertyName 'ADsPath')

        $sidObj = [System.Security.Principal.SecurityIdentifier]::new([byte[]]$sidBytes, 0)
        $sidValue = $sidObj.Value
        $isOrphaned = $false
        $resolvedName = ''

        try {
            $resolvedName = $sidObj.Translate([System.Security.Principal.NTAccount]).Value
        }
        catch [System.Security.Principal.IdentityNotMappedException] {
            $isOrphaned = $true
            $resolvedName = $sidValue
        }

        $localAdmins.Add([PSCustomObject]@{
            HostName       = $hostName
            GroupName      = $adminGroupLeaf
            GroupSid       = 'S-1-5-32-544'
            PrincipalName  = $resolvedName
            PrincipalSid   = $sidValue
            MemberClass    = if ($isOrphaned) { 'UnresolvedSid' } else { $memberClass }
            IsOrphanedSid  = $isOrphaned
            IsBuiltInAdmin = ($sidValue.EndsWith('-500', [System.StringComparison]::Ordinal) -and $resolvedName.StartsWith("$hostName\", [System.StringComparison]::OrdinalIgnoreCase))
            AdsiPath       = $adsPath
        })
    }

    $passwordPolicy = @(Get-Win32PasswordModals)

    # PS 5.1 turns native stderr into terminating ErrorRecords when $ErrorActionPreference is 'Stop'.
    $auditPolicyStatus = 'COLLECTED'
    $auditPolicyReason = ''
    $prevEap = $ErrorActionPreference
    try {
        $ErrorActionPreference = 'Continue'
        $auditPolRaw = & auditpol.exe /get /category:* /r 2>&1
        $auditExitCode = $LASTEXITCODE
    }
    finally {
        $ErrorActionPreference = $prevEap
    }

    if ($auditExitCode -ne 0) {
        $auditPolicyStatus = 'NOT_COLLECTED'
        $auditPolicyReason = 'Access denied (requires elevation)'
    }
    else {
        $csvLines = @($auditPolRaw | Where-Object { $_ -is [string] -and -not [string]::IsNullOrWhiteSpace($_) })
        if ($csvLines.Count -gt 1) {
            foreach ($row in ($csvLines | ConvertFrom-Csv)) {
                $auditPolicies.Add([PSCustomObject]@{
                    HostName         = $hostName
                    PolicyTarget     = [string]$row.'Policy Target'
                    Subcategory      = [string]$row.'Subcategory'
                    SubcategoryGuid  = [string]$row.'Subcategory GUID'
                    InclusionSetting = [string]$row.'Inclusion Setting'
                    ExclusionSetting = [string]$row.'Exclusion Setting'
                })
            }
        }
    }

    $overallStatus = if ($auditPolicyStatus -eq 'COLLECTED') { 'COLLECTED' } else { 'PARTIAL' }
    $detailText = if ($auditPolicyStatus -eq 'COLLECTED') {
        "$($localUsers.Count) local users, $($localAdmins.Count) administrators, $($auditPolicies.Count) audit subcategories."
    }
    else {
        "$($localUsers.Count) local users, $($localAdmins.Count) administrators. Audit policy not collected (requires elevation)."
    }

    return [PSCustomObject]@{
        Status              = $overallStatus
        AuditPolicyStatus   = $auditPolicyStatus
        AuditPolicyReason   = $auditPolicyReason
        Detail              = $detailText
        LocalUsers          = @($localUsers | Sort-Object -Property AccountName, Sid)
        LocalAdmins         = @($localAdmins | Sort-Object -Property PrincipalSid, PrincipalName)
        LocalPasswordPolicy = $passwordPolicy
        AuditPolicy         = @($auditPolicies | Sort-Object -Property Subcategory, SubcategoryGuid)
    }
}

function Get-EventDataMap {
    param([System.Diagnostics.Eventing.Reader.EventRecord]$Record)

    $map = @{}
    $xml = [xml]$Record.ToXml()
    $eventNode = $xml.DocumentElement
    if ($null -eq $eventNode) { return $map }

    # Event ID 1102 (AuditLogCleared) stores subject fields under <UserData><LogFileCleared> instead of <EventData>.
    foreach ($dataNode in $eventNode.SelectNodes("./*[local-name()='EventData']/*[local-name()='Data']")) {
        $nameAttr = $dataNode.Attributes['Name']
        if ($null -ne $nameAttr) {
            $map[$nameAttr.Value] = $dataNode.InnerText
        }
    }

    foreach ($userField in $eventNode.SelectNodes("./*[local-name()='UserData']/*/*")) {
        if (-not $map.ContainsKey($userField.LocalName)) {
            $map[$userField.LocalName] = $userField.InnerText
        }
    }

    return $map
}

function Get-SecurityChangeEvents {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][DateTimeOffset]$PeriodStartUtc,
        [Parameter(Mandatory)][DateTimeOffset]$PeriodEndUtc,
        [int[]]$EventIds = @(1102, 4720, 4722, 4725, 4726, 4728, 4729, 4732, 4733, 4756, 4757),
        [int]$MaxEvents = 25000
    )

    $eventLabels = @{
        1102 = 'AuditLogCleared'
        4720 = 'UserCreated'
        4722 = 'UserEnabled'
        4725 = 'UserDisabled'
        4726 = 'UserDeleted'
        4728 = 'GlobalGroupMemberAdded'
        4729 = 'GlobalGroupMemberRemoved'
        4732 = 'LocalGroupMemberAdded'
        4733 = 'LocalGroupMemberRemoved'
        4756 = 'UniversalGroupMemberAdded'
        4757 = 'UniversalGroupMemberRemoved'
    }

    # Probe log readability and retention boundary before filtering; FilterHashtable can surface
    # NoMatchingEventsFound instead of UnauthorizedAccessException when called without elevation.
    $oldestAvailableUtc = $null
    $coversFullPeriod = $false
    try {
        $oldestEvent = Get-WinEvent -LogName 'Security' -Oldest -MaxEvents 1 -ErrorAction Stop
        if ($null -ne $oldestEvent -and $null -ne $oldestEvent.TimeCreated) {
            $oldestAvailableUtc = [DateTimeOffset]$oldestEvent.TimeCreated.ToUniversalTime()
            $coversFullPeriod = ($oldestAvailableUtc -le $PeriodStartUtc)
        }
    }
    catch [System.Exception] {
        if ($_.Exception -is [System.UnauthorizedAccessException] -or
            $_.FullyQualifiedErrorId -like 'System.UnauthorizedAccessException,*' -or
            $_.Exception.Message -match 'Access is denied|unauthorized operation') {
            return [PSCustomObject]@{
                Status                  = 'NOT_COLLECTED'
                Reason                  = 'Access denied (requires elevation or Event Log Readers)'
                Detail                  = 'Security log not collected (access denied; requires elevation).'
                OldestAvailableEventUtc = $null
                CoversFullPeriod        = $false
                Truncated               = $false
                Events                  = @()
            }
        }
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {
            return [PSCustomObject]@{
                Status                  = 'PARTIAL_LOG_COVERAGE'
                Reason                  = 'Security log contains no retained events'
                Detail                  = '0 events; Security log is empty and does not cover the requested period.'
                OldestAvailableEventUtc = $null
                CoversFullPeriod        = $false
                Truncated               = $false
                Events                  = @()
            }
        }
        throw
    }

    $oldestDateLabel = if ($null -ne $oldestAvailableUtc) { $oldestAvailableUtc.ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture) } else { 'unknown' }
    $oldestIso = if ($null -ne $oldestAvailableUtc) { $oldestAvailableUtc.ToString('yyyy-MM-ddTHH:mm:ssZ', [System.Globalization.CultureInfo]::InvariantCulture) } else { $null }
    $periodStartLabel = $PeriodStartUtc.ToUniversalTime().ToString('yyyy-MM-dd', [System.Globalization.CultureInfo]::InvariantCulture)

    $filter = @{
        LogName   = 'Security'
        Id        = $EventIds
        StartTime = $PeriodStartUtc.LocalDateTime
        EndTime   = $PeriodEndUtc.LocalDateTime
    }

    $records = [System.Collections.Generic.List[object]]::new()
    $rawEvents = $null

    try {
        $rawEvents = Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop
    }
    catch [System.Exception] {
        if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound,*') {
            if ($coversFullPeriod) {
                return [PSCustomObject]@{
                    Status                  = 'NO_EVENTS_IN_WINDOW'
                    Reason                  = ''
                    Detail                  = "0 matching events. Log retained back to $oldestDateLabel (covers full period)."
                    OldestAvailableEventUtc = $oldestIso
                    CoversFullPeriod        = $true
                    Truncated               = $false
                    Events                  = @()
                }
            }
            return [PSCustomObject]@{
                Status                  = 'PARTIAL_LOG_COVERAGE'
                Reason                  = "Log only retained back to $oldestDateLabel"
                Detail                  = "0 matching events. Log only goes back to $oldestDateLabel (period starts $periodStartLabel)."
                OldestAvailableEventUtc = $oldestIso
                CoversFullPeriod        = $false
                Truncated               = $false
                Events                  = @()
            }
        }
        if ($_.Exception -is [System.UnauthorizedAccessException] -or $_.Exception.Message -match 'Access is denied|unauthorized operation') {
            return [PSCustomObject]@{
                Status                  = 'NOT_COLLECTED'
                Reason                  = 'Access denied (requires elevation or Event Log Readers)'
                Detail                  = 'Security log not collected (access denied; requires elevation).'
                OldestAvailableEventUtc = $null
                CoversFullPeriod        = $false
                Truncated               = $false
                Events                  = @()
            }
        }
        throw
    }

    foreach ($evt in $rawEvents) {
        $fields = Get-EventDataMap -Record $evt
        $eventTimeUtc = if ($evt.TimeCreated) {
            $evt.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [System.Globalization.CultureInfo]::InvariantCulture)
        } else { '' }

        $actorDomain = if ($fields.ContainsKey('SubjectDomainName')) { $fields['SubjectDomainName'] } else { '' }
        $actorUser = if ($fields.ContainsKey('SubjectUserName')) { $fields['SubjectUserName'] } else { '' }
        $targetDomain = if ($fields.ContainsKey('TargetDomainName')) { $fields['TargetDomainName'] } else { '' }
        $targetUser = if ($fields.ContainsKey('TargetUserName')) { $fields['TargetUserName'] } else { '' }

        $records.Add([PSCustomObject]@{
            EventTimeUtc  = $eventTimeUtc
            RecordId      = $evt.RecordId
            HostName      = $evt.MachineName
            EventId       = $evt.Id
            Action        = if ($eventLabels.ContainsKey($evt.Id)) { $eventLabels[$evt.Id] } else { "Event$($evt.Id)" }
            ActorAccount  = if ($actorDomain) { "$actorDomain\$actorUser" } else { $actorUser }
            ActorSid      = if ($fields.ContainsKey('SubjectUserSid')) { $fields['SubjectUserSid'] } else { '' }
            TargetAccount = if ($targetDomain) { "$targetDomain\$targetUser" } else { $targetUser }
            TargetSid     = if ($fields.ContainsKey('TargetSid')) { $fields['TargetSid'] } else { '' }
            MemberName    = if ($fields.ContainsKey('MemberName')) { $fields['MemberName'] } else { '' }
            MemberSid     = if ($fields.ContainsKey('MemberSid')) { $fields['MemberSid'] } else { '' }
        })
    }

    $truncated = ($records.Count -ge $MaxEvents)
    $status = if ($truncated) { 'COLLECTED_TRUNCATED' } elseif (-not $coversFullPeriod) { 'PARTIAL_LOG_COVERAGE' } else { 'COLLECTED' }
    $coverageNote = if ($coversFullPeriod) { "Log retained back to $oldestDateLabel (covers full period)." } else { "Log only goes back to $oldestDateLabel (period starts $periodStartLabel)." }
    $truncNote = if ($truncated) { " Truncated at $MaxEvents events." } else { '' }

    return [PSCustomObject]@{
        Status                  = $status
        Reason                  = if (-not $coversFullPeriod) { "Log only retained back to $oldestDateLabel" } else { '' }
        Detail                  = "$($records.Count) events. $coverageNote$truncNote"
        OldestAvailableEventUtc = $oldestIso
        CoversFullPeriod        = $coversFullPeriod
        Truncated               = $truncated
        Events                  = @($records | Sort-Object -Property EventTimeUtc, RecordId)
    }
}
