// AD user and privileged group exception checks.
// Uses collected_at_utc_end from manifest.json so aging stays consistent if reopened later.
let
    // Bind pBundlePath to a workbook parameter in Excel / Power BI
    BundlePath = pBundlePath,
    InactivityThresholdDays = 90,
    NewAccountGraceDays = 14,
    ServiceAccountOuMarkers = {"OU=Service Accounts", "OU=SvcAccounts"},

    NormalizedRoot = Text.TrimEnd(Text.Replace(BundlePath, "/", "\"), "\") & "\",
    Manifest = Json.Document(File.Contents(NormalizedRoot & "manifest.json")),
    AsOfUtc = DateTimeZone.FromText(Manifest[collected_at_utc_end], "en-US"),

    ParseUtc = (val as nullable text) as nullable datetimezone =>
        if val = null or Text.Trim(val) = "" or Text.Lower(Text.Trim(val)) = "unavailable" then null else DateTimeZone.FromText(val, "en-US"),

    ParseBool = (val as nullable text) as nullable logical =>
        if val = null or Text.Trim(val) = "" then null else Logical.FromText(Text.Lower(Text.Trim(val))),

    UsersCsv = Csv.Document(
        File.Contents(NormalizedRoot & "artifacts\ad-users.csv"),
        [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]
    ),
    UsersHeaders = Table.PromoteHeaders(UsersCsv, [PromoteAllScalars = true]),
    UsersTyped = Table.TransformColumns(
        UsersHeaders,
        {
            {"IsEnabled", ParseBool, type nullable logical},
            {"PasswordNeverExpires", ParseBool, type nullable logical},
            {"PasswordNotRequired", ParseBool, type nullable logical},
            {"ReversibleEncryption", ParseBool, type nullable logical},
            {"SmartCardRequired", ParseBool, type nullable logical},
            {"TrustedForDelegation", ParseBool, type nullable logical},
            {"DoesNotRequirePreAuth", ParseBool, type nullable logical},
            {"HasSpn", ParseBool, type nullable logical},
            {"UacRaw", each if _ = null or _ = "" then null else Number.FromText(_, "en-US"), Int64.Type},
            {"AdminCount", each if _ = null or _ = "" then null else Number.FromText(_, "en-US"), Int64.Type},
            {"WhenCreatedUtc", ParseUtc, type nullable datetimezone},
            {"WhenChangedUtc", ParseUtc, type nullable datetimezone},
            {"PasswordLastSetUtc", ParseUtc, type nullable datetimezone},
            {"LastLogonTimestampUtc", ParseUtc, type nullable datetimezone},
            {"AccountExpiresUtc", ParseUtc, type nullable datetimezone}
        }
    ),

    PrivCsv = Csv.Document(
        File.Contents(NormalizedRoot & "artifacts\ad-privileged-members.csv"),
        [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]
    ),
    PrivHeaders = Table.PromoteHeaders(PrivCsv, [PromoteAllScalars = true]),
    PrivTyped = Table.TransformColumns(
        PrivHeaders,
        {
            {"IsDirectMember", ParseBool, type nullable logical},
            {"IsForeignSecurityPrincipal", ParseBool, type nullable logical}
        }
    ),
    PrivBySid = Table.Group(
        PrivTyped,
        {"MemberSid"},
        {
            {"PrivilegedGroups", each Text.Combine(List.Sort(List.Distinct([PrivilegedGroup])), "; "), type text},
            {"PrivilegedGroupCount", each List.Count(List.Distinct([PrivilegedGroup])), Int64.Type},
            {"HasNestedPrivilege", each List.AnyTrue(List.Transform([IsDirectMember], (d) => d = false)), type logical}
        }
    ),

    Joined = Table.NestedJoin(UsersTyped, {"ObjectSid"}, PrivBySid, {"MemberSid"}, "PrivInfo", JoinKind.LeftOuter),
    Expanded = Table.ExpandTableColumn(Joined, "PrivInfo", {"PrivilegedGroups", "PrivilegedGroupCount", "HasNestedPrivilege"}),

    Enriched = Table.AddColumn(
        Expanded,
        "AuditMetrics",
        (r as record) as record =>
            let
                enabled = r[IsEnabled] = true,
                dn = if r[DistinguishedName] = null then "" else r[DistinguishedName],
                isSvcOu = List.AnyTrue(List.Transform(ServiceAccountOuMarkers, (m) => Text.Contains(dn, m, Comparer.OrdinalIgnoreCase))),
                exactLogon = if Record.HasFields(r, "ExactLastLogonUtc") then ParseUtc(r[ExactLastLogonUtc]) else null,
                effectiveLogon = if exactLogon <> null then exactLogon else r[LastLogonTimestampUtc],
                daysSinceLogon = if effectiveLogon = null then null else Duration.TotalDays(AsOfUtc - effectiveLogon),
                daysSinceCreated = if r[WhenCreatedUtc] = null then null else Duration.TotalDays(AsOfUtc - r[WhenCreatedUtc]),
                daysSincePwdSet = if r[PasswordLastSetUtc] = null then null else Duration.TotalDays(AsOfUtc - r[PasswordLastSetUtc]),
                isPrivileged = r[PrivilegedGroupCount] <> null and r[PrivilegedGroupCount] > 0,

                // Dormant if past the logon window, or never logged in after the new-account grace period.
                isDormant = enabled and (
                    (daysSinceLogon <> null and daysSinceLogon > InactivityThresholdDays) or
                    (daysSinceLogon = null and daysSinceCreated <> null and daysSinceCreated > NewAccountGraceDays)
                ),
                flags = List.RemoveNulls({
                    if enabled and r[PasswordNotRequired] = true then "PASSWD_NOTREQD" else null,
                    if enabled and r[ReversibleEncryption] = true then "REVERSIBLE_ENCRYPTION" else null,
                    if enabled and r[DoesNotRequirePreAuth] = true then "ASREP_NO_PREAUTH" else null,
                    if enabled and r[TrustedForDelegation] = true then "UNCONSTRAINED_DELEGATION" else null,
                    if enabled and r[PasswordNeverExpires] = true and not isSvcOu then "NON_EXPIRING_INTERACTIVE_PWD" else null,
                    if isDormant and isPrivileged then "DORMANT_PRIVILEGED_ACCOUNT" else null,
                    if isDormant and not isPrivileged then "DORMANT_ENABLED_ACCOUNT" else null,
                    if enabled and r[HasNestedPrivilege] = true then "NESTED_PRIVILEGED_ACCESS" else null,
                    if enabled and r[AdminCount] = 1 and not isPrivileged then "ORPHANED_ADMINCOUNT_SDPROP" else null
                }),
                severity =
                    if List.ContainsAny(flags, {"PASSWD_NOTREQD", "REVERSIBLE_ENCRYPTION", "ASREP_NO_PREAUTH", "UNCONSTRAINED_DELEGATION", "DORMANT_PRIVILEGED_ACCOUNT"}) then "HIGH"
                    else if List.ContainsAny(flags, {"NESTED_PRIVILEGED_ACCESS", "NON_EXPIRING_INTERACTIVE_PWD", "DORMANT_ENABLED_ACCOUNT"}) then "MEDIUM"
                    else if List.Count(flags) > 0 then "LOW"
                    else "NONE"
            in
                [
                    AsOfUtc = AsOfUtc,
                    IsServiceAccountOu = isSvcOu,
                    DaysSinceLastLogon = if daysSinceLogon = null then null else Number.Round(daysSinceLogon, 1),
                    DaysSincePasswordSet = if daysSincePwdSet = null then null else Number.Round(daysSincePwdSet, 1),
                    ExceptionCount = List.Count(flags),
                    ExceptionCodes = Text.Combine(flags, "; "),
                    RiskSeverity = severity
                ],
        type [
            AsOfUtc = datetimezone,
            IsServiceAccountOu = logical,
            DaysSinceLastLogon = nullable number,
            DaysSincePasswordSet = nullable number,
            ExceptionCount = Int64.Type,
            ExceptionCodes = text,
            RiskSeverity = text
        ]
    ),

    ExpandedMetrics = Table.ExpandRecordColumn(
        Enriched,
        "AuditMetrics",
        {"AsOfUtc", "IsServiceAccountOu", "DaysSinceLastLogon", "DaysSincePasswordSet", "ExceptionCount", "ExceptionCodes", "RiskSeverity"}
    ),
    ExceptionsOnly = Table.SelectRows(ExpandedMetrics, each [ExceptionCount] > 0),
    SeverityRank = Table.AddColumn(
        ExceptionsOnly,
        "_SortRank",
        each if [RiskSeverity] = "HIGH" then 1 else if [RiskSeverity] = "MEDIUM" then 2 else 3,
        Int64.Type
    ),
    Sorted = Table.RemoveColumns(
        Table.Sort(SeverityRank, {{"_SortRank", Order.Ascending}, {"SamAccountName", Order.Ascending}}),
        {"_SortRank"}
    )
in
    Sorted
