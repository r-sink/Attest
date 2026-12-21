// ITGC AC-03: Terminated User List vs. Active Directory User Reconciliation
// Performs a waterfall match (EmployeeId -> Email/UPN) without collapsing secondary/admin AD accounts per person.
let
    BundlePath = pBundlePath,
    TerminationsCsvPath = pTerminationsCsvPath,
    RevocationSlaHours = 24,
    // AD lastLogonTimestamp lags up to 14 days via replication; buffer prevents false post-term logon flags.
    ReplicationSkewBufferDays = 14,

    NormalizedRoot = Text.TrimEnd(Text.Replace(BundlePath, "/", "\"), "\") & "\",
    Manifest = Json.Document(File.Contents(NormalizedRoot & "manifest.json")),
    AsOfUtc = DateTimeZone.FromText(Manifest[collected_at_utc_end], "en-US"),

    NormKey = (val as nullable text) as nullable text =>
        let
            trimmed = if val = null then "" else Text.Lower(Text.Trim(val))
        in
            if trimmed = "" then null else trimmed,

    ParseUtc = (val as nullable text) as nullable datetimezone =>
        if val = null or Text.Trim(val) = "" or Text.Lower(Text.Trim(val)) = "unavailable" then null else DateTimeZone.FromText(val, "en-US"),

    ParseBool = (val as nullable text) as nullable logical =>
        if val = null or Text.Trim(val) = "" then null else Logical.FromText(Text.Lower(Text.Trim(val))),

    TermRaw = Csv.Document(File.Contents(TerminationsCsvPath), [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]),
    TermHeaders = Table.PromoteHeaders(TermRaw, [PromoteAllScalars = true]),
    TermClean = Table.Buffer(
        Table.TransformColumns(
            Table.AddColumn(
                Table.AddColumn(TermHeaders, "_TermEmpKey", each NormKey([EmployeeId]), type nullable text),
                "_TermEmailKey", each NormKey([WorkEmail]), type nullable text
            ),
            {
                {"TerminationDateUtc", ParseUtc, type nullable datetimezone},
                {"RehireDateUtc", ParseUtc, type nullable datetimezone}
            }
        )
    ),

    AdRaw = Csv.Document(File.Contents(NormalizedRoot & "artifacts\ad-users.csv"), [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]),
    AdHeaders = Table.PromoteHeaders(AdRaw, [PromoteAllScalars = true]),
    AdClean = Table.Buffer(
        Table.TransformColumns(
            Table.AddColumn(
                Table.AddColumn(
                    Table.AddColumn(AdHeaders, "_AdEmpKey", each NormKey([EmployeeId]), type nullable text),
                    "_AdUpnKey", each NormKey([UserPrincipalName]), type nullable text
                ),
                "_AdMailKey", each NormKey([Mail]), type nullable text
            ),
            {
                {"IsEnabled", ParseBool, type nullable logical},
                {"WhenChangedUtc", ParseUtc, type nullable datetimezone},
                {"LastLogonTimestampUtc", ParseUtc, type nullable datetimezone}
            }
        )
    ),

    // Match on EmployeeId first so secondary/admin accounts sharing an EmployeeId are preserved.
    TermWithEmp = Table.SelectRows(TermClean, each [_TermEmpKey] <> null),
    AdWithEmp = Table.SelectRows(AdClean, each [_AdEmpKey] <> null),
    EmpMatchesRaw = Table.NestedJoin(TermWithEmp, {"_TermEmpKey"}, AdWithEmp, {"_AdEmpKey"}, "AdMatch", JoinKind.Inner),
    EmpMatches = Table.AddColumn(
        Table.ExpandTableColumn(
            EmpMatchesRaw, "AdMatch",
            {"SamAccountName", "UserPrincipalName", "ObjectSid", "IsEnabled", "WhenChangedUtc", "LastLogonTimestampUtc", "DistinguishedName"}
        ),
        "MatchBasis", each "EmployeeId", type text
    ),

    MatchedTermEmpKeys = List.Buffer(List.Distinct(EmpMatches[_TermEmpKey])),
    MatchedAdSids = List.Buffer(List.Distinct(EmpMatches[ObjectSid])),

    TermRemaining = Table.SelectRows(
        TermClean,
        each [_TermEmailKey] <> null and (([_TermEmpKey] = null) or not List.Contains(MatchedTermEmpKeys, [_TermEmpKey]))
    ),
    AdRemaining = Table.SelectRows(AdClean, each not List.Contains(MatchedAdSids, [ObjectSid])),
    AdRemainingKeyed = Table.AddColumn(
        AdRemaining, "_AdFallbackEmail",
        each if [_AdMailKey] <> null then [_AdMailKey] else [_AdUpnKey],
        type nullable text
    ),
    EmailMatchesRaw = Table.NestedJoin(
        TermRemaining, {"_TermEmailKey"},
        Table.SelectRows(AdRemainingKeyed, each [_AdFallbackEmail] <> null), {"_AdFallbackEmail"},
        "AdMatch", JoinKind.Inner
    ),
    EmailMatches = Table.AddColumn(
        Table.ExpandTableColumn(
            EmailMatchesRaw, "AdMatch",
            {"SamAccountName", "UserPrincipalName", "ObjectSid", "IsEnabled", "WhenChangedUtc", "LastLogonTimestampUtc", "DistinguishedName"}
        ),
        "MatchBasis", each "EmailOrUpn", type text
    ),

    CombinedMatches = Table.Combine({EmpMatches, EmailMatches}),

    Evaluated = Table.AddColumn(
        CombinedMatches,
        "Assessment",
        (r as record) as record =>
            let
                termUtc = r[TerminationDateUtc],
                rehireUtc = r[RehireDateUtc],
                isRehired = rehireUtc <> null and termUtc <> null and rehireUtc > termUtc,
                slaDeadline = if termUtc = null then null else termUtc + #duration(0, RevocationSlaHours, 0, 0),
                hoursPastTerm = if termUtc = null then null else Duration.TotalHours(AsOfUtc - termUtc),
                postTermLogon =
                    r[LastLogonTimestampUtc] <> null and
                    termUtc <> null and
                    r[LastLogonTimestampUtc] > (termUtc + #duration(ReplicationSkewBufferDays, 0, 0, 0)),
                result =
                    if isRehired then "EXCLUDED_REHIRED"
                    else if termUtc = null then "REVIEW_MISSING_TERM_DATE"
                    else if r[IsEnabled] = true and AsOfUtc > slaDeadline then "EXCEPTION_ACTIVE_POST_TERM"
                    else if r[IsEnabled] = true and AsOfUtc <= slaDeadline then "PENDING_WITHIN_SLA"
                    else if postTermLogon then "EXCEPTION_POST_TERM_LOGON"
                    else "PASS_DISABLED"
            in
                [
                    AsOfUtc = AsOfUtc,
                    HoursPastTermination = if hoursPastTerm = null then null else Number.Round(hoursPastTerm, 1),
                    SlaDeadlineUtc = slaDeadline,
                    TestResult = result
                ],
        type [
            AsOfUtc = datetimezone,
            HoursPastTermination = nullable number,
            SlaDeadlineUtc = nullable datetimezone,
            TestResult = text
        ]
    ),

    Final = Table.RemoveColumns(
        Table.ExpandRecordColumn(Evaluated, "Assessment", {"AsOfUtc", "HoursPastTermination", "SlaDeadlineUtc", "TestResult"}),
        {"_TermEmpKey", "_TermEmailKey"}
    ),
    Sorted = Table.Sort(Final, {{"TestResult", Order.Ascending}, {"TerminationDateUtc", Order.Descending}, {"SamAccountName", Order.Ascending}})
in
    Sorted
