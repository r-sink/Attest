// Reconciles a terminated-users CSV against ad-users.csv and local-users.csv.
// Accepts sample headers (UserId, Email, DepartureDateUtc, ReturnDateUtc) or HR headers (EmployeeId, WorkEmail, TerminationDateUtc, RehireDateUtc).
let
    BundlePath = pBundlePath,
    TerminationsCsvPath = pTerminationsCsvPath,
    RevocationSlaHours = 24,
    // AD lastLogonTimestamp lags up to 14 days; buffer avoids false post-termination flags.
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

    PickField = (r as record, candidates as list) as nullable text =>
        let
            vals = List.Transform(candidates, (c) => if Record.HasFields(r, c) then Record.Field(r, c) else null),
            nonEmpty = List.Select(vals, (v) => v <> null and Text.Trim(Text.From(v)) <> "")
        in
            if List.Count(nonEmpty) > 0 then Text.Trim(Text.From(nonEmpty{0})) else null,

    TermRaw = Csv.Document(File.Contents(TerminationsCsvPath), [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]),
    TermHeaders = Table.PromoteHeaders(TermRaw, [PromoteAllScalars = true]),
    TermIndexed = Table.AddIndexColumn(TermHeaders, "_RowId", 1, 1, Int64.Type),
    TermClean = Table.Buffer(
        Table.AddColumn(
            TermIndexed,
            "_Norm",
            (r as record) as record =>
                let
                    uid = PickField(r, {"UserId", "EmployeeId", "MemberId", "Id"}),
                    fullName = PickField(r, {"FullName", "Name", "DisplayName"}),
                    email = PickField(r, {"Email", "WorkEmail", "UserPrincipalName"}),
                    emailKey = NormKey(email),
                    emailPrefix = if emailKey <> null and Text.Contains(emailKey, "@") then Text.BeforeDelimiter(emailKey, "@") else null,
                    depUtc = ParseUtc(PickField(r, {"DepartureDateUtc", "TerminationDateUtc", "DepartureDate", "EndDate"})),
                    retUtc = ParseUtc(PickField(r, {"ReturnDateUtc", "RehireDateUtc", "ReturnDate"}))
                in
                    [
                        UserId = uid,
                        FullName = fullName,
                        Email = email,
                        TerminationDateUtc = depUtc,
                        RehireDateUtc = retUtc,
                        _TermEmpKey = NormKey(uid),
                        _TermEmailKey = emailKey,
                        _TermPrefixKey = emailPrefix,
                        _TermPrefixNoDot = if emailPrefix = null then null else Text.Replace(emailPrefix, ".", "")
                    ]
        )
    ),
    TermBase = Table.Buffer(
        Table.ExpandRecordColumn(
            Table.SelectColumns(TermClean, {"_RowId", "_Norm"}),
            "_Norm",
            {"UserId", "FullName", "Email", "TerminationDateUtc", "RehireDateUtc", "_TermEmpKey", "_TermEmailKey", "_TermPrefixKey", "_TermPrefixNoDot"}
        )
    ),

    ReadCsvOrEmpty = (relPath as text, expectedCols as list) as table =>
        let
            loaded = try Csv.Document(File.Contents(NormalizedRoot & relPath), [Delimiter = ",", Encoding = 65001, QuoteStyle = QuoteStyle.Csv]) otherwise null
        in
            if loaded = null then #table(expectedCols, {}) else Table.PromoteHeaders(loaded, [PromoteAllScalars = true]),

    AdHeaders = ReadCsvOrEmpty("artifacts\ad-users.csv", {"SamAccountName", "UserPrincipalName", "EmployeeId", "Mail", "ObjectSid", "IsEnabled", "WhenChangedUtc", "LastLogonTimestampUtc", "DistinguishedName"}),
    AdWithExactCols =
        let
            withExact = if Table.HasColumns(AdHeaders, "ExactLastLogonUtc") then AdHeaders else Table.AddColumn(AdHeaders, "ExactLastLogonUtc", each null, type nullable text),
            withSource = if Table.HasColumns(withExact, "LastLogonSource") then withExact else Table.AddColumn(withExact, "LastLogonSource", each null, type nullable text)
        in
            withSource,
    AdClean = Table.Buffer(
        Table.AddColumn(
            Table.TransformColumns(
                Table.AddColumn(
                    Table.AddColumn(
                        Table.AddColumn(AdWithExactCols, "_AdEmpKey", each NormKey([EmployeeId]), type nullable text),
                        "_AdUpnKey", each NormKey([UserPrincipalName]), type nullable text
                    ),
                    "_AdMailKey", each NormKey([Mail]), type nullable text
                ),
                {
                    {"IsEnabled", ParseBool, type nullable logical},
                    {"WhenChangedUtc", ParseUtc, type nullable datetimezone},
                    {"LastLogonTimestampUtc", ParseUtc, type nullable datetimezone},
                    {"ExactLastLogonUtc", ParseUtc, type nullable datetimezone}
                }
            ),
            "_EffectiveLastLogonUtc",
            each if [ExactLastLogonUtc] <> null then [ExactLastLogonUtc] else [LastLogonTimestampUtc],
            type nullable datetimezone
        )
    ),

    // Match EmployeeId first so secondary/admin accounts sharing an ID aren't dropped.
    TermWithEmp = Table.SelectRows(TermBase, each [_TermEmpKey] <> null),
    AdWithEmp = Table.SelectRows(AdClean, each [_AdEmpKey] <> null),
    EmpMatchesRaw = Table.NestedJoin(TermWithEmp, {"_TermEmpKey"}, AdWithEmp, {"_AdEmpKey"}, "AdMatch", JoinKind.Inner),
    EmpMatches = Table.AddColumn(
        Table.AddColumn(
            Table.ExpandTableColumn(
                EmpMatchesRaw, "AdMatch",
                {"SamAccountName", "ObjectSid", "IsEnabled", "_EffectiveLastLogonUtc", "LastLogonSource", "DistinguishedName"},
                {"SamAccountName", "ObjectSid", "IsEnabled", "LastLogonTimestampUtc", "LastLogonSource", "DistinguishedName"}
            ),
            "MatchSource", each "Directory", type text
        ),
        "MatchBasis", each "EmployeeId", type text
    ),

    MatchedAdRowIds = List.Buffer(List.Distinct(EmpMatches[_RowId])),
    MatchedAdSids = List.Buffer(List.Distinct(EmpMatches[ObjectSid])),

    TermForEmail = Table.SelectRows(TermBase, each [_TermEmailKey] <> null and not List.Contains(MatchedAdRowIds, [_RowId])),
    AdRemaining = Table.SelectRows(AdClean, each not List.Contains(MatchedAdSids, [ObjectSid])),
    AdRemainingKeyed = Table.AddColumn(
        AdRemaining, "_AdFallbackEmail",
        each if [_AdMailKey] <> null then [_AdMailKey] else [_AdUpnKey],
        type nullable text
    ),
    EmailMatchesRaw = Table.NestedJoin(
        TermForEmail, {"_TermEmailKey"},
        Table.SelectRows(AdRemainingKeyed, each [_AdFallbackEmail] <> null), {"_AdFallbackEmail"},
        "AdMatch", JoinKind.Inner
    ),
    EmailMatches = Table.AddColumn(
        Table.AddColumn(
            Table.ExpandTableColumn(
                EmailMatchesRaw, "AdMatch",
                {"SamAccountName", "ObjectSid", "IsEnabled", "_EffectiveLastLogonUtc", "LastLogonSource", "DistinguishedName"},
                {"SamAccountName", "ObjectSid", "IsEnabled", "LastLogonTimestampUtc", "LastLogonSource", "DistinguishedName"}
            ),
            "MatchSource", each "Directory", type text
        ),
        "MatchBasis", each "EmailOrUpn", type text
    ),

    // Also reconcile local-users.csv even when AD accounts are present.
    LocalHeaders = ReadCsvOrEmpty("artifacts\local-users.csv", {"HostName", "AccountName", "Sid", "IsEnabled", "LastLogonUtc"}),
    LocalClean = Table.Buffer(
        Table.TransformColumns(
            Table.AddColumn(
                Table.AddColumn(LocalHeaders, "_LocalKey", each NormKey([AccountName]), type nullable text),
                "SamAccountName", each if [HostName] <> null and [HostName] <> "" then [HostName] & "\" & [AccountName] else [AccountName], type nullable text
            ),
            {
                {"IsEnabled", ParseBool, type nullable logical},
                {"LastLogonUtc", ParseUtc, type nullable datetimezone}
            }
        )
    ),
    LocalRenamed = Table.RenameColumns(LocalClean, {{"Sid", "ObjectSid"}, {"LastLogonUtc", "LastLogonTimestampUtc"}}),
    LocalWithDn = Table.AddColumn(Table.AddColumn(LocalRenamed, "LastLogonSource", each "local", type nullable text), "DistinguishedName", each null, type nullable text),

    LocalPrefixRaw = Table.NestedJoin(
        Table.SelectRows(TermBase, each [_TermPrefixKey] <> null), {"_TermPrefixKey"},
        Table.SelectRows(LocalWithDn, each [_LocalKey] <> null), {"_LocalKey"},
        "LocalMatch", JoinKind.Inner
    ),
    LocalPrefixMatches = Table.AddColumn(
        Table.AddColumn(
            Table.ExpandTableColumn(
                LocalPrefixRaw, "LocalMatch",
                {"SamAccountName", "ObjectSid", "IsEnabled", "LastLogonTimestampUtc", "LastLogonSource", "DistinguishedName"}
            ),
            "MatchSource", each "Local user", type text
        ),
        "MatchBasis", each "LocalAccountPrefix", type text
    ),

    LocalNoDotRaw = Table.NestedJoin(
        Table.SelectRows(TermBase, each [_TermPrefixNoDot] <> null and [_TermPrefixNoDot] <> [_TermPrefixKey]), {"_TermPrefixNoDot"},
        Table.SelectRows(LocalWithDn, each [_LocalKey] <> null), {"_LocalKey"},
        "LocalMatch", JoinKind.Inner
    ),
    LocalNoDotMatches = Table.AddColumn(
        Table.AddColumn(
            Table.ExpandTableColumn(
                LocalNoDotRaw, "LocalMatch",
                {"SamAccountName", "ObjectSid", "IsEnabled", "LastLogonTimestampUtc", "LastLogonSource", "DistinguishedName"}
            ),
            "MatchSource", each "Local user", type text
        ),
        "MatchBasis", each "LocalAccountPrefix", type text
    ),

    AllMatches = Table.Buffer(Table.Combine({EmpMatches, EmailMatches, LocalPrefixMatches, LocalNoDotMatches})),
    AllMatchedRowIds = List.Buffer(List.Distinct(AllMatches[_RowId])),

    // Keep every input row visible in the output even when no account matched.
    UnmatchedBase = Table.SelectRows(TermBase, each not List.Contains(AllMatchedRowIds, [_RowId])),
    UnmatchedRows = Table.AddColumn(
        Table.AddColumn(
            Table.AddColumn(
                Table.AddColumn(
                    Table.AddColumn(
                        Table.AddColumn(
                            Table.AddColumn(
                                Table.AddColumn(UnmatchedBase, "SamAccountName", each null, type nullable text),
                                "ObjectSid", each null, type nullable text
                            ),
                            "IsEnabled", each null, type nullable logical
                        ),
                        "LastLogonTimestampUtc", each null, type nullable datetimezone
                    ),
                    "LastLogonSource", each null, type nullable text
                ),
                "DistinguishedName", each null, type nullable text
            ),
            "MatchSource", each "None", type text
        ),
        "MatchBasis", each "None", type text
    ),

    Combined = Table.Combine({AllMatches, UnmatchedRows}),

    Evaluated = Table.AddColumn(
        Combined,
        "Assessment",
        (r as record) as record =>
            let
                termUtc = r[TerminationDateUtc],
                rehireUtc = r[RehireDateUtc],
                isRehired = rehireUtc <> null and termUtc <> null and rehireUtc > termUtc,
                slaDeadline = if termUtc = null then null else termUtc + #duration(0, RevocationSlaHours, 0, 0),
                hoursPastTerm = if termUtc = null then null else Duration.TotalHours(AsOfUtc - termUtc),
                isExactAd = r[MatchSource] = "Directory" and r[LastLogonSource] <> null and Comparer.OrdinalIgnoreCase(r[LastLogonSource], "lastLogon") = 0,
                skewDays = if r[MatchSource] = "Directory" and not isExactAd then ReplicationSkewBufferDays else 0,
                postTermLogon =
                    r[LastLogonTimestampUtc] <> null and
                    termUtc <> null and
                    r[LastLogonTimestampUtc] > (termUtc + #duration(skewDays, 0, 0, 0)),
                result =
                    if r[MatchSource] = "None" then "NO_MATCH_FOUND"
                    else if isRehired then "EXCLUDED_REHIRED"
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
        {"_RowId", "_TermEmpKey", "_TermEmailKey", "_TermPrefixKey", "_TermPrefixNoDot"}
    ),
    Sorted = Table.Sort(Final, {{"TestResult", Order.Ascending}, {"TerminationDateUtc", Order.Descending}, {"FullName", Order.Ascending}, {"SamAccountName", Order.Ascending}})
in
    Sorted
